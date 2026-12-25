#!/usr/bin/env python3
"""Candidate root-owned original-Engine service for ordinary fprintd.

Only typed progress, exact original decisions and opaque sealed enrollment
templates cross the socket. Warm standby sessions eliminate repeated SGX/TLS
cold starts while preserving clean suspend teardown and adaptive template
learning via a root-owned sidecar store that never mutates fprintd's original
enrolled template.
"""
import argparse
import errno
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import struct
import time

import engine_v2_protocol as wire
from engine_reader import EngineReader
from fprint_backend import check_machine, listen, peer_disconnected
from fprint_protocol import error_metadata
from sealed_input import SealedInputCache

IDLE_SECONDS = 30
WARM_IDLE_SECONDS = 900
WARM_MAX_AGE_SECONDS = 3300
WARM_MAX_FRAMES = 380
STARTUP_PREWARM_DELAY = 2.0
RESUME_PREWARM_DELAY = 1.0
# Each image occupies the EC, which also serves the keyboard. While no finger
# is present, the sensor's own detection replaces images.
FINGER_WAIT = 0.2       # one bounded wait; also the cancellation latency
FINGER_SETTLE = 1.5     # keep taking images after a touch, while it settles
FINGER_REFRESH = 30.0   # let the original classifier follow slow drift
IMAGE_PAUSE = 0.2       # pacing when images are the only option
ADAPTIVE_STORE_PATH = Path('/var/lib/gxfp51b7-adaptive')
KEY_PATTERN = re.compile(r'^[0-9a-f]{64}$')


def process_identity(pid):
    """PID plus kernel start ticks prevents ownership surviving PID reuse."""
    if type(pid) is not int or pid <= 0:
        raise OSError(errno.EACCES, 'Invalid original Engine peer')
    data = Path('/proc', str(pid), 'stat').read_text()
    tail = data[data.rfind(')') + 2:].split()
    if len(tail) < 20 or not tail[19].isdigit():
        raise OSError(errno.EACCES, 'Original Engine peer identity unavailable')
    return pid, int(tail[19])


def connection_owner(connection):
    pid, uid, _ = struct.unpack('3i', connection.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
    if uid != 0:
        raise PermissionError(errno.EACCES, 'Only root may use the original Engine service')
    return process_identity(pid)


class AdaptiveTemplateStore:
    """Root-owned sidecar store for SGX-sealed adaptive template updates.

    Keyed by sha256(original_fprintd_blob). Deleting or re-enrolling a finger in
    fprintd automatically changes the key, so stale sidecars are never applied.
    Original fprintd templates are never modified.
    """
    def __init__(self, directory=ADAPTIVE_STORE_PATH, owner=None):
        self.directory = Path(directory)
        self.owner = os.geteuid() if owner is None else owner

    def _validate_key(self, key):
        if not isinstance(key, str) or not KEY_PATTERN.fullmatch(key):
            raise ValueError('Invalid adaptive template key')

    def _ensure_directory(self, create=False):
        if not self.directory.exists():
            if not create:
                return False
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner or
                stat.S_IMODE(info.st_mode) != 0o700):
            raise PermissionError(errno.EACCES, 'Unsafe adaptive template directory')
        return True

    def _path(self, key, suffix='.bin'):
        self._validate_key(key)
        return self.directory / (key + suffix)

    def load(self, key):
        try:
            if not self._ensure_directory(create=False):
                return None
            path = self._path(key)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or
                    (info.st_mode & 0o077) or
                    not wire.TEMPLATE_MIN <= info.st_size <= wire.TEMPLATE_MAX):
                return None
            data = bytearray(source.read(wire.TEMPLATE_MAX + 1))
        if not wire.TEMPLATE_MIN <= len(data) <= wire.TEMPLATE_MAX:
            wire.erase(data)
            return None
        return data

    def save(self, key, blob):
        if not isinstance(blob, (bytes, bytearray)) or not wire.TEMPLATE_MIN <= len(blob) <= wire.TEMPLATE_MAX:
            raise ValueError('Adaptive template is outside resource bounds')
        self._ensure_directory(create=True)
        target = self._path(key, '.bin')
        previous = self._path(key, '.prev')
        temporary = self._path(key, '.tmp.' + str(os.getpid()) + '.' + secrets.token_hex(4))
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(blob)
                output.flush()
                os.fsync(output.fileno())
            os.chmod(temporary, 0o600)
            if target.exists() and not target.is_symlink():
                try:
                    os.replace(target, previous)
                except OSError:
                    pass
            os.replace(temporary, target)
            dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def quarantine(self, key):
        try:
            if not self._ensure_directory(create=False):
                return False
            target = self._path(key, '.bin')
            bad = self._path(key, '.bad')
            if target.exists() and not target.is_symlink():
                os.replace(target, bad)
                return True
        except OSError:
            pass
        return False


class EngineBackend:
    def __init__(self, reader_factory=EngineReader, identity_reader=process_identity,
                 clock=time.monotonic, token_factory=lambda: secrets.randbits(64),
                 warm_standby=False, adaptive_store=None, prewarm_delay=None,
                 sleep=time.sleep):
        self.reader_factory = reader_factory
        self.identity_reader = identity_reader
        self.clock = clock
        self.token_factory = token_factory
        self.warm_standby = warm_standby
        self.adaptive_store = adaptive_store
        self.owner = None
        self.session_id = self.last_request = 0
        self.reader = None
        self.standby_reader = None
        self.standby_since = 0.0
        self.prewarm_at = (clock() + prewarm_delay) if (warm_standby and prewarm_delay is not None) else None
        self.suspended = False
        self.suspend_requested = False
        self.resume_requested = False
        self.phase = 'closed'
        self.last_activity = clock()
        self.sleep = sleep
        self.finger_settle_until = self.finger_refresh_at = 0.0
        self.finger_reported = False
        self.failed_close = None
        self.last_step_event = None
        self.retry_reader = False
        self.verify_template_key = None
        self.using_adapted_template = False

    def _should_capture(self):
        """Decide whether this STEP needs an image or the finger is still absent."""
        waiter = getattr(self.reader, 'wait_finger', None)
        if waiter is None:
            return True
        if self.last_step_event == wire.WAIT_REMOVE:
            self.sleep(IMAGE_PAUSE)
            return True
        if self.last_step_event != wire.WAIT_FINGER:
            self.finger_refresh_at = self.clock() + FINGER_REFRESH
            return True
        now = self.clock()
        if now < self.finger_settle_until:
            return True
        if now >= self.finger_refresh_at:
            self.finger_refresh_at = now + FINGER_REFRESH
            return True
        found = waiter(FINGER_WAIT)
        if found is None:
            self.sleep(IMAGE_PAUSE)
        elif found:
            self.finger_settle_until = self.clock() + FINGER_SETTLE
            if not self.finger_reported:
                self.finger_reported = True
                print('engine_backend_finger_detected=1', flush=True)
        return found is not False

    def request_suspend(self, *_args):
        """Signal-safe suspend request (SIGUSR1)."""
        self.suspend_requested = True

    def request_resume(self, *_args):
        """Signal-safe resume request (SIGUSR2)."""
        self.resume_requested = True

    def _standby_healthy(self, reader):
        if reader is None or getattr(reader, 'closed', False):
            return False
        if getattr(reader, 'transport_finished', False):
            return False
        if getattr(reader, 'frames', 0) >= WARM_MAX_FRAMES:
            return False
        started = getattr(reader, 'started', None)
        if started is not None and (self.clock() - started) >= WARM_MAX_AGE_SECONDS:
            return False
        return True

    def _close_standby(self):
        reader, self.standby_reader = self.standby_reader, None
        self.standby_since = 0.0
        if reader is None:
            return
        try:
            reader.close()
        except Exception as error:
            print(error_metadata(error, 'engine_backend_standby_close_error='), flush=True)

    def _start_standby(self):
        reader = self.reader_factory()
        try:
            result = reader.request(wire.OPEN_SESSION)
            try:
                if result.event != wire.READY:
                    raise OSError(errno.EIO, 'Original Engine prewarm did not become ready')
            finally:
                result.close()
            return reader
        except BaseException:
            try:
                reader.close()
            except BaseException:
                pass
            raise

    def service_control(self):
        """Apply pending suspend/resume control transitions outside active RPCs."""
        if self.suspend_requested:
            self.suspend_requested = False
            self.suspended = True
            self.prewarm_at = None
            self._close_standby()
            if self.reader is not None:
                try:
                    self._close_reader()
                except Exception as error:
                    print(error_metadata(error, 'engine_backend_suspend_close_error='), flush=True)
                if self.owner is not None:
                    self.phase = 'failed'
            print('engine_backend_suspended=1', flush=True)
        if self.resume_requested:
            self.resume_requested = False
            self.suspended = False
            if self.warm_standby:
                self.prewarm_at = self.clock() + RESUME_PREWARM_DELAY
            print('engine_backend_resumed=1', flush=True)

    def _new_reader(self, cancelled):
        if self.reader is not None:
            raise RuntimeError('Original Engine worker already exists')
        self._close_standby()
        self.reader = self.reader_factory()
        result = self.reader.request(wire.OPEN_SESSION, cancelled=cancelled)
        try:
            if result.event != wire.READY:
                raise OSError(errno.EIO, 'Original Engine startup did not become ready')
        finally:
            result.close()

    def _close_reader(self):
        reader, self.reader = self.reader, None
        self.last_step_event = None
        self.retry_reader = False
        self.verify_template_key = None
        self.using_adapted_template = False
        if reader is None:
            return
        try:
            reader.close()
        except BaseException:
            # Do not retain a traceback that could keep a template buffer alive.
            self.failed_close = True
            raise

    def _park_or_close_reader(self):
        """Retain a healthy verify worker in warm standby, or close it cleanly."""
        if (not self.warm_standby or self.failed_close is not None or self.suspended or
                not self._standby_healthy(self.reader) or
                self.phase not in ('idle', 'verify', 'finished')):
            self._close_reader()
            return False
        if self.phase in ('verify', 'finished'):
            try:
                end_reply = self.reader.request(wire.END_ACTION)
                try:
                    retained = bool(end_reply.flags & wire.RETRY_SESSION_RETAINED)
                finally:
                    end_reply.close()
            except Exception as error:
                print(error_metadata(error, 'engine_backend_standby_end_error='), flush=True)
                self._close_reader()
                return False
            if not retained or not self._standby_healthy(self.reader):
                self._close_reader()
                return False
        self._close_standby()
        self.standby_reader, self.reader = self.reader, None
        self.standby_since = self.clock()
        self.last_step_event = None
        self.retry_reader = False
        self.verify_template_key = None
        self.using_adapted_template = False
        return True

    def _reply(self, request, event=wire.READY, **values):
        return wire.Reply(request.operation, request.request_id,
                          0 if request.operation == wire.DESCRIBE else self.session_id,
                          event=event, **values)

    def _forward(self, request, cancelled, payload=None):
        result = self.reader.request(request.operation,
                                     payload=request.payload if payload is None else payload,
                                     cancelled=cancelled)
        result.operation = request.operation
        result.request_id = request.request_id
        result.session_id = self.session_id
        return result

    def _check_owner(self, request, owner):
        if self.owner != owner:
            raise PermissionError(errno.EBUSY, 'Another daemon owns the original Engine claim')
        zero_close = request.operation == wire.CLOSE_SESSION and request.session_id == 0
        if not zero_close and request.session_id != self.session_id:
            raise OSError(errno.ESTALE, 'Original Engine session identity changed')
        # Zero-ID close is restricted to this owner's pending/failed OPEN.
        if zero_close and self.phase not in ('opening', 'failed'):
            raise OSError(errno.ESTALE, 'Zero-ID cleanup is only valid for an incomplete open')
        if request.request_id <= self.last_request:
            raise OSError(errno.EPROTO, 'Original Engine request sequence was replayed')
        self.last_request = request.request_id

    def process(self, request, owner, cancelled=lambda: False):
        wire.validate_request(request)
        if request.operation == wire.DESCRIBE:
            flags = wire.REQUIRES_EMPTY_START
            if self.adaptive_store is None:
                flags |= wire.ADAPTIVE_UPDATE_DISCARDED
            return self._reply(request, target=wire.TARGET_COUNT, quality=wire.PROFILE,
                               coverage=wire.TEMPLATE_MAX, flags=flags)
        if request.operation == wire.OPEN_SESSION:
            if self.suspended:
                raise OSError(errno.EAGAIN, 'Original Engine is suspended')
            if self.owner is not None:
                raise OSError(errno.EBUSY, 'Original Engine device is already claimed')
            self.owner = owner
            self.session_id = self.token_factory()
            if not 0 < self.session_id < 2**64:
                self.session_id = 1
            self.last_request = request.request_id
            self.phase = 'opening'
            try:
                if self.warm_standby and self._standby_healthy(self.standby_reader):
                    self.reader, self.standby_reader = self.standby_reader, None
                    self.standby_since = 0.0
                    self.retry_reader = True
                    print('engine_backend_warm_session_reused=1 frames=' +
                          str(getattr(self.reader, 'frames', 0)), flush=True)
                else:
                    self._new_reader(cancelled)
                if cancelled():
                    raise OSError(errno.ECANCELED, 'Original Engine open was cancelled')
                self.phase = 'idle'
                self.last_activity = self.clock()
                return self._reply(request, flags=wire.REQUIRES_EMPTY_START)
            except BaseException:
                self.phase = 'failed'
                raise
        self._check_owner(request, owner)
        if request.operation == wire.CLOSE_SESSION:
            token = request.session_id
            try:
                if token != 0:
                    self._park_or_close_reader()
                else:
                    self._close_reader()
                if self.failed_close is not None:
                    raise OSError(errno.EIO, 'Original Engine cleanup previously failed')
                reply = self._reply(request, wire.CLOSED)
                # A zero-ID cleanup reply echoes zero, as required by framing.
                reply.session_id = token
                return reply
            finally:
                self.phase = 'closed'
        if self.failed_close is not None or self.phase in ('closed', 'opening', 'failed'):
            raise OSError(errno.EIO, 'Original Engine claim requires cleanup')
        if request.operation in (wire.BEGIN_ENROLL, wire.BEGIN_VERIFY):
            if self.phase != 'idle':
                raise OSError(errno.EBUSY, 'Original Engine action already active')
            # A retained/warm worker is used only for verification. Enrollment
            # always starts with fresh sensor and enclave state.
            if self.retry_reader and request.operation != wire.BEGIN_VERIFY:
                self._close_reader()
            if self.reader is None:
                self._new_reader(cancelled)
            adapted = None
            self.verify_template_key = None
            self.using_adapted_template = False
            try:
                forward_payload = request.payload
                if request.operation == wire.BEGIN_VERIFY and self.adaptive_store is not None:
                    key = hashlib.sha256(request.payload).hexdigest()
                    self.verify_template_key = key
                    adapted = self.adaptive_store.load(key)
                    if adapted is not None:
                        forward_payload = adapted
                        self.using_adapted_template = True
                reply = self._forward(request, cancelled, payload=forward_payload)
            except OSError as error:
                if (error.errno == errno.EIO and self.using_adapted_template and
                        self.adaptive_store is not None and self.verify_template_key):
                    if self.adaptive_store.quarantine(self.verify_template_key):
                        print('adaptive_template_quarantined=1 stage=begin_verify', flush=True)
                raise
            finally:
                if adapted is not None:
                    wire.erase(adapted)
            self.phase = 'enroll' if request.operation == wire.BEGIN_ENROLL else 'verify'
            self.finger_settle_until = 0.0
            self.finger_reported = False
            self.last_step_event = None
            self.retry_reader = False
        elif request.operation == wire.STEP:
            if self.phase not in ('enroll', 'verify') or self.reader is None:
                raise OSError(errno.EINVAL, 'Original Engine action is not active')
            try:
                reply = (self._forward(request, cancelled) if self._should_capture() else
                         self._reply(request, wire.WAIT_FINGER))
            except OSError as error:
                if (error.errno == errno.EIO and self.using_adapted_template and
                        self.adaptive_store is not None and self.verify_template_key):
                    if self.adaptive_store.quarantine(self.verify_template_key):
                        print('adaptive_template_quarantined=1 stage=step', flush=True)
                raise
            self.last_step_event = reply.event
            if reply.event == wire.MATCH and (reply.flags & wire.ADAPTIVE_UPDATE_EXPORTED):
                if (self.adaptive_store is not None and self.verify_template_key and reply.blob):
                    try:
                        self.adaptive_store.save(self.verify_template_key, reply.blob)
                        print('adaptive_template_persisted=1 bytes=' + str(len(reply.blob)),
                              flush=True)
                    except Exception as error:
                        print(error_metadata(error, 'adaptive_template_save_error='), flush=True)
                # Strip exported adaptive blob and internal flag before replying to libfprint.
                wire.erase(reply.blob)
                reply.blob = bytearray()
                reply.flags &= ~wire.ADAPTIVE_UPDATE_EXPORTED
            if reply.event in (wire.ENROLL_COMPLETE, wire.MATCH, wire.NO_MATCH):
                if ((self.phase == 'enroll') != (reply.event == wire.ENROLL_COMPLETE)):
                    reply.close()
                    raise OSError(errno.EPROTO, 'Original Engine returned the wrong action result')
                self.phase = 'finished'
        elif request.operation == wire.END_ACTION:
            if self.reader is not None:
                reply = self._forward(request, cancelled)
                retained = bool(reply.flags & wire.RETRY_SESSION_RETAINED)
                if retained:
                    valid_retry = (self.phase == 'verify' and self.last_step_event == wire.RETRY and
                                   not self.reader.closed)
                    valid_warm = (self.warm_standby and self.phase in ('verify', 'finished') and
                                  not self.reader.closed)
                    if not (valid_retry or valid_warm):
                        reply.close()
                        self._close_reader()
                        raise OSError(errno.EPROTO, 'Unexpected retained verification retry')
                    self.retry_reader = True
                    # Only expose RETRY_SESSION_RETAINED to libfprint on an actual retry.
                    if not valid_retry:
                        reply.flags = 0
                else:
                    self._close_reader()
            else:
                reply = self._reply(request, wire.CLOSED)
            self.phase = 'idle'
            self.last_step_event = None
            self.verify_template_key = None
            self.using_adapted_template = False
        else:
            raise OSError(errno.EINVAL, 'Unexpected original Engine operation')
        self.last_activity = self.clock()
        return reply

    def acknowledge_close(self):
        """Forget ownership only after its explicit cleanup reply was delivered."""
        self.owner = None
        self.session_id = self.last_request = 0
        self.phase = 'closed'
        self.failed_close = None
        self.last_step_event = None
        self.retry_reader = False
        self.verify_template_key = None
        self.using_adapted_template = False

    def serve_one(self, connection):
        owner = request = reply = None
        try:
            owner = connection_owner(connection)
            connection.settimeout(5)
            request = wire.read_request(connection)
            reply = self.process(request, owner, lambda: peer_disconnected(connection))
            if peer_disconnected(connection):
                raise OSError(errno.ECANCELED, 'Original Engine client disconnected')
            connection.settimeout(5)
            wire.send_reply(connection, reply)
            if request.operation == wire.CLOSE_SESSION:
                self.acknowledge_close()
        except Exception as error:
            print(error_metadata(error, 'engine_backend_request_error='), flush=True)
            if owner is not None and owner == self.owner:
                try:
                    self._close_reader()
                except Exception as cleanup:
                    print(error_metadata(cleanup, 'engine_backend_cleanup_error='), flush=True)
                    error = OSError(errno.EIO, 'Original Engine cleanup failed')
                self.phase = 'failed'
            if request is not None:
                try:
                    wire.send_reply(connection, wire.error_reply(request, error))
                except OSError:
                    pass
                else:
                    if request.operation == wire.CLOSE_SESSION and owner == self.owner:
                        self.acknowledge_close()
        finally:
            if reply is not None:
                reply.close()
            if request is not None:
                request.close()

    def idle_cleanup(self):
        self.service_control()
        if self.owner is not None:
            try:
                alive = self.identity_reader(self.owner[0]) == self.owner
            except (OSError, ValueError):
                alive = False
            if not alive or self.clock() - self.last_activity > IDLE_SECONDS:
                try:
                    self._close_reader()
                finally:
                    if not alive:
                        self.acknowledge_close()
                    else:
                        self.phase = 'failed'
            return
        if self.standby_reader is not None:
            if (self.suspended or not self._standby_healthy(self.standby_reader) or
                    (self.clock() - self.standby_since > WARM_IDLE_SECONDS)):
                self._close_standby()
                print('engine_backend_standby_retired=1', flush=True)
            return
        if (self.warm_standby and not self.suspended and
                self.prewarm_at is not None and self.clock() >= self.prewarm_at):
            self.prewarm_at = None
            try:
                self.standby_reader = self._start_standby()
                self.standby_since = self.clock()
                print('engine_backend_prewarmed=1', flush=True)
            except Exception as error:
                print(error_metadata(error, 'engine_backend_prewarm_error='), flush=True)

    def close(self):
        try:
            self._close_standby()
            self._close_reader()
        finally:
            self.acknowledge_close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Validate the candidate build without opening hardware.')
    parser.add_argument('--socket', type=Path, default=Path(wire.SOCKET_PATH))
    args = parser.parse_args(argv)
    if args.socket != Path(wire.SOCKET_PATH):
        parser.error('Use the dedicated original Engine service endpoint')
    from engine_build import verify_build
    verify_build()
    if args.check:
        print('engine_candidate_build_verified=1 hardware_used=0 adaptive_update_persisted=1')
        return
    check_machine()
    sealed_cache = SealedInputCache()
    adaptive_store = AdaptiveTemplateStore(ADAPTIVE_STORE_PATH)
    backend = EngineBackend(
        reader_factory=lambda: EngineReader(sealed_input_factory=sealed_cache.acquire),
        warm_standby=True,
        adaptive_store=adaptive_store,
        prewarm_delay=STARTUP_PREWARM_DELAY,
    )
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGUSR1, backend.request_suspend)
    signal.signal(signal.SIGUSR2, backend.request_resume)
    try:
        listen(backend, args.socket, lifetime=0)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            backend.close()
        finally:
            sealed_cache.close()


if __name__ == '__main__':
    main()
