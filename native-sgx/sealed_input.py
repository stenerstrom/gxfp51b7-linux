#!/usr/bin/env python3
"""Pass the original encrypted BIOS container via a sealed, RAM-only FD.

This reads no plaintext key or fingerprint and leaves no kernel reader loaded.
"""
import fcntl
import os
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parent.parent


def create_sealed_input(report=None):
    """Return a sealed FD; let protocol callers route numeric diagnostics."""
    if os.geteuid() != 0 or not (os.environ.get('PKEXEC_UID') == '1000' or
                               os.environ.get('GXFP51B7_SERVICE') == '1'):
        raise RuntimeError('Encrypted BIOS read requires local pkexec authentication')
    sys.path.insert(0, str(PROJECT / 'sgx-vm'))
    from sealed_bridge import read_sealed_blob
    encrypted = read_sealed_blob()
    fd = -1
    try:
        fd = os.memfd_create('gxfp-encrypted-bios', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        written = 0
        while written < len(encrypted):
            count = os.write(fd, memoryview(encrypted)[written:])
            if count <= 0:
                raise RuntimeError('Incomplete RAM-only encrypted BIOS transfer')
            written += count
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE |
                    fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
        os.set_inheritable(fd, True)
        message = ('encrypted_bios_ram_fd=1 bytes=' + str(len(encrypted)) +
                   ' temporary_bios_reader_unloaded=1 plaintext_key_export=0')
        if report is None:
            print(message, flush=True)
        else:
            report(message)
        result, fd = fd, -1
        return result
    finally:
        encrypted[:] = b'\0' * len(encrypted)
        if fd >= 0:
            os.close(fd)


class SealedInputCache:
    """Cache the immutable encrypted BIOS container once per boot/backend process.

    Each worker receives a fresh sealed, inheritable memfd copied from the cached
    memfd so workers never share a file offset and gxfp51b7_sealed.ko is loaded once.
    """
    def __init__(self, loader=create_sealed_input):
        self.loader = loader
        self._fd = -1
        self._size = 0

    def _ensure_loaded(self, report=None):
        if self._fd >= 0:
            return
        fd = self.loader(report=report)
        try:
            os.set_inheritable(fd, False)
            size = os.fstat(fd).st_size
            if not 0x230 <= size <= 2044:
                raise RuntimeError('Unexpected cached encrypted BIOS container size')
            self._fd = fd
            self._size = size
            fd = -1
        finally:
            if fd >= 0:
                os.close(fd)

    def acquire(self, report=None):
        self._ensure_loaded(report=report)
        raw = bytearray(os.pread(self._fd, self._size, 0))
        fd = -1
        try:
            if len(raw) != self._size:
                raise RuntimeError('Incomplete cached encrypted BIOS read')
            fd = os.memfd_create('gxfp-encrypted-bios', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            written = 0
            while written < len(raw):
                count = os.write(fd, memoryview(raw)[written:])
                if count <= 0:
                    raise RuntimeError('Incomplete cached encrypted BIOS copy')
                written += count
            os.lseek(fd, 0, os.SEEK_SET)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE |
                        fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
            os.set_inheritable(fd, True)
            result, fd = fd, -1
            return result
        finally:
            raw[:] = b'\0' * len(raw)
            if fd >= 0:
                os.close(fd)

    def close(self):
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1
            self._size = 0
