# Runtime architecture

```text
fprintd-enroll / fprintd-verify / pam_fprintd
                     |
             ordinary fprintd
                     |
     libfprint goodix_chicago_engine driver
                     |
        protected Unix socket, protocol v2
                     |
       root-owned Linux backend service
          |                        |
   bounded kernel transport    unprivileged finite worker
          |                        |
   EC-mediated sensor TLS      hardware SGX: LE + WBDI + Engine
```

The unchanged production-signed Goodix Engine is
`Engine_Enclave_3.02.00.signed.dll`, version `Milan_v_3.02.00.15`, profile12.
The separate WBDI enclave supplies the original acquisition preparation and
protected handoff. The loader reconstructs and verifies the signed enclave
layout, then uses hardware SGX through a tiny OS-free KVM instruction guest.
It does not boot Windows or use a Windows driver stack.

The root parent owns the bounded sensor transport and encrypted BIOS input.
The worker permanently drops privileges and owns its LE/WBDI/Engine session.
Original signature, launch authorization, peer, template and TLS checks remain.

## State and lifetimes

Fresh worker startup requires an empty reader to establish the original
baseline. Images and calibration remain transient RAM. Original enrollment
classification, preprocessing, merging and completion counters decide which
placements contribute; libfprint carries progress and retry reports.

To eliminate repeated cold starts (~2–3 s), the backend caches running-kernel
BTF IOVA-layout verification per `(boot_id, uname -r)` and caches the immutable
encrypted BIOS container in a sealed memfd once per backend process.

Healthy verification workers are retained in warm standby across sessions (up
to 15 minutes idle, 55 minutes total age, or 380 frames) while keeping the
sensor in idle mode (`0x70`) and the worker blocked in `recv()` at 0% CPU.
Enrollment (`BEGIN_ENROLL`) always discards any warm standby worker and starts
fresh. Between rapid verification retries (<2 s, such as `pam_fprintd`
`max-tries=3`), the finger-removal gate stays active; on a new transaction
(>=2 s later), the removal gate resets so an immediate touch matches on the
first frame.

Each image occupies the EC, which also serves the keyboard. After the original
classifier reports an empty reader, the kernel transport therefore measures the
FDT base (`0x36`), arms finger-down detection (`0x32`) and waits for the sensor
interrupt without EC traffic. The backend answers `STEP` with `WAIT_FINGER`
until then and requests images only after a touch. One image every 30 seconds
lets the classifier follow slow drift. If detection fails, the session
continues with paced images and logs `engine_finger_detection_unavailable=1`.

`SIGUSR1` (sent by `/usr/lib/systemd/system-sleep/gxfp51b7-sleep` before
suspend) immediately closes any active or standby worker, restores all 7 sensor
registers, and unloads `gxfp51b7_engine_service.ko`. `SIGUSR2` on resume
re-enables claims and pre-warms a clean standby worker in the background.

The exported enrollment is an opaque, originally sealed template in FpPrint.
fprintd stores it normally. When Engine17 returns `result == 1` (match with
adaptive update), the worker exports the SGX-sealed update via Engine16 to the
root backend and wipes its output buffer. The backend atomically persists the
update under `/var/lib/gxfp51b7-adaptive` (`0700` root, keyed by
`sha256(original_fprintd_blob)`, retaining a `.prev` backup) and strips the
blob before replying to `libfprint`. The original `fprintd` enrollment is never
modified; if an adapted blob ever fails to unseal (`EIO`), the backend
quarantines it and transparently falls back to the untouched original template.

The session has a 512-frame and 3600-second outer bound. Template bodies have a
4 MiB engineering cap and `0x255` minimum. These are integration bounds, not
vendor accuracy thresholds. Original matching thresholds are unchanged.

## Source layout

- `native-probe/`: GPL kernel transport, factory/identity wrappers, sealed-input
  transfer and transport cleanup checks.
- `native-sgx/`: loader, worker, action contracts, backend, protocol, installer
  and synthetic tests.
- `sgx-vm/`: shared Linux TLS/sealed transfer helpers and image packet checks.
  The directory name is historical; no Windows VM is shipped or required.
- `analysis/`: two public build helpers for kernel BTF and signature validation.
- `libfprint/`: LGPL upstream library source plus the original-Engine driver.
- `intel-sgx-sdk/`: the public Intel headers and root public key needed for
  signature/ABI checks, with their original license.
- `authentication/`: scoped Omarchy PAM planner and synthetic control tests.
- `scripts/`: asset import, clean build and offline tests.

Diagnostics retain bounded numerical status, not images, features, templates
or key material. Use `journalctl --all` when inspecting JSON diagnostics because
systemd can omit long `MESSAGE` fields otherwise.
