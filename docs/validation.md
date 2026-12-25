# Validation and remaining limits

## Functional evidence

The original-engine driver was validated on one Huawei MACHC-WAX9 with the
GXFP51B7 reader, Omarchy/Arch kernels `7.2.5` through `7.3.6`, and `fprintd`
`1.94.5`:

- Initial enrollment through ordinary `fprintd-enroll` produced a sealed
  template that matched the enrolled finger in fresh verification sessions and
  returned a completed nonmatch for a different finger.
- Multi-kernel module builds via `UTS_RELEASE` and `kernel_modules.py` passed
  across kernel upgrades with `intel_iommu=on`.
- Warm standby readiness checks verified consecutive empty `Claim/Release`
  reuse (`engine_backend_warm_session_reused=1`), `SIGUSR1` suspend teardown
  (`restored=1` and module unload), and `SIGUSR2` background pre-warming.
- Live `fprintd-verify` and desktop Polkit (`pkexec --disable-internal-agent
  /usr/bin/id -u`) transactions confirmed warm session open latency of ~17–24 ms
  (~1.9 s end-to-end Polkit auth including human reaction time) and cross-session
  SGX unsealing and persistence of Engine16 adaptive template updates.

## Known limits

- Initial cold start / post-resume pre-warm still requires an empty reader to
  establish the sensor baseline.
- Hardware finger-down detection (FDT) was checked on one MACHC-WAX9 with BIOS
  1.12 and EC firmware `GF_9ELIBE_EC_19019`. Finger removal, the first image of
  an action and a 30-second refresh still use images, and any detection failure
  falls back to paced image polling.
- Model, UID/GID (`1000`), `intel_iommu=on`, and BTF `iova_domain` layout
  constraints remain. Secure Boot / module signing and other hardware
  configurations have not been validated.
- No population false-accept/false-reject rates, spoof resistance, formal
  security audit, or vendor certification have been established.

## Automated checks

The source-only tests cover host protocol/state, action boundaries, retained
worker reuse, cancellation, cleanup, manifest tampering, installation rollback,
pilot account resolution and PAM fallback/account-lock semantics. They use no
actual enrollment or reader.

The complete build additionally validates signed external asset layout, uses
UBSan for C contracts, builds the kernel modules against the running kernel,
and runs libfprint's five unit suites, including16 original-engine driver cases.
The assembly fixture is generated from a fixed pseudorandom seed. Passing these
checks does not itself validate physical recognition on another machine.
