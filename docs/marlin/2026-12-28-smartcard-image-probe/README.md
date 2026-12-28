# Published marlin digests and tunaOS's smart-card login (2026-12-28)

A dated record for #3123. Take the current state from
`scripts/check-marlin-smartcard-image`, which reads the registry again; the
tags below have moved since.

The probe was run on 2026-12-28 against the registry (by digest, no podman).
PASS needs `/etc/pam.d/gdm-smartcard` with an `auth` rule that runs
`pam_sss.so require_cert_auth` as `required` or `requisite` (or a bracket
control sending every failure to `die` or `bad`) and no earlier `auth` rule that
can end the stack (`sufficient`, `done`, a jump, an include), sssd, opensc, pcsclite and ccid installed,
`pcscd.socket` enabled, and a base commit not older than tunaOS 56afba964.

| Tag | Digest | Built | tunaOS base | Result |
|---|---|---|---|---|
| `ghcr.io/tuna-os/marlin:tuna` | `sha256:7078d6735ebaddc5ffc0e448016d42c5cea2d85a905b4384de340c94207285d2` | 2026-12-19T16:13Z | `d12a9bc` (label `org.opencontainers.image.version`), behind 56afba964 | FAIL: it ships GDM's stock `/usr/lib/pam.d/gdm-smartcard` (sha256 `19fb9afddd084000f866e7234ed3c9ccfb7808f69ad2e88037a3d7a78cc9a01a`), which runs `pam_pkcs11.so wait_for_card card_only` and has no `pam_sss.so require_cert_auth` rule; no sssd, opensc or ccid; `pcscd.socket` not enabled; pcsclite present. There is no `/etc/pam.d/gdm-smartcard`. |
| `ghcr.io/tuna-os/marlin:tuna-testing` | `sha256:29a62068724c87d5c8bcbe54a3058d26a0b0c7dec5c6f020970ebbfda25b85fd` | 2026-12-28T11:22Z | `39bb21ec82db8a67dcf2c20509755f51f332aedb` (label `org.opencontainers.image.revision`), ahead of 56afba964 | PASS: `/etc/pam.d/gdm-smartcard` has `auth requisite pam_sss.so require_cert_auth allow_missing_name` as its first `auth` rule; sssd, opensc, pcsclite and ccid installed; `pcscd.socket` enabled |
| `ghcr.io/tuna-os/marlin@sha256:3efa41c0...` (earlier `tuna-testing`) | `sha256:3efa41c0abef582eda6cecebd33e246d63ded35fb34f6ad27a86bd612ac2e11a` | 2026-12-27T10:08Z | `8f4a898fdce7705edf994783b398f2ca38f90051`, ahead of 56afba964 | PASS (re-run with the shipped probe, by digest; the registry still serves it) |

On both `tuna-testing` digests the service file has sha256
`aed7b0c69640bab7dc28c3cf8b4bb4334066dd3c34c67f8e0200c9ab8daeff13` and runs
`pam_sss.so require_cert_auth allow_missing_name`.

The base commit comes from the image's `org.opencontainers.image.revision`
label, then its `version` label, then the index `revision` annotation. The
`tuna` tag was 9 days old and from before the smart-card change;
`tuna-testing` was rebuilt on 2026-12-27 and again on 2026-12-28.
tunaOS's Build Marlin runs were not reachable.

The unlock leg is not built, so `V-LOCK-SMARTCARD-UNCONFIGURED` stays (#3123).
Any proof must pin a digest: `FROM ghcr.io/tuna-os/marlin@sha256:...`.

All three rows were produced by the probe as shipped in this head
(`scripts/check-marlin-smartcard-image`, run on 2026-12-28 against the
registry).
