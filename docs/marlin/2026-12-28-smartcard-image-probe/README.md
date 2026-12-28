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
| `ghcr.io/tuna-os/marlin:tuna` | `sha256:7078d6735ebaddc5ffc0e448016d42c5cea2d85a905b4384de340c94207285d2` | 2026-12-19T16:13Z | `d12a9bc`, behind 56afba964 | FAIL: no `gdm-smartcard`, no sssd, opensc or ccid, `pcscd.socket` not enabled; pcsclite present |
| `ghcr.io/tuna-os/marlin:tuna-testing` | `sha256:3efa41c0abef582eda6cecebd33e246d63ded35fb34f6ad27a86bd612ac2e11a` | 2026-12-27T10:08Z | `8f4a898`, 472 commits ahead of 56afba964 | PASS |
| `ghcr.io/tuna-os/marlin:tuna-testing` (moved) | `sha256:29a62068724c87d5c8bcbe54a3058d26a0b0c7dec5c6f020970ebbfda25b85fd` | after 2026-12-27 | not recorded | PASS in the review of the first probe, with the same `gdm-smartcard` hash |

On `tuna-testing` the service file has sha256
`aed7b0c69640bab7dc28c3cf8b4bb4334066dd3c34c67f8e0200c9ab8daeff13` and runs
`pam_sss.so require_cert_auth allow_missing_name`.

The base commit comes from the image's `org.opencontainers.image.revision`
label, then its `version` label, then the index `revision` annotation. These
results were read from registry timestamps only; tunaOS's Build Marlin runs were
not reachable. `tuna-testing` was rebuilt on 2026-12-27 and again later, so
Build Marlin looked healthy for it; the `tuna` tag was 9 days old and from before
the smart-card change.

The unlock leg is not built, so `V-LOCK-SMARTCARD-UNCONFIGURED` stays (#3123).
Any proof must pin a digest: `FROM ghcr.io/tuna-os/marlin@sha256:...`.

The first probe was rewritten after review (PAM rule parsing, masked sockets,
`/usr/lib/pam.d`, whiteouts, token handling). These results come from before
that rewrite; re-run the probe before relying on them.
