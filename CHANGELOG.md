# Changelog

## [0.3.0] - 2026-12-03

- Named OIDC authorization policies now accept a group without a `policy` field.
  Members must satisfy `two_factor` by default; nonmembers are denied. Existing
  explicit `one_factor` and `two_factor` rules keep their behavior.
- A nonblank group is still required. Invalid policy values (including null)
  and unknown fields are rejected, not replaced with defaults. Forward-auth
  and session lifetime settings are unchanged.

## [0.2.1] - 2026-11-29

### Session-policy configuration hardening

- Cap configured SSO expiration at two hours for all factor policies; reject old
  longer values with explicit migration instructions and no silent rewriting.
- Keep remember-me disabled and explicitly disable passkey first-factor login;
  retain WebAuthn second-factor authentication.
- Document the independent mandatory twelve-hour relying-party session deadline;
  OIDC token TTLs cannot enforce an application's session lifetime.
- **Scope: configuration hardening only.** The configured two-hour TTL is not
  an immutable deadline from initial full authentication. Authelia 4.39.28
  session save/regeneration can move expiry; this release does not satisfy the
  absolute two-hour SSO requirement. See [runtime limitations and strict-policy
  acceptance criteria](docs/session-policy.md). No target deployment or live
  expiry QA occurred; updating the checkout does not change a running service.

## [0.2.0] - 2026-11-23

### Maintenance

- Add repository-owned, checkout-bound maintenance with explicit version planning,
  supervised patch upgrades and persisted image pins.
- Use existing Velero/Kopia infrastructure for a cold backup of the single
  `authelia-data` PVC before any image upgrade.
- Preserve matching database encryption/session/OIDC keys and namespace metadata;
  do not treat an image downgrade as a database rollback.
- Keep reviewed host provisioning, recovery and operation coordination in this
  repository, separate from other applications' installed control paths.
- Enrolled maintenance replaces the old unbound status/restart dispatcher; the
  legacy direct restart path is intentionally unavailable. Configure/install/doctor
  retain their explicit configuration interface, while maintenance uses one bound
  `current_config/config.json` per checkout.
- Keep private configuration, credentials, rendered data and recovery artifacts
  outside Git; add local/hosted regression checks under multiple umasks.

Published as [installer 0.2.0](https://github.com/Tuxbull-Open-Source/kube.authelia_setup/releases/tag/0.2.0).
The [native qualification](docs/qa-maintenance.md)
records actual 4.39.27 → 4.39.28 upgrade and failed-workload recovery of encrypted
fixture data, matching keys and the original immutable image. It also records
Kubernetes default-field and Velero archive-alias fixes found by the live run.
This historical qualification does not imply production deployment or qualify
the session-lifetime changes in 0.2.1.

## [0.1.3] - 2026-11-04

### Changed

- Enforce one exclusive installer-owned namespace for new setup, reconfigure,
  upgrade, doctor, and restart; remove the shared-namespace configuration path.
- Reject non-Authelia application/configuration resources in the configured
  namespace, allowing only Kubernetes baseline `serviceaccount/default` and
  `configmap/kube-root-ca.crt` without the installer ownership label.
- Label the Authelia Deployment pod template with
  `app.kubernetes.io/managed-by=kube.authelia_setup` so exclusivity checks do
  not reject its own Pods.
- Standardize maintainer guidance in repository-root `AGENTS.md`.
- Align release documentation with the Tuxbull-Open-Source repository namespace.

### Validated

- Shell syntax, Python unit tests, Python compile, release-artifact checks, and
  `git diff --check` passed for the exclusive-namespace implementation.
- Unit coverage verifies that an installer-owned namespace with Kubernetes
  baseline objects is accepted and that a foreign workload is rejected.
- The prior shared-namespace QA resources and the subsequent dedicated QA/
  fixture namespaces were removed after testing; no QA namespace remains.

### Remaining live-QA gate

- A final end-to-end lifecycle test in a newly created exclusive Authelia
  namespace remains required before release. Its LDAP/SMTP/browser fixtures
  must run in a distinct disposable namespace; the last fixture run was stopped
  and cleaned up after the LDAP fixture failed before readiness.

## [0.1.0]

- Standalone Authelia in a dedicated namespace, k3s local-path PVC/SQLite.
- Interactive/replay configuration, declarative install, status/restart and diagnostics.
- Verified LDAP/SMTP TLS, stable generated keys and non-root read-only runtime.
- Real disposable-k3s and Chromium LDAP/TOTP, notification, session and idempotency QA.
- Public TLS stays operator-owned; future Hermes integration documented only.
- No product backup/restore: removed at operator request; recovery is operator-owned via Velero.
