# Session lifetime policy — 0.2.1 configuration hardening

**Release scope: configuration hardening only. A configured 2h TTL is not an
immutable deadline from initial full authentication.** The independent twelve-hour
application-session deadline must be enforced by each relying party. Publishing
this installer release does not update any running service.

## Two mandatory, independent requirements

1. **SSO: at most two hours from initial authentication, regardless of activity
   or factor count.** Authentication at 08:00 must stop authorizing with that
   session at 10:00, even after continuous activity or a later second factor.
   Remember-me must be off. Passkey first-factor login must not provide an exception.
2. **Each application: at most twelve hours from creation of its own session.**
   Activity, cookie renewal and token refresh must not move this deadline.
   An app session created at 08:00 must expire at 20:00. Another application
   has its own independent start time and deadline.

These are requirements, **not an end-to-end guarantee made by version 0.2.1**.
An application may start a new session through a fresh OIDC authorization flow
and reuse a still-valid IdP session. Expiring an application session does not
necessarily mean prompting for credentials. Expiring the IdP session does not
revoke an independent application's session.

## Installer guardrails

The default `session_max` is now `2h`; the validator rejects any value exceeding
7200 seconds. Existing positive whole-second/minute/hour durations remain
supported, including shorter bounded QA lifetimes. `session_idle` defaults to
`2h` and must not exceed `session_max`. There is no permissive policy switch.
The renderer sets `session.expiration`, `session.inactivity`, `remember_me: -1`
and `webauthn.enable_passkey_login: false`. WebAuthn as a second factor remains
available. The same settings apply to one-factor and two-factor clients.

**Setting `expiration: 2h` alone is not proof of an absolute two-hour lifetime.**

## Versioned runtime inspection: absolute-lifetime limitation

Version 0.2.1 retains Authelia **4.39.28**, not an unreviewed image upgrade.
Source inspection found a material obstacle to treating the configuration as
an absolute lifetime guarantee:

- [Authelia session provider configuration](https://github.com/authelia/authelia/blob/v4.39.28/internal/session/provider_config.go)
  passes the configured expiration duration to the session library.
- [Authelia session save/regeneration](https://github.com/authelia/authelia/blob/v4.39.28/internal/session/session.go)
  delegates to that library.
- [The pinned dependency](https://github.com/authelia/authelia/blob/v4.39.28/go.mod)
  is `github.com/fasthttp/session/v2 v2.5.9`.
  Its [Save and Regenerate methods](https://github.com/fasthttp/session/blob/v2.5.9/session.go)
  pass the expiration duration to the backend and set the response cookie.
- [Authelia's in-memory backend](https://github.com/authelia/authelia/blob/v4.39.28/internal/session/memory/provider.go)
  resets `lastActiveTime` on Save and Regenerate. Garbage collection evaluates
  expiration relative to that time, not the initial authentication time.
- [Password first-factor handling](https://github.com/authelia/authelia/blob/v4.39.28/internal/handlers/handler_firstfactor_password.go)
  starts a new session on login. Remember-me controls an alternate expiration;
  disabling it does not add an independent absolute-deadline check.
- [WebAuthn schema](https://github.com/authelia/authelia/blob/v4.39.28/internal/configuration/schema/webauthn.go)
  supports explicitly disabling passkey login without disabling WebAuthn 2FA.

Consequently this is **configuration hardening only**, not a completed strict
session implementation. It can be released with this limited scope, but must not
be represented as satisfying requirement 1. A
supported runtime with a verified immutable authentication deadline, or a
separately reviewed runtime change, is needed. Neither switching session stores
nor reducing token TTLs proves this property. No custom runtime image, proxy,
scheduler or periodic forced logout has been added as a workaround.

## Explicit migration of saved twelve-hour configurations

A saved `session_max: "12h"` now fails validation with migration guidance before
rendering or installation. The installer does not silently clamp or rewrite it.
Before an approved rollout:

1. Back up the private configuration through the existing protected workflow.
2. Explicitly edit `session_max` to `"2h"` (or shorter), and ensure
   `session_idle <= session_max`. Update saved answers/replay inputs as well.
   Keep credentials and private values out of Git.
3. Run `./configure.sh --from-answers /secure/authelia.json --no-install` if
   replaying answers, then `./install.sh --config /secure/authelia.json --render-only`.
   Inspect the generated configuration. Do not assume changing an input file
   has updated a running service.
4. An explicitly authorized rollout may apply this configuration hardening
   independently of absolute-lifetime qualification. It changes the pod template;
   this installer's in-memory sessions are lost on pod restart, but application
   sessions are not. **Resolve and qualify the runtime limitation above before
   claiming strict policy compliance.**

The interactive configurator also validates existing files before prompting;
edit a rejected old private file deliberately rather than expecting a blank
answer to migrate it. Do not rotate storage/session keys to perform this migration.

## Application-side twelve-hour enforcement

Each relying party must enforce a server-side absolute deadline, reject expired
sessions on protected HTTP/API requests, and enforce an appropriate disconnect
or reauthorization deadline for long-lived connections such as WebSockets.
Do not let rolling cookies, refresh tokens, local login, or alternate access
paths bypass it. Verify each application's supported settings and behavior.
Authelia session settings, access-token TTLs and ID-token TTLs **cannot enforce
an application's independent session lifetime**. This repository does not
configure applications, and does not claim that they already satisfy this rule.

## Acceptance criteria for a future strict-lifetime guarantee

Local tests verify defaults, rejection, non-mutating migration failure, example
consistency and rendering. They do not execute Authelia's session clock.
In a separately authorized disposable environment, use real login and an
independent relying party to check:

- Idle and continuously active sessions; one factor, two factors and delayed
  second-factor completion; rejection at the original deadline, including
  replay of an old cookie rather than trusting browser cookie expiry alone.
- Remember-me requests cannot extend validity; passkey first-factor cannot be
  enabled; ordinary WebAuthn 2FA remains usable without extending the deadline.
- OIDC and forward-auth rejection after expiry, then legitimate fresh login.
- Independent app sessions and their original twelve-hour deadlines, including
  activity, refresh, separate browser tabs, API and WebSocket access; fresh
  OIDC authorization may reuse a valid IdP session but not revive an expired one.
- Old-to-new configuration migration, invalidation of pre-migration IdP
  sessions and preservation of matching storage/encryption keys.

Shortened-duration QA is useful, but does not replace the requested two-hour
and twelve-hour end-to-end boundary tests. None of these live tests were run
for 0.2.1. They remain necessary for a strict-lifetime guarantee, not a blockade
on releasing the documented configuration hardening. No managed target was
accessed or changed.
