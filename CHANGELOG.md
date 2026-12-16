# Changelog

All notable changes are recorded here. The project uses semantic version tags.

## 0.4.3 — 2026-12-16

### Security

- Runtime base `gcr.io/distroless/cc-debian13:nonroot` moves to the current build, fixing CVE-2026-136270 (glibc), CVE-2026-107494 and CVE-2026-124709 (OpenSSL). The v0.4.2 image failed the final Trivy image scan on these and must not be deployed; 0.4.3 carries the same code.

## 0.4.2 — 2026-12-16

### Security

- Lockfile updates for advisories published after the previous release: `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659), `url` 2.5.9 (RUSTSEC-2026-0592) where present, `quinn-udp` 0.5.16 (RUSTSEC-2026-0538) where present.

### Fixed

- Advertise RFC 9207 issuer identification and return `iss` (our issuer, never the upstream IdP's) on every `/oauth/callback` redirect, success and error. ChatGPT uses its stable callback `https://chatgpt.com/connector_platform_oauth_redirect` only for servers that do this.
- `/register` rejects an unlisted redirect URI with an RFC 7591 JSON `invalid_redirect_uri` error (was plain text, shown by ChatGPT only as "settings rejected") and logs the rejected URI. The allowlist itself stays deployment configuration.

## 0.4.1 — 2026-11-27

### Security

- Runtime base `gcr.io/distroless/cc-debian13:nonroot` moves to the Debian 13.8 build, which fixes CVE-2026-85091 (zlib, heap overflow in `gz_vacate()`) and CVE-2026-124851 (zstd, uninitialised buffer). The v0.4.0 image failed the final Trivy image scan on both and must not be deployed.

## 0.4.0 — 2026-11-27

Includes the 0.3.2 security fixes below (0.3.2 was never tagged).

### Added

- Add read-only `list_emails_since`: up to 200 compact headers per call for a
  `received_after` window (`Email/query` + `Email/get`) or for what changed
  since a saved `state` (`Email/changes` + `Email/get`), each as one JMAP
  request. `cannotCalculateChanges` falls back to the window and says so.
- Add read-only `get_emails`: up to 100 whole messages (plain-text body,
  attachment metadata) in one `Email/get`, with a per-message body cap.

## 0.3.2 — 2026-11-27

### Security

- Patch dependency advisories published after 0.3.1, which made `cargo audit`
  fail on `main`: `url` 2.5.9 (RUSTSEC-2026-0592, stack overflow in
  `Url::origin()` on nested `blob:` URLs), `quinn-udp` 0.5.16
  (RUSTSEC-2026-0538, lockfile only, not compiled in), the dev-only `rustix`
  1.1.6 (RUSTSEC-2026-0486, unsound) and `chacha20` 0.10.2, replacing the
  yanked 0.10.1.
- Ignore, with the reason recorded in `deny.toml` (and listed in
  `.cargo/audit.toml` and the new `osv-scanner.toml`), two rmcp advisories for
  code this server does not compile: RUSTSEC-2026-0457 (the OAuth *client*
  behind rmcp's `auth` feature checks host strings, not resolved addresses)
  and RUSTSEC-2026-0462 (rmcp's Streamable HTTP *clients* buffer unbounded
  bodies). Only `transport-streamable-http-server` is enabled. Also ignore the
  unmaintained notice for `chrono` (RUSTSEC-2026-0543) in `deny.toml` and
  `osv-scanner.toml`; it has no patched version.

## 0.3.1 — 2026-10-29

- Pin the official nonroot Debian 13 distroless runtime carrying fixed
  `libssl3t64` 3.5.7-1~deb13u3 for CVE-2026-84782. Keep the Rust 1.93
  build, application source, dependency lock and mandatory final-image scan.
- Do not promote 0.3.0: its tag build published an image before the final scan
  rejected the old runtime OpenSSL package. A published tag alone is not a
  successful release gate.
- Document Forge as the active release registry. No Forge push mirror is
  configured as of 2026-10-29; GHCR publishing/signing is not inferred.

## 0.3.0 — 2026-10-29

- Upgrade `sha2` to 0.11.1, `digest` to 0.11.3 and `block-buffer` to the
  patched 0.12.1 release for GHSA-qwgh-2vcv-g2f7. Keep Rust 1.93.0 and all
  advisory gates; fixed legacy token-hash vectors guard output compatibility.
- Draft schemas now reject unknown fields, including `save_draft`; callers must
  pass only declared arguments. `update_draft` is marked destructive because it
  moves the original to Trash. Auth errors retain staged draft recovery details.

- Require account state and generation revision when replacing a draft. Create
  and verify a new Email, then conditionally retain the original in Trash;
  never attempt to update immutable content or silently retry uncertain writes.
- Return verified draft state/revision from `save_draft`; add read-only
  `get_draft_version`. Refuse unsupported rich content rather than lose it.
  Existing `update_draft` clients must pass both preconditions and adopt the
  returned new Email ID. No send permission, credential or deployment changes.

## 0.2.24 — 2026-10-24

### Security

- rustls 0.23.45 -> 0.23.46 for RUSTSEC-2026-0346, -0347, -0348 and -0349.
- rustls-webpki 0.103.14 -> 0.103.16 for RUSTSEC-2026-0382 (distrusted
  intermediates could be accepted), and webpki-roots 1.0.9 -> 1.0.11 for
  RUSTSEC-2026-0381. Both sit on every outbound TLS connection: Stalwart,
  Logto and SSRF-guarded URL fetches.
- tokio 1.53.1 -> 1.53.3 for the unsound `AsyncFd` constructors
  (RUSTSEC-2026-0386). This server never calls them. 1.53.3 is the smallest
  patched release; 1.54 would also bring a timer rework and new panics, and a
  panic aborts this process.
- quinn-proto 0.11.17 -> 0.11.19 for RUSTSEC-2026-0338, -0340 and -0343. It is
  in the lockfile only and is not compiled into the binary.

### CI

- Re-pinned `dtolnay/rust-toolchain` to a `master` commit. The previous pin
  sat on upstream's force-pushed `stable` branch, so after the Forge mirror
  synced, no ref reached it and every `CI / cargo` run failed before its first
  step.

### Documentation

- Updated README, `compose.yaml` and SECURITY.md, which still named 0.2.14 as
  the current image and the only supported version.

## 0.2.23 — 2026-10-07

### Fixed

- Reclaim MCP sessions whose worker transport is gone. rmcp creates a session
  for every session-less POST and drops it without `close_session` when the
  body is not `initialize`; those dead handles counted against the cap until,
  after weeks of uptime, every new `initialize` was refused with "session cap
  reached" while `/health` stayed green. Dead sessions are now closed before
  every cap check and by a 60-second background sweeper; live sessions are
  never touched, and rmcp's 30-minute keep-alive still ends idle ones.
- Raise the session cap from 256 to 2048.

### Security

- rmcp 1.8 -> 2.2 for GHSA-9pj6-vhgr-3mwh (streamable-HTTP session-table
  leak), GHSA-33f5-2c5q-wgwj, GHSA-9g45-5xwm-f3wc and GHSA-c9xm-49cp-xcr9.

## 0.2.14 — 2026-08-20

### Fixed

- Every compose path resolved the sending identity's display name and then
  discarded it, so recipients saw a bare address: `julian@lindner.earth`
  rather than `Julian Lindner <julian@lindner.earth>`. `send_email`,
  `reply_email`, `forward_email`, `save_draft`, `update_draft`,
  `send_email_with_attachments`, and `send_email_with_url_attachment` now set
  the JMAP `EmailAddress` `name` field when the address has one on file.

  The name is only ever the one the mailbox already publishes — an
  `Identity`'s `name`, or an alias's description. It is never synthesised, and
  resolving it never changes the address. Blank and whitespace-only names are
  dropped rather than emitted. JMAP carries the display name in its own field
  and performs the RFC 5322 quoting and RFC 2047 encoding itself, so the name
  is passed through verbatim rather than pre-quoted here.

## 0.2.13 — 2026-08-19

### Fixed

- `save_draft` wrote its `from` parameter into the draft unchecked. It was the
  only compose path that skipped `resolve_submission_identity`, so a draft
  could be composed from a shared role address, or from an address the mailbox
  does not own — one click from being sent by a human in a mail client. It now
  validates identically to `update_draft`, `reply_email`, and `send_email`.

## 0.2.12 — 2026-08-19

### Fixed

- Expose the mailbox's own aliases as sendable From-addresses. `get_identities`
  returned only the 11 JMAP identities — 9 of them role addresses — and omitted
  personal aliases such as `julian@lindner.earth`, which made them unusable in
  `send_email` and `reply_email`. Two independent causes:
  - `aliases` was parsed as an object map; Stalwart's schema declares it a
    list, so alias expansion silently produced nothing.
  - `x:Account/query` and `x:Account/get` require the `sysAccountQuery` and
    `sysAccountGet` permissions, which an ordinary user's token does not carry,
    so discovery always degraded to identities-only.
- Add `JMAP_MCP_EXTRA_FROM_ADDRESSES` so an operator can declare the mailbox's
  sendable aliases without granting jmap-mcp administrative rights over the
  mail server. Creates no mailbox and no identity; submission borrows the
  personal identity while `From` carries the alias.
- Refuse role addresses (`team@`, `postmaster@`, …) as a personal `From` at
  configuration-parse time as well as at send time.
- Log the optional-capability fallback at `warn` instead of `debug`; at `info`
  log level the permanent degradation was invisible.

### Changed

- Stop hardcoding `APP_VERSION` in the Dockerfile and public CI; the scan image
  now takes its version from `Cargo.toml`, and the Dockerfile default is an
  explicit `0.0.0-dev` placeholder.
- Update README, `compose.yaml`, and the SECURITY supported-version table,
  which still instructed users to deploy 0.2.10.

## 0.2.11 — 2026-08-19

### Fixed

- Accept an OAuth native client's ephemeral loopback listener port while still
  requiring the configured loopback host, path, and query to match. This makes
  Claude Code registration interoperable without weakening HTTPS or
  private-use callback matching.

## 0.2.10 — 2026-08-19

### Security

- Hard-cap JMAP sessions, token-validation results, pending OAuth state,
  rate-limiter keys, MCP sessions, and request bodies.
- Serialize JWKS refresh and apply a global cooldown for unknown key IDs.
- Upgrade `jsonwebtoken` to fix CVE-2026-25537 claim type confusion and the
  OpenTelemetry stack to fix CVE-2026-48504 baggage allocation denial of
  service.
- Pin validated socket addresses for remote attachment fetches, reject
  reserved address space, and bypass environment proxies.
- Refresh the distroless runtime base to include Debian's fix for
  CVE-2026-45447 in `libssl3`.
- Sanitize sender-controlled bodies, metadata, structured headers, snippets,
  and filenames before returning them to an MCP client.
- Paginate whole-mailbox operations and surface partial JMAP failures.

### Changed

- Distinguish upstream JMAP authentication rejection from local token expiry.
- Resolve send identities from explicit or signed-in addresses, never server
  list order, and refuse implicit role-address sending.
- Preserve authentication, transport, and backend errors from optional JMAP
  methods instead of reporting them as unsupported.
- Return structured health status with the package version.
- Add public deployment, security, contribution, and release documentation.
- Add GitHub CI and signed GHCR releases with vulnerability scanning, SBOMs,
  and provenance attestations.

## 0.2.9 — 2026-08-18

- Update `quinn-proto` to address RUSTSEC-2026-0185.
- Add identity creation and deterministic sender selection.
- Correct resource URL and audience handling.

## 0.2.4 — 2026-06-03

- Enforce an exact OAuth redirect URI allowlist.

## 0.2.0 — 2026-06-02

- Add OAuth proxying, RFC 7591 registration shim, and RFC 9728 metadata.

## 0.1.0 — 2026-06-02

- Initial public release.
