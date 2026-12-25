# jmap-mcp

Rust (`axum` + `rmcp`) streamable-HTTP MCP server for a Stalwart mailbox over
JMAP. It validates the caller's Logto token and forwards the same token to
Stalwart. It has no database and stores no credentials.

## Verification

```sh
cargo +1.93.0 fmt --all --check
cargo +1.93.0 clippy --all-targets --all-features --locked -- -D warnings
cargo +1.93.0 test --all-features --locked
cargo deny check
```

Name the toolchain: `RUSTUP_TOOLCHAIN` and some version managers override
`rust-toolchain.toml`. For a Clippy lint newer than 1.93, put
`#[allow(unknown_lints)]` before the specific `#[allow]`.

## OAuth rules

- Logto has no dynamic client registration. This server therefore acts as the
  authorization server: `/register` returns a fixed public client, and
  `/authorize`, `/token` and `/oauth/callback` are proxied.
- Logto sees only our `/oauth/callback`. `/register`, `/authorize` and `/token`
  must themselves refuse a `redirect_uri` outside `JMAP_MCP_OAUTH_REDIRECT_URIS`.
- Redirect URIs match exactly. Only `http` loopback entries ignore the port
  (RFC 8252 §7.3). Decide by the scheme of the allowlist entry, not of the
  request, and compare hosts as `Url` parses them.
- ChatGPT uses its stable callback only when the metadata advertises
  `authorization_response_iss_parameter_supported` and `/oauth/callback` returns
  our `iss` on success and error. Never forward Logto's `iss`.
- `/register` refuses a redirect URI with the RFC 7591 JSON error
  `invalid_redirect_uri` and a log line; clients show little else.
- The `kid` of a token is chosen by the caller. Keep JWKS refreshes
  single-flight and at most one per minute, failed ones included.
- Stalwart answers a request without an `Authorization` header with 200 and an
  empty session. A 200 is not proof of a valid credential; use
  `JmapSession::is_authenticated`.

## Untrusted input

- Every field a sender controls is untrusted: body, subject, display names,
  previews, attachment names and types, `Reply-To`, `Message-ID`, `In-Reply-To`,
  `References`. Escape it and include it in `suspicious`. Judge the raw text,
  then escape.
- Never call `String::truncate` with a byte offset on such text. It panics inside
  a multi-byte character, and release builds abort on panic. Use
  `truncate_at_char_boundary`.
- URL fetches pin the address that was checked and bypass proxies. A second DNS
  lookup, or a proxy doing it, would defeat the check.
- Show the caller where a reply will go: `Reply-To` can differ from `From`.
- A body that was cut needs a flag in the result, also when the server cut it.

## Limits and logs

- A caller who is not authenticated yet needs a limit before a request goes to
  Stalwart. Stalwart sees only the address of this server.
- A map that callers can grow needs a hard cap. Removing expired entries is not a
  bound. Test it with more entries than the cap.
- The audit log carries hashes, never addresses or ids. `token_hash` names a
  credential, not a client. One tool call is several HTTP requests.

## JMAP rules

- Continue a listing from the reported position plus the number of ids returned,
  never from `position + limit`: the server may use a smaller limit.
- Check a page against the position that was requested, not the one it reports.
  An empty page ends a listing only when it answers the requested position, or
  when the request was at or past a known `total`.
- Without a `total`, a short page is not the end. A response without `accountId`,
  `queryState`, `position` or `ids` is an error.
- Compare a `queryState` only together with the fingerprint of its query. Compare
  `UTCDate` values as times, not as text.
- A tool that acts on a whole mailbox repeats until a query comes back empty.
- Apply a limit before bodies are fetched, not to the response.
- `Email/set` `destroy` removes an email from every mailbox it is in.
- `Foo/set` reports refusals in `notCreated`, `notUpdated` or `notDestroyed`, not
  as an error. Pass them on.
- Treat only `unknownMethod` and `unknownCapability` as "not supported". Never hide
  an authentication, transport or server error behind an empty result.
- `htmlBody` of a text-only email repeats the `text/plain` part. Look at the part's
  type, not at whether the list is empty.

## Sending and drafts

- Never pick a From address by list order, and never send as a role address.
- An entry in `JMAP_MCP_EXTRA_FROM_ADDRESSES` counts only for its owner, compared
  with the username Stalwart reports. One without an owner is logged and ignored.
- After a lost response the server may have sent the email. Return
  `retry_safe: false` and never retry.
- Draft content is immutable (RFC 8621). `update_draft` creates a new email, reads
  both back, then moves the old one to Trash. It never deletes. It requires
  the account state and the draft revision; a new state alone must not let it
  overwrite a human edit. See [docs/drafts.md](docs/drafts.md).

## Tools and tests

- A new or changed argument needs a new look at the description of its tool.
  The schema must state the same bounds as the code.
- A tool that writes refuses unknown arguments when a dropped one would change
  the result, and uses the field names of the tool that reads the same setting.
- An error after part of the work is done says how much was done.
- Set all four annotation hints. Tests compare them with `EXPECTED_TOOL_HINTS` and
  the README table.
- Test through the router (`call_tool`), so a dropped error is seen. Clone the
  router between requests; a second `router(cfg)` has its own sessions.
- A mock must refuse arguments it does not implement, and at least one test must
  compare the whole request that was sent.

## CI and releases

- Require the `cargo` check for merging, not `container`: a job that is skipped
  because `cargo` failed can count as passed.
- When the image scan fails on OS packages, move the base image to a newer
  digest. Do not add ignores.
- `cargo update -p` can move unrelated packages as well. Read the whole
  `Cargo.lock` diff.
- `git rev-parse <tag>` returns the tag object of an annotated tag. Use
  `<tag>^{commit}` to compare it with a commit.
- Release: set the version in `Cargo.toml` and `CHANGELOG.md`, then push a
  `vX.Y.Z` tag on `main`. The tag must equal the `Cargo.toml` version. The Release
  workflow scans and publishes the image and creates the GitHub release.
