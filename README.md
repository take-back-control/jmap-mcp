# jmap-mcp

Connects an AI assistant to a [Stalwart](https://stalw.art) mailbox over JMAP,
acting on behalf of the signed-in mailbox owner.

Part of [Take Back Control](https://github.com/take-back-control): self-hosted MCP servers
for services you run or own.

## What it can do

| Tool | Access | What it does |
|---|---|---|
| `copy_to_mailbox` | write · additive | Copy emails into a mailbox by adding it to their mailbox memberships, leaving existing memberships intact. |
| `create_identity` | write · additive | Register an additional from-address as a sending identity for this account (e.g. a personal address on another of your domains). |
| `create_mailbox` | write · additive | Create a new mailbox (folder), optionally nested under a parent mailbox id. |
| `delete_email` | write · destructive | Move emails to the Trash mailbox by id. |
| `delete_mailbox` | write · destructive | Permanently delete a mailbox (folder) by id. |
| `download_attachment` | read | Download an email attachment by its blobId, as bytes in base64 or, with `as_text`, as the text of a text, calendar, Office, OpenDocument or PDF file. |
| `empty_spam` | write · destructive | Empty the Spam mailbox: permanently destroy every message that is in no other mailbox. |
| `empty_trash` | write · destructive | Empty the Trash mailbox: permanently destroy every message that is in no other mailbox. |
| `forward_email` | write · additive · reaches others | Forward an email by id, with its attachments, to new recipients. |
| `get_account_info` | read | Return account info from the JMAP session: login email, account id, and server host. |
| `get_draft_version` | read | Read an owned draft's account state and content/metadata revision without returning its body. |
| `get_email_headers` | read | Get an email's header fields (message_id, in_reply_to, references, sent_at, subject, from, reply_to, to, cc) plus received_at, by email id. |
| `get_emails` | read | Read up to 100 emails by id in one call: headers, plain-text body (capped per message) and attachment metadata. |
| `get_identities` | read | List the email identities (from-addresses) the user can send as. |
| `get_mailbox_info` | read | Get detailed information about one mailbox (folder) by id, including role, parent, counts, sort order, and subscription. |
| `get_unread_summary` | read | Summarise unread email counts per mailbox, plus a grand total. |
| `get_vacation_response` | read | Get the current vacation auto-reply (out-of-office) setting. |
| `list_attachments` | read | List an email's attachments with blob id, filename, content type, size, and inline flag, by email id. |
| `list_emails_since` | read | List compact email headers (id, thread, from, first To/Cc, subject, received time, preview, keywords, mailboxes) in one call, up to 200 at a time. |
| `list_mailboxes` | read | List all mailboxes (folders) with their roles and unread/total message counts. |
| `list_recent_activity` | read | List mailboxes ranked by unread activity, with unread and total message counts. |
| `list_recent_emails` | read | List recent emails in a mailbox (the Inbox by default), newest first. |
| `mark_as_not_spam` | write · destructive | Mark emails as not spam by moving them back into the Inbox, replacing all existing mailbox memberships. |
| `mark_as_spam` | write · destructive | Mark emails as spam by moving them into the Junk mailbox, replacing all existing mailbox memberships. |
| `mark_read` | write · additive | Mark emails as read by adding the $seen keyword. |
| `mark_unread` | write · additive | Mark emails as unread by clearing the $seen keyword. |
| `move_to_mailbox` | write · destructive | Move emails into one mailbox, replacing all existing mailbox memberships with the target. |
| `permanently_delete_email` | write · destructive | Permanently delete emails by id. |
| `query_email_ids` | read | List JMAP Email ids in one mailbox, oldest first, one bounded page at a time. |
| `read_email` | read | Read full email details (headers, plain-text body, HTML body, attachments) by id. |
| `read_thread` | read | Read the newest emails in a thread (default 20, at most 50) by thread id, with plain-text bodies. |
| `rename_mailbox` | write · destructive | Rename an existing mailbox (folder) by id. |
| `reply_email` | write · additive · reaches others | Reply to an email by id. The answer goes to `Reply-To` when the original has one; the result names the addresses used. |
| `save_draft` | write · additive | Save a plain-text draft with bare addresses; never send. |
| `search_emails` | read | Search emails by text, sender, date, unread state and attachments, in one mailbox or all. |
| `send_email` | write · additive · reaches others | Send an email, plain-text or plain-text plus HTML. |
| `send_email_with_attachments` | write · additive · reaches others | Send a plain-text email with attachments, about 3 MB in total. |
| `send_email_with_url_attachment` | write · additive · reaches others | Send a plain-text email with one attachment fetched from a public HTTPS URL (SSRF-guarded). |
| `set_audit_mailbox` | write · destructive | Designate a mailbox to receive envelope-only audit notes for every write this server makes. Kept in memory; set it again after a server restart. |
| `set_keyword` | write · additive | Set a raw JMAP keyword (e.g. $flagged, $answered, or a custom label) on emails. |
| `set_vacation_response` | write · destructive | Set the vacation auto-reply (out-of-office). Turning it on replaces the whole setting; the one that was on comes back. |
| `subscribe_mailbox` | write · additive | Subscribe to a mailbox (folder) so it appears in subscribed-folder listings. |
| `unset_keyword` | write · additive | Clear a raw JMAP keyword (e.g. $flagged, $answered, or a custom label) from emails. |
| `unsubscribe_mailbox` | write · additive | Unsubscribe from a mailbox (folder) so it no longer appears in subscribed-folder listings. |
| `update_draft` | write · destructive | Replace an owned plain-text draft using required expected_state and expected_revision. |
| `whoami` | read | Return the authenticated user's email address and JMAP account id. |

*Access* comes from each tool's MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`). Clients use them to decide what to confirm
with you first.

Message bodies, subjects, addresses, headers and attachment names come from
senders and are treated as untrusted. Bodies are wrapped in
`<email:message trust="external">` delimiters and suspicious content is flagged.

Clients that support [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview)
show messages as a list and in full. The view is a
static page without network access; other clients get the same result as text.

More detail:

- [Drafts: saving and replacing safely](docs/drafts.md)
- [Reading and enumerating mail](docs/reading-mail.md) (`list_emails_since`,
  `get_emails`, `query_email_ids`)
- [Logto and Stalwart setup](docs/logto-stalwart-setup.md)

## Quick start

```sh
docker run --rm --platform linux/amd64 -p 3000:3000 --env-file .env ghcr.io/take-back-control/jmap-mcp:latest
```

First register the server with Logto and Stalwart, as described in the
[setup guide](docs/logto-stalwart-setup.md), then copy [`.env.example`](.env.example) to
`.env` and fill it in. [`compose.yaml`](compose.yaml) does the same with Docker
Compose. The image is `linux/amd64` only. On an ARM machine, such as an Apple silicon Mac, Docker has to emulate it.

Then add `https://<your-host>/mcp` as a remote MCP server in your client.

## Connecting a client

| Client | How |
|---|---|
| Claude (web, desktop, mobile) | Customize → Connectors → Add → Add custom connector → `https://<your-host>/mcp` |
| ChatGPT | Plugins → + → Add custom MCP server → `https://<your-host>/mcp` (OAuth) |
| Claude Code | `claude mcp add --transport http jmap https://<your-host>/mcp` |
| Other | Any client that speaks MCP Streamable HTTP |

Every client's OAuth callback must be listed in `JMAP_MCP_OAUTH_REDIRECT_URIS`.

## Authentication

OAuth 2.1 with [Logto](https://logto.io) as the identity provider. jmap-mcp
publishes RFC 9728 protected-resource metadata and acts as the authorization
server towards the client: `/authorize`, `/token` and `/oauth/callback` are
proxied to Logto. `/register` is an RFC 7591 shim. It checks the requested
redirect URIs against the allowlist and hands every client the same
pre-provisioned public Logto client (`JMAP_MCP_DCR_CLIENT_ID`). A registration
with an unlisted or missing redirect URI gets `400 invalid_redirect_uri`.

The bearer token must be a Logto JWT whose audience is the configured origin.
It is checked against Logto's JWKS and then forwarded unchanged to Stalwart,
which validates it again and maps it to one mailbox. Requested scopes:
`openid profile email offline_access`.

The server stores no mailbox passwords and has no database or volume.
Rate-limit buckets, MCP sessions, the mailbox chosen with `set_audit_mailbox`
and the time and client IP address of the last request for each token (at most
1024 tokens) are kept in memory; a restart drops them and any login in progress.

`GET /token/introspect` shows the owner of a token what the server knows about
it: `user_id`, `email`, `name`, `exp`, `token_hash` (as in the audit log),
`auth_method` and `last_used` with `at_unix` and `ip`. An unknown address there
can mean that somebody else uses the token. The endpoint needs the same
`Authorization` header as `/mcp` and does not count as a use.

With `JMAP_MCP_ALLOW_STALWART_APP_PASSWORD=true` a Stalwart app password over
HTTP Basic is accepted as well; Stalwart validates it. Stalwart then sees wrong
passwords coming from the address of jmap-mcp and can block that address for all
users. jmap-mcp therefore limits password checks (a burst of 10 and then one per
minute for each client address, 60 and then six per minute in total) and answers
429 above that. Put the address of jmap-mcp on Stalwart's list of allowed IP
addresses as well.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `JMAP_MCP_RESOURCE_URL` | yes | — | Public origin of this server and required JWT audience; a trailing `/mcp` is accepted and removed |
| `JMAP_MCP_AUTHORIZATION_SERVER` | yes | — | Logto OIDC issuer, normally ending in `/oidc` |
| `JMAP_MCP_STALWART_JMAP_BASE_URL` | yes | — | Stalwart base URL used for `/.well-known/jmap` discovery |
| `JMAP_MCP_DCR_CLIENT_ID` | for OAuth clients | unset (`/register` off) | Pre-provisioned public Logto client returned by `/register` |
| `JMAP_MCP_OAUTH_REDIRECT_URIS` | for OAuth clients | empty | Comma-separated client callback allowlist; exact match, except that loopback HTTP callbacks may use any port |
| `JMAP_MCP_ALLOWED_ORIGINS` | no | public origin + `http://localhost`, `http://127.0.0.1`, `http://[::1]` | Comma-separated browser `Origin` allowlist for `/mcp` (scheme required, `null` allowed, no port = any port) |
| `JMAP_MCP_READ_ONLY` | no | `false` | `true` offers only the tools that change nothing |
| `JMAP_MCP_TOOLS` | no | all | Comma-separated tools to offer; `*` stands for any text, as in `list_*` |
| `JMAP_MCP_DISABLED_TOOLS` | no | none | Comma-separated tools to switch off, also with `*`. Wins over the two settings above. A name that matches no tool stops startup |
| `JMAP_MCP_BIND_ADDR` | no | `0.0.0.0:3000` | Public HTTP listener |
| `JMAP_MCP_METRICS_BIND_ADDR` | no | `127.0.0.1:9090`, or `<POD_IP>:9090` | Prometheus listener; keep it internal |
| `POD_IP` | no | — | Kubernetes pod IP (IPv4 or IPv6); used for the metrics listener when the variable above is unset |
| `JMAP_MCP_RATE_LIMIT_READS_PER_MIN` | no | `60` | Per-identity read quota |
| `JMAP_MCP_RATE_LIMIT_WRITES_PER_MIN` | no | `30` | Per-identity write quota |
| `JMAP_MCP_DOWNLOAD_MAX_BYTES` | no | `5242880` | Largest attachment `download_attachment` returns |
| `JMAP_MCP_UPLOAD_MAX_BYTES` | no | `10485760` | Largest file `send_email_with_url_attachment` fetches. `send_email_with_attachments` is limited to about 3 MB instead, because an MCP request may be at most 4 MiB |
| `JMAP_MCP_TRUSTED_PROXY_HOPS` | no | `1` | Number of trusted proxies that write to `X-Forwarded-For`; `0` without a proxy. The address found this way is used for `last_used` in `/token/introspect` and to limit app-password checks. Too high a value can record an address the caller made up |
| `JMAP_MCP_EXTRA_FROM_ADDRESSES` | for aliases | empty | Extra sendable addresses as `owner@domain=address@domain`, comma- or space-separated. Aliases are not read from Stalwart, so name them here. Role addresses are refused |
| `JMAP_MCP_ALLOW_STALWART_APP_PASSWORD` | no | `false` | Also accept a Stalwart app password over HTTP Basic |
| `JMAP_MCP_STALWART_CONNECT_IP` | no | DNS | Fixed IP to dial for the Stalwart host, keeping TLS host validation |
| `JMAP_MCP_LOG_FORMAT` | no | compact | `json` for structured logs |
| `RUST_LOG` | no | `jmap_mcp=info,tower_http=info,axum=info,rmcp=warn,rmcp::service=error` | Tracing filter |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | unset (off) | Enables OTLP trace export over gRPC, `http://` or `https://`. For `https://` the certificate must come from a public CA |

A tool that is switched off is missing from the list and refused when called.

To check your settings without starting the server:

```sh
docker run --rm --platform linux/amd64 --env-file .env ghcr.io/take-back-control/jmap-mcp:latest --check-config
```

Startup fails when a required value is missing or malformed.

## Security

- **Transport:** Streamable HTTP. `Host` is checked against the public host plus
  loopback, and `Origin` against `JMAP_MCP_ALLOWED_ORIGINS`. A foreign `Origin`
  gets `403`; requests without `Origin` (non-browser clients) are accepted.
- **Logging:** method, path, status and fixed reason codes only. Never tokens, query
  strings, request bodies, message contents or personal data. The audit log
  carries hashed user and resource ids and a 16-character token hash. Do not
  set a global level such as `RUST_LOG=info` in production: the MCP SDK logs
  session ids at info, tool errors at warn and full tool results at debug.
- **Outbound fetches:** `send_email_with_url_attachment` requires HTTPS, refuses
  private and reserved addresses, pins the checked address, bypasses proxies and enforces
  `JMAP_MCP_UPLOAD_MAX_BYTES`.
- **Image:** distroless, non-root, digest-pinned base; every release image is scanned with
  Trivy before it is published.
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Operations

Health: `GET /health` (status, version). Metrics: `/metrics` on port 9090
(Prometheus; see `JMAP_MCP_METRICS_BIND_ADDR`). The default address is loopback,
which in a container is the container's own. To read the metrics from the Docker
host, set `JMAP_MCP_METRICS_BIND_ADDR=0.0.0.0:9090` and publish the port on
loopback only, with `-p 127.0.0.1:9090:9090` or the same entry under `ports` in
`compose.yaml`.

Deployment: run the image behind an HTTPS reverse proxy, pin it by digest and
keep the metrics port internal. [`compose.yaml`](compose.yaml) is a hardened
single-host example; [Logto and Stalwart setup](docs/logto-stalwart-setup.md)
covers the identity side.

## Compatibility

| | |
|---|---|
| MCP protocol | up to 2025-11-25, negotiated via `initialize`; no 2026-07-28 |
| SDK | rmcp 3 |
| Rust | 1.93 |
| Tested with | Logto (identity), Stalwart (JMAP) |

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

MIT — © 2026 Julian Lindner, as in [LICENSE](LICENSE).
