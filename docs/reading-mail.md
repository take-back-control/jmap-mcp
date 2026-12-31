# Reading and enumerating mail

## Reading a day of mail in a few calls

`read_email` costs one tool call per message, which a daily briefing runs out
of long before it runs out of mail. Two read-only tools cover the same ground
in a handful of calls. Neither writes anything, and neither marks mail as read.

### `list_emails_since`

Compact headers, up to 200 per call, each call one JMAP request:

| argument | required | meaning |
| --- | --- | --- |
| `mailbox_id` | no | limit to one mailbox; omit for every mailbox |
| `received_after` | no | `UTCDate` or a day; mail received **at or after** this instant |
| `has_attachment` | no | only emails with attachments, with their names in `attachments`; calendar mail counts too |
| `position` | no | zero-based index for the next page of a `received_after` listing |
| `limit` | no | headers per call, `1`–`200` (default `100`) |
| `since_state` | no | the `state` an earlier call returned |

Each header carries `id`, `thread_id`, `mailbox_ids`, `from`, the first five
`to` and `cc` addresses (`recipients_omitted` counts the rest), `subject`,
`received_at`, `preview` (the first 160 characters), `keywords`,
`has_attachment`, `size_bytes`, `untrusted_content` and, when it is true,
`suspicious`. In lists and search results it covers only the text shown there and
the start of the body; `read_email` checks all it returns.

Without `since_state` it runs `Email/query` + `Email/get` (newest first) and
pages with `position` / `next_position` like `query_email_ids`. With
`since_state` it runs `Email/changes` + `Email/get` on the created and updated
ids ([RFC 8620 §5.2](https://www.rfc-editor.org/rfc/rfc8620.html#section-5.2)),
returns only what changed, lists `destroyed_ids`, and applies `mailbox_id` and
`received_after` to the changed emails (`filtered_out` counts what they
dropped). While `has_more` is true, call again with the returned `state`.

Every result carries `state`, the account's Email state. Store it and pass it
as `since_state` on the next run. In the query modes the state is read
**before** the query in the same request, so mail that arrives during the call
shows up next time rather than never; keep the value from the first page of a
walk.

If the server answers `cannotCalculateChanges` (the state is too old or
unknown), the `received_after` listing runs instead and `mode` is
`query_fallback`, with the reason in `fallback_reason`. Send `received_after`
alongside `since_state` so that fallback has a window. Any other error is
returned as an error, never as a fallback.

### `get_emails`

| argument | required | meaning |
| --- | --- | --- |
| `email_ids` | yes | 1–100 Email ids; duplicates are fetched once |
| `max_body_bytes` | no | per-message text cap, `1024`–`262144` (default `32768`); all together have at most 256 KiB |

It returns, per message, the envelope (with `reply_to`, where
`reply_email` would send the answer), `mailbox_ids`, `keywords`,
the plain-text body (wrapped, with `body_truncated` when it was cut) and
attachment metadata. A calendar file has `invitation` with its title, time,
place and organizer; up to three small ones per message are read. An email with only an HTML part is converted to text; when
its markup is longer than the cap, a second `Email/get` fetches up to 256 KiB of
it. No HTML body; `read_email` still returns that. Results keep
the order of `email_ids`; ids the server does not have are listed in `not_found`.

A typical morning: one `list_emails_since` call with the stored `since_state`
(or `received_after` = 24 hours ago on the first run), then one `get_emails`
per 100 messages that need a full read.

## Reading an attachment

`download_attachment` with `as_text: true` returns the text of a text or calendar
file, a Word, Excel, PowerPoint, OpenDocument or PDF file, 50,000 characters at a
time; pass `text_next_offset` as `text_offset` for the rest. A document is read in
a child process with an empty environment and limited time and memory, which needs
a container limit of about 512 MiB. A scanned document has no text.

## Enumerating a mailbox with `query_email_ids`

`query_email_ids` walks one mailbox and returns **only** JMAP Email ids plus
the metadata needed to ask for the next page. It issues a single `Email/query`
and never `Email/get`, so no body, subject, address or header passes through
it, and it writes nothing (`readOnlyHint: true`, `destructiveHint: false`).
Use it to size or enumerate a mailbox; use `list_recent_emails` or `read_email`
when you want content.

### Arguments

| argument | required | meaning |
| --- | --- | --- |
| `mailbox_id` | yes | the mailbox to enumerate, as an opaque JMAP Mailbox id |
| `received_after` | no | `UTCDate` or a day; matches mail received **at or after** this instant |
| `received_before` | no | `UTCDate` or a day; matches mail received **strictly before** this instant |
| `position` | no | zero-based index of the first id (default `0`) |
| `limit` | no | page size, `1`–`100` (default `50`) |
| `expected_query_state` | no | drift check; requires `expected_query_fingerprint` |
| `expected_query_fingerprint` | no | drift check; requires `expected_query_state` |

The schema is closed: any other argument is refused rather than ignored. There
is no raw JMAP filter or sort passthrough — the sort is always `receivedAt`
ascending, because position-based paging is only coherent while every page asks
the same question.

Dates are RFC 8620 §1.4 `UTCDate`: `2026-01-31T09:30:00Z`, uppercase `T`,
literal `Z`, optional fractional second of 1–9 digits. An all-zero fraction
(`.000Z`), a numeric offset, a naive local time and a leap second are each
refused with a reason. A day such as `2026-01-31` stands for its first moment in
UTC; any other value is forwarded to the backend verbatim.

### Result

| field | meaning |
| --- | --- |
| `ids` | this page's ids, in the server's order |
| `position` | the index the page actually starts at |
| `total` | total matching mail, or `null` if the backend declined to count |
| `has_more` | whether another page may follow |
| `next_position` | the `position` for the next call, or `null` when terminal |
| `query_state` | the backend's `queryState` for this query |
| `query_fingerprint` | identifies the account, filter and sort this state belongs to |

**Continue from `next_position`, never from `position + limit`.** A JMAP server
may enforce a smaller limit than you asked for (RFC 8620 §5.5), and the
difference between those two numbers is a silently skipped id.

When `total` is `null`, a short page is *not* the end: keep going until a page
comes back empty. With a `total`, the walk ends on the last full page without
spending an extra round-trip.

### The drift checkpoint

If both checkpoint fields are omitted, pagination is best-effort: it cannot
certify complete, exactly-once coverage while the mailbox changes. For checked
continuation, repeat the same mailbox and date arguments on every page and
carry both returned checkpoint fields forward; page size may change.

A mailbox can change under an enumeration. Pass the previous page's
`query_state` **and** `query_fingerprint` back on the next call and the tool
refuses to continue if the ordered set has moved, rather than splicing pages
from two different orderings into a result that looks complete:

```jsonc
// page 2, checked against page 1
{ "mailbox_id": "mb-1", "position": 50, "limit": 50,
  "expected_query_state": "<page 1's query_state>",
  "expected_query_fingerprint": "<page 1's query_fingerprint>" }
```

The two are inseparable, and sending one without the other is refused. A
`queryState` is only meaningful against the same account, filter and sort
(RFC 8620 §5.5), so a state compared without the fingerprint that identifies
*which* query it came from can match by coincidence and report a coverage
guarantee it never made. The fingerprint is a sha256 of the account id, the
canonical filter and the fixed sort; it carries no credential or session
material and is safe to store and log.

Both failures answer with JSON-RPC code `-32026` and **no ids at all**:

- `query_fingerprint_mismatch` — the checkpoint belongs to a different account,
  mailbox, date window or sort. Refused before the query is issued.
- `query_state_changed` — the same query, but the mailbox's ordering moved.
  The message names both states.

Either way the walk must restart from `position: 0`; nothing partial is
returned, and the tool never claims exact coverage across a drift.

A malformed backend response — a missing `queryState`, `position` or `ids`, a
page longer than the limit in force, duplicate or empty ids, a `total` behind
the window, or an empty page while `total` says results remain — is refused
with `upstream_response_invalid` rather than answered with a page. Each of
those shapes has a lenient reading that looks exactly like the end of a
mailbox, which is the one thing an enumerator must never be told by mistake.

### When an empty page is allowed to mean "finished"

`ids: []` is the only thing that ends an enumeration, so the tool is strict
about which empty pages it will accept as one. An empty page ends the walk when
it answers the position that was **requested**, and in exactly one other case:
the request was at or past a known `total` and the server clamped to the end of
the result set. Everything else is refused:

- an empty page at a position nobody asked for, with no `total` — there is
  nothing that could make the shift consistent;
- an empty page at a shifted position while `total` says results exist at the
  position that *was* requested;
- an empty page under a server-reported enforced `limit` of `0`, which is empty
  because of the cap rather than because of the mailbox.

A reported enforced limit *above* the requested one is fine: RFC 8620 §5.5 has
the server report the maximum it enforces, and the requested limit still bounds
the page.

Every page of a walk asks an identical `Email/query` apart from `position`:
the same `accountId` and filter, `sort` fixed to `receivedAt` ascending,
`collapseThreads: false` (sent explicitly — `true` would return one Email per
Thread, a different ordered set), and `calculateTotal: true`.
