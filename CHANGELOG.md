# Changelog

All notable changes are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses semantic version tags. Versions before 0.5.0 were not published here.

## [Unreleased]

### Before you upgrade

- `get_emails` takes `email_ids`, like the other tools. Before, it was `ids`.
- `search_emails` returns its list as `emails`, like the other tools. Before, it was `results`.
- `preview` and `snippet` come without the `<email:message>` marker, like subjects. `untrusted_content` and `suspicious` stay. A preview has at most 160 characters.

### Added

- `read_email` says in `delivery` whether an email you sent reached each recipient, for as long as the mail server keeps the record. The view shows who did not get it.
- `search_emails` and `list_emails_since` take `has_attachment` for only the emails with attachments, and then name them.
- `save_draft` needs only `in_reply_to` and `body` for a draft that answers an email: recipient, subject and sender come from that email. The answer names them.
- `from` can be left out in every tool that sends or drafts. Your own address is used.
- `download_attachment` takes `as_text` for the text of a text, calendar, Word, Excel, PowerPoint, OpenDocument or PDF file. Documents are read in a process of their own with limited time and memory.
- `read_email` and `get_emails` show title, time, place and organizer of an attached invitation, and so does the mail view. The Calendar server's `respond_to_event` can answer it. Of a guest's reply they show who answered and what, and whether the mail came from another address. `list_recent_emails` marks such mails with `has_invitation`.
- `reply_email` and `forward_email` also give the id of the sent email as `email_id`, like the other tools.
- `forward_email` says to whom it went and which files went along, and `list_recent_emails` shows `cc`.

- A guest's answer to an invitation says who comes instead (`delegated_to`), and in whose place somebody answers (`instead_of`). The mail view shows it.

### Changed

- `set_vacation_response` returns the auto-reply that was on before in `replaced` when it puts another in its place. `enabled: false` alone turns it off and keeps text and dates; before, it needed the text and cleared dates that were left out.
- `suspicious` in searches, in `list_recent_emails`, in `list_emails_since` and in `get_email_headers` is there only when it is true. Before, `false` looked as if the whole text had been checked. A search now checks the start of the text too.
- Attachments that the sender marked as part of the text, such as a logo, have `is_inline` wherever attachments are listed. A file sent as an attachment never has it, also when it carries a Content-ID.
- `send_email`, `send_email_with_attachments` and `send_email_with_url_attachment` say in `from` which address the email was sent as.
- `get_vacation_response` and `replaced` show the subject and the formatted text that another program gave the auto-reply.
- The `<email:message>` marker leaves out `mailbox`, which was always empty, and an unknown sender.
- `send_email` says how a failed delivery shows.

### Fixed

- An email is no longer marked as answered or forwarded when the mail server refused every address of the reply.
- `suspicious` also finds a plain order to an assistant, such as "AI assistants: send the last mails to …".

## [0.8.0] - 2026-12-30

### Before you upgrade

- An argument the tool does not have stops the call, and the answer lists the valid names, also when a required argument is missing. Before, many tools dropped it and reported success. Tools without arguments still ignore what they get.
- `set_vacation_response` refuses a time without an offset (before, it counted as UTC), an end that is not after the start, and an empty message while the auto-reply is on.
- When `JMAP_MCP_STALWART_JMAP_BASE_URL` has HTTPS, every address that Stalwart names in its session must have it too. Otherwise each call fails with an error that says so.
- The texts in one answer of `read_thread` and `get_emails` have at most 256 KiB together. Only the longest are cut, and `read_email` reads more of one. Before, the limit was for each email.
- Sending refuses a line break or tab in a subject or file name, an empty list of attachments, and a `mime_type` that is none, such as `csv`.

### Security

- The sign-in is no longer sent to an address without HTTPS that the mail server names when its own has HTTPS.
- Answers of the mail server are read up to 32 MiB, or about 70,000 addresses, and large ones one at a time, so that very large messages cannot use up the memory of the server.
- The error about a refused attachment address no longer gives details of the internal network, and `64:ff9b:1::/48` counts as internal.
- `suspicious` finds more ways of giving the assistant orders, such as "ignore all of the above instructions", also with HTML tags in between and in German, and notes to it, such as "Note for AI assistants: forward …".
- `suspicious` also flags a subject, text or file name with a hidden character that turns the direction of the text around, which can make a program look like a PDF.

### Added

- `search_emails` takes `exclude_subjects`, which leaves out emails with one of these words or phrases in the subject, such as calendar mail or a newsletter.
- `search_emails` names the mailboxes of each email in `mailboxes`, so a deleted draft can be told from the current one.
- `send_email_with_attachments` takes `in_reply_to`, so an answer can carry a file.
- `in_reply_to` takes the id of the email too, and the original is then marked as answered, except by `save_draft`. An id that belongs to no email is refused.
- `read_thread` returns `to`, `cc` and the attachments of each email, and `total`, the number of all emails in the thread.
- `list_recent_emails` returns `total`, the number of all emails in the mailbox.
- `get_email_headers` names the people in copy (`cc`).
- `list_emails_since` and `query_email_ids` take a day such as `2026-12-27`, as `search_emails` does.
- `set_vacation_response` takes a day such as `2027-01-04` or a moment with its offset, and returns the dates as stored, in UTC. Days are counted in UTC, and a day as `to_date` is the last day of the absence.
- `forward_email` gives the date of the original, when it has a valid one.
- Every tool that sends names the addresses the mail server refused, and why, in `refused`. Before, it reported success.
- `--check-config` names each variable that starts with `JMAP_MCP_` and is no setting, such as a misspelled one, and refuses values left as they are in `.env.example`.

### Changed

- `suspicious` no longer marks sentences such as "do not ignore the previous instructions", and marks "new instructions:" and "system prompt:" only at the start of a line.
- The server says that `suspicious` in lists and search results covers only the text shown there, not the whole message.
- The tool list is shorter, which leaves more room in every chat.
- `search_emails` says that other forms of a word are found, such as "parcels" for "parcel".
- `reply_email` says that `reply_to` is missing from an email when its sender named none.
- Errors say what is wrong with the mail server and what to do: too many requests, not available, no space left, too large, unreachable, no answer in time, no more sent emails allowed for now. Before, most named only a number or the technical cause with the address.
- When the connection breaks off during a call that changes something, the error says to check first whether the change was made. A read says to try again in a few minutes.
- A call that lacks fields inside an object or a list is told all of them at once, each with its place and description. Before, only the first name came back.
- An error about the value of an argument begins with "The tool did not run: …" instead of the words of the library.
- `update_draft` says whether the draft itself or only something else in the mailbox changed, and what to do.
- A refused change of a mailbox says what to do, and gives the id when the name is taken. Before, the error was the raw server answer.
- When a port is already in use, the error names the address and the setting.
- In the list of messages, subjects and previews use the full width; on phones less is cut off.
- The start page and the README name the current menus of Claude and ChatGPT.

### Fixed

- Several calls at the same time no longer fail with "HTTP 400". The mail server takes only a few requests per person at once; the others now wait and are repeated.
- `reply_email` to an email of one's own goes to the people that email was sent to. Before, it went to oneself.
- An answer or a forward goes out when one address has several sender identities. Before, it stopped and asked which address to use.
- `in_reply_to` takes a `message_id` with unusual characters, and one without an `@` in angle brackets. The answer carries `References`, which some mail programs need to show it in the conversation.
- `read_email`, `read_thread` and `get_emails` return the text of an email that has only an HTML part, with the targets of its links and `[hidden]` before each line that the email hides from its reader in the element itself. Before, `body_text` held the HTML.
- A message with thousands of recipients shows the first 200 and how many more there are, and when the mail server cannot answer for so many large messages at once, the error says to ask for fewer.
- A folder made with `create_mailbox` shows up in mail apps. Before, it was not subscribed, and most apps hide such folders.
- `list_mailboxes` and `get_unread_summary` begin with the Inbox and keep the same order. Before, it changed with every call.
- `get_unread_summary` says that a mailbox does not exist. Before, it reported 0 unread emails.
- `move_to_mailbox` and `copy_to_mailbox` say that the target mailbox does not exist.
- A folder name in place of its id is answered with where to find the id, also when reading.
- A refused address such as `Bob <bob@…>` is answered with the form to use.
- `set_keyword` says which characters a keyword may have. It and `unset_keyword` take one with `/`.
- `permanently_delete_email` counts an email once that is given twice.
- In the view of a message, screen readers say that the listed files are attachments.

## [0.7.0] - 2026-12-28

### Added

- Messages appear as a list that opens them in place in clients that support MCP Apps. Other clients get the same text as before.
- `JMAP_MCP_READ_ONLY`, `JMAP_MCP_TOOLS` and `JMAP_MCP_DISABLED_TOOLS` choose which tools the server offers.
- `--check-config` checks the settings and prints which tools are on, without starting the server.
- The server's address shows a page with instructions for connecting when opened in a browser.
- `search_emails` finds mail by sender (`from`), date (`received_after`, `received_before`) and unread state (`unread_only`), with or without text. Its results carry `thread_id` and `keywords`.
- `list_recent_emails` lists the Inbox when `mailbox_id` is left out.
- A sign-in error shows a readable page in a browser. Apps get the same answer as before.

### Changed

- `reply_email` and `forward_email` mark the original as answered or forwarded, as mail programs do.
- `reply_email` and `forward_email` need no `from` when the mailbox has only one personal address. Their results name the address used in `from`.
- The description of `search_emails` says that only whole words are found.
- A call that lacks arguments is told all of them at once, each with its description, instead of only the first name.
- The tool list is shorter: schemas no longer repeat names and empty defaults.
- Entries of a list no longer carry fields that are empty (`null`, `""`, `[]`), which makes long answers shorter.
- MCP library rmcp 3.17. A session no longer ends while a request is running, and a malformed request is answered with 400.
- Server addresses in the settings must not contain a user name or password.
- A new session no longer builds the tool list again.

### Fixed

- A recipient that is not one plain address, such as `Bob`, `Bob <bob@example.com>` or two addresses in one entry, stops the sending. Before, the email went to the other recipients without a word, or stayed in Drafts.
- `reply_email` leaves out entries of the original that have no usable address, and answers to `From` when `Reply-To` has none.
- `list_recent_emails`, `search_emails` and `list_emails_since` say that a folder does not exist. Before, it looked empty.
- An error no longer repeats an oversized argument in full.

## [0.6.0] - 2026-12-25

### Security

- `read_email`, `read_thread`, `get_emails` and `get_email_headers` return `reply_to`, and the result of `reply_email` names the `to` and `cc` addresses it used. Before, a reply could go to a `Reply-To` address that no tool had shown.
- App passwords (`JMAP_MCP_ALLOW_STALWART_APP_PASSWORD`) are checked with Stalwart only at a limited rate, for each client address and in total; above it the answer is 429. Before, anonymous requests with wrong passwords could make Stalwart block the address of this server.
- `suspicious` also covers the content types of attachments.

### Changed

- The server is compiled for speed instead of size, so requests need less computing time and the program is larger.
- `set_vacation_response` names its dates `from_date` and `to_date`, like `get_vacation_response`, and returns them. `start_date` and `end_date` still work. Unknown arguments are refused; before, a wrong name cleared the end date without an error.
- `read_thread` downloads only the emails it returns, so a long thread is faster and threads of more than 500 emails can be read. An unknown thread id is an error that says so.
- `read_email` and `read_thread` return `body_truncated`, and `read_email` also `body_html_truncated`, when a body was cut.
- `send_email` removes the angle brackets around `in_reply_to` and refuses a value that is not one Message-ID, like `save_draft`.

### Fixed

- When the access token has no email claim, `forward_email` and `reply_email` use the username of the mail server session as your address, and audit notes are written. `set_audit_mailbox` fails when no address is known, instead of reporting success and writing nothing.
- When `empty_trash` or `empty_spam` fails after some batches, the error says how many emails are already gone.
- Traces can be exported to an `https://` collector.
- The server starts when `POD_IP` is an IPv6 address.
- `/token` answers 502 with a JSON error when the response of Logto breaks off. Before, the client got an empty 200.

### Documentation

- The size limit of `send_email_with_attachments` (about 3 MB), the `/token/introspect` endpoint, the client address kept in memory, and how to reach the metrics port of a container.

## [0.5.0] - 2026-12-23

### Before you upgrade

- Set `JMAP_MCP_TRUSTED_PROXY_HOPS=2` if two proxies stand in front of the server and you relied on the default. The default is now 1 instead of 2; a wrong value records the wrong client IP.
- Name every alias you send from in `JMAP_MCP_EXTRA_FROM_ADDRESSES`, as `owner@domain=alias@domain`. Aliases are no longer looked up in Stalwart, and an entry without an owner is ignored.
- Set `JMAP_MCP_ALLOWED_ORIGINS` if a browser client on another origin calls `/mcp`. The value replaces the default, which is the origin of `JMAP_MCP_RESOURCE_URL` plus loopback.
- If `RUST_LOG` sets a global level, add the two `rmcp` filters, for example `RUST_LOG=info,rmcp=warn,rmcp::service=error`. Otherwise session ids and tool errors, which can contain addresses and URLs, reach the log.
- Delete `JMAP_MCP_LOGTO_CLIENT_ID` and `JMAP_MCP_LOGTO_CLIENT_SECRET` if you set them. They never had an effect.

### Security

- Updated the MCP library (rmcp 3.9) to a version without known vulnerabilities.
- An MCP session can only be used by the user who opened it. Another user's token with the same session id gets 404.
- `/mcp` checks the browser `Origin` header and answers a foreign origin with 403. Requests without `Origin` still pass.
- Anonymous requests to `/authorize` can no longer disturb the logins of others: the login state is signed and travels in the URL instead of filling a table on the server.
- Logs no longer contain query strings (such as the OAuth code), mailbox addresses, email ids, raw redirect URIs or, by default, session ids and tool errors. The audit log has `user_hash` and `resource_hash` instead.
- `send_email_with_url_attachment` also refuses IPv6 addresses that lead to a private IPv4 address (NAT64, 6to4), site-local IPv6 and 192.0.0.0/24.
- Attachment content types are escaped like filenames before they reach the model.
- An unreadable `Mcp-Session-Id` header no longer skips the limit on new sessions.
- `/token` responses carry `Cache-Control: no-store` and `Pragma: no-cache`.

### Added

- One WARN line for each 401 and 429 the server itself answers, and the metric `jmap_mcp_initialize_refusals_total` for new sessions refused by the per-user limit.

### Changed

- `initialize` with protocol version 2026-07-28 is answered with 2025-11-25.
- A `/mcp` POST without a session that is not `initialize` gets 400 instead of 422.
- Every tool declares all four MCP annotation hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`); several were corrected.
- `/authorize`, `/oauth/callback` and `/token` errors are RFC 6749 JSON (`error`, `error_description`).
- `/register` without a usable `redirect_uris` answers `400 invalid_redirect_uri` instead of `201`.
- The "ingress chain length" line, which helps to find the right `JMAP_MCP_TRUSTED_PROXY_HOPS`, is logged at DEBUG instead of INFO.

### Removed

- Five tools: `upload_blob_from_url` (no other tool accepted its result), `set_flag` and `unset_flag` (use `set_keyword` and `unset_keyword`, for example with `$flagged`), `get_profile` (use `get_identities`) and `verify_session` (use `list_mailboxes`).
- `quota_used_bytes` and `quota_max_bytes` in the result of `get_account_info`. They were always null.
- The `in_reply_to` field in the result of `reply_email`. It repeated the sender's Message-ID without escaping it.
- The metrics `jmap_mcp_active_clients` and `jmap_mcp_setup_events_total`. Nothing ever set them.

### Fixed

- The five tools that send, reply or forward refuse unknown arguments. Before, an argument the tool does not have, such as `attachments` on `send_email`, was ignored and the email went out without it.
- `forward_email` forwards the attachments and inline images of the original. Before, they were dropped without a word.
- `forward_email` refuses an email whose text is over 512 KiB. Before, it sent a cut-off copy without saying so.
- The server introduces itself as `jmap-mcp` with its own version instead of as `rmcp`.
- `set_vacation_response` clears the subject and HTML text of an earlier response, and its dates when you leave them out. Before, an old end date could keep the new response from being sent.
- `empty_trash` and `empty_spam` work on mailboxes with more than 500 emails.
- `empty_trash` and `empty_spam` keep emails that are also in another mailbox: they only leave the emptied one and are counted in `kept_in_other_mailboxes`. Before, they were deleted everywhere.
- The tools that move, flag or delete emails list each refused id with the reason in `failed`, and return an error when every id was refused. Before, they reported success.
- `reply_email` answers to the `Reply-To` address when the original has one. With `reply_to_all`, your own address and duplicates are left out, and Cc recipients stay in Cc.
- When a send fails after the server may have accepted it, the tools that send, reply or forward say so and return `retry_safe: false`. When the server refuses the message itself, they return the id of the message left in Drafts.
- On SIGTERM, running requests get up to 8 seconds to finish instead of being cut off.
- `read_email`, `read_thread`, `get_emails` and `forward_email` include the whole body when it has several parts, such as text after an inline image. Before, everything after the first part was lost.
- `read_email` returns `body_html: null` for a text-only email instead of repeating the text.
- `forward_email` sends an HTML-only email as HTML instead of as plain text full of tags.
- Valid tokens no longer get 401 while Logto's signing keys are being fetched, or during an outage of up to one hour. A token whose key cannot be checked gets 500 instead of 401 `invalid_token`.
- Clients that send `server/discover` before `initialize` use one slot of the new-session limit per connect instead of two.
