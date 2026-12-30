# Drafts: saving and replacing safely

`save_draft` creates a plain-text draft and verifies it before returning its
`email_id`, account Email `state`, and draft `revision`. `get_draft_version`
returns the current state/revision for an owned draft without returning content.
For a draft that answers an email, `in_reply_to` (its id) and `body` are enough:
the recipient, the subject with `Re: ` and the sender come from that email.
Neither tool submits mail. Existing send tools are separate; clients implementing
a draft-only workflow must not expose them.

`update_draft` **requires** `expected_state` and `expected_revision` as well as
`email_id`.
JMAP Email content is immutable ([RFC 8621 §4.1](https://www.rfc-editor.org/rfc/rfc8621.html#section-4.1)),
so an update creates a replacement and returns a **new** `email_id`; it never
patches the old subject, addresses or body. After verifying the replacement and
unchanged original, it conditionally moves the original to Trash and verifies
both again. It never permanently deletes either copy. Keep the returned new ID,
state and revision for the next generation. Original copies in Trash remain
subject to the mailbox's normal retention policy.

Only an owned From address, `$draft: true` and exclusive Drafts membership are
accepted. HTML, attachments, multipart bodies, truncated/undecodable bodies,
unsupported or duplicate headers, and part metadata that cannot be preserved
are refused before writing. The computed `htmlBody` display list may contain
only the same plain part as `textBody` (RFC 8621 §4.1.4); that is not HTML content.
The supported plain-text content, recipients,
threading fields and keywords are retained; a replacement receives a new
server-generated Message-ID. There is no new credential, privilege or server
storage.

The account state is an optimistic concurrency guard
([RFC 8620 §5.3](https://www.rfc-editor.org/rfc/rfc8620.html#section-5.3)).
Unrelated mail activity can change it too. A client may refresh the state only
when the draft revision still equals the generation it previously accepted
**and no earlier call consumed that generation with `retry_safe: false`**.
Never automatically adopt a changed revision: that may be a human edit or send.
The revision binds the account, Email ID, immutable blob, mailbox memberships
and keywords. Ownership means **any draft owned by that account**; it does not
prove an agent authored it. Autonomous clients must separately retain only IDs
they created and the unchanged generation revision. Serialize operations per
owned draft generation: hold a workflow lock from the first version read through
outcome recording. A concurrent caller must not refresh state while another
replacement is in flight. Neither state nor revision is a server-side retry or
lock ledger. The replacement receives a new `receivedAt` arrival time, which can
change client sorting; `sentAt`/Date is preserved.

Failures after creation or uncertain writes return an error with `stage`,
`original_email_id`, `replacement_email_id` when known, and `retry_safe: false`.
This permanently consumes that automation generation: record the known
replacement ID and stop automatic updates. Refreshed state never makes this
generation retryable, even when its old revision is unchanged. A human must
reconcile Drafts and Trash and explicitly accept a new generation. A lost
creation response can leave an additional draft whose ID is not yet known;
there is no automatic retry or claim of atomic multi-step replacement. A
concurrent edit after cleanup is reported as a conflict even though the old
copy is safely in Trash.

Configured audit mailboxes create audit Emails asynchronously after write tools.
Their writes can immediately stale the returned account state, or cause a
conditional retirement conflict after replacement creation. Treat these like
other account changes; never bypass preconditions or retry a consumed generation.
After both writes complete, unrelated account activity is allowed only when
both per-email revisions still match. Bodies over 512 KiB are refused before
creation. Input CRLF body lines normalize to LF per RFC 8621; lone CR and
other body controls (except LF/tab) are refused. Subjects strip leading spaces
and reject controls; empty/missing subject text is equivalent at readback.
A single bracketed reply Message-ID is normalized to its bare value. Address
arguments support bare addresses only; whitespace/display-name/group forms are
refused before creation. Blank stored From fields never fall back to the session
identity.
