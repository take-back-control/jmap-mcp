# Project Guidance

Remote MCP server bridging claude.ai to a Stalwart JMAP mailbox. Rust + axum +
rmcp. Logto validates inbound bearer tokens (JWKS); the token is passed through
to Stalwart. Stateless. See `memory/` notes for deploy/auth wiring.

## Known Pitfalls

- **ChatGPT needs RFC 9207 `iss` and an allowlisted stable callback (2026-12-16).**
  ChatGPT registers through `/register` with one redirect URI. It uses the
  stable `https://chatgpt.com/connector_platform_oauth_redirect` only when the
  AS metadata advertises `authorization_response_iss_parameter_supported: true`
  and `/oauth/callback` returns our `iss` on success and error; otherwise it
  picks a per-connection `https://chatgpt.com/connector/oauth/{callback_id}`.
  A plain-text 400 from `/register` surfaces in ChatGPT only as a generic
  "settings rejected": keep the RFC 7591 JSON `invalid_redirect_uri` body and the
  `rejected redirect_uri` log line. Never forward the upstream IdP's `iss`.

- **2026-10-29: JMAP draft content is immutable, and a successful create is
  not a successful replacement.** RFC 8621 permits only mailbox/keyword
  updates on an existing Email. Replacing a draft needs a new Email, readback
  of both copies and an account-state precondition before retiring the old
  copy. Keep the original recoverable in Trash; never destroy it as cleanup.
  A transport failure may follow a committed write, so return the known IDs
  and an explicit unsafe-to-retry outcome. Require the saved generation
  revision as well as state: refreshing state alone must not authorize a
  human edit. `src/draft_tests.rs` drives real MCP handlers against a stateful
  backend that rejects immutable updates and injects races/failures at each
  step. These tests do not establish live Stalwart acceptance. Verify with
  `cargo +1.93.0 test --all-features --locked draft_tests` before the full gate.
  Account ownership is not proof of agent authorship; workflow ID ownership
  remains a separate requirement. Do not add send grants to make drafts work.
  Per RFC 8621 §4.1.4, `htmlBody` may repeat the same `text/plain` part as
  `textBody`; inspect type and part identity, not just list emptiness. This was
  confirmed by a sanitized live metadata read on 2026-10-29. Added spam keywords
  on creation are retained; replacement must preserve the exact prior keywords.
  `retry_safe: false` permanently consumes a workflow generation, including
  after audit-mailbox state races; a refreshed state must not authorize replay.
  Reject blank From before the general identity resolver (which otherwise
  falls back to the session owner). Normalize CRLF body input to LF before
  creating: RFC 8621 requires LF in `bodyValues` readback. Verify the intended
  test count when sharing a Cargo target directory across same-name worktrees;
  use isolated targets or refresh this package's artifacts before switching.

- Pagination's unknown-total terminal page assumes the backend echoes the
  requested position. Other empty-page positions fail closed unless they are
  an exact clamp to a known total for a request already at/past that total.
  This synthetic test assumption still requires owner-authorized Stalwart
  acceptance; no live personal mailbox was read during source verification.
- Schema bounds must match runtime bounds: `Option<u32>` alone advertises
  `minimum: 0`, although a zero page limit cannot advance. The new tool uses
  explicit schema bounds 1..=100, verified through actual `tools/list`.
- To test continuation overflow, omit the fixture's total and assert the
  overflow-specific error. An inconsistent small total rejects the same reply
  earlier and can make an unexercised overflow guard look covered.

- **Never `String::truncate(n)` at a byte offset on untrusted or multibyte
  text.** `String::truncate` asserts `n` is a UTF-8 char boundary and panics
  otherwise. Release builds set `panic = "abort"` (Cargo.toml), so such a panic
  **aborts the whole process** — a one-message DoS when an email body's byte cap
  lands inside a multi-byte char (e.g. `CAP-1` ASCII bytes + `é`). Fixed by
  `truncate_text_body` in `src/mcp.rs`, which backs the index down to the
  nearest char boundary; use it for any body/text capping. (`Vec::truncate` is
  fine — it has no boundary requirement.) Found 2026-06: read_email/read_thread.

- **claude.ai connector needs DCR, Logto has none.** We front Logto: the
  protected-resource metadata advertises *jmap-mcp itself* as the auth server,
  we serve RFC 8414 metadata (authorize/token/jwks delegate to Logto) +
  an RFC 7591 `/register` shim returning a pre-provisioned Logto public-SPA
  client (`JMAP_MCP_DCR_CLIENT_ID`). See `src/oauth_metadata.rs`.

- **OAuth proxy must enforce client redirect URIs itself.** Logto only sees
  jmap-mcp's `/oauth/callback`, not the real client callback, so `/authorize`,
  `/token`, and `/register` must reject any `redirect_uri` outside the exact
  `JMAP_MCP_OAUTH_REDIRECT_URIS` allowlist. Do not rely on Logto's registered
  redirect URI policy once the transparent proxy rewrites `redirect_uri`.
  Found 2026-06: authorization-code theft via attacker-controlled callback.

- **Stalwart answers a request with *no* `Authorization` header with `200`,
  not `401`, and the body parses cleanly into `JmapSession`.** Only a *bad*
  credential gives 401. Measured on `jmap.kampong.social` 2026-08-28:

      no Authorization header   200, 1297-byte capabilities document
      garbage Basic             401
      garbage Bearer            401

  The 200 body carries `apiUrl`, `downloadUrl`, `uploadUrl`, `primaryAccounts`
  `{}` and `username` `""`, so a session fetch that forgets to attach the
  credential returns **`Ok`**, the authentication step succeeds, and the failure
  surfaces somewhere else entirely as a missing account. **"The session fetch
  returned 200" is therefore not proof of authentication**, and it is the first
  predicate anyone writing credential validation against this backend reaches
  for. Use `JmapSession::is_authenticated`: 200 **and** a non-empty `username`
  or a real entry in `primaryAccounts`.

- **A test that drives the handler through `oneshot` is the only kind that can
  see a discarded `Result`, and the router must be cloned rather than
  rebuilt.** `src/main.rs` tests build the real router and drive it, so a
  `tools/call` reaches a handler through the same door a client uses. What that
  buys: `#31` and the `body_html: None` residual from `#33` were both mutations
  that **redded nothing** against every unit test, and both red now, because the
  assertion is on what the caller receives rather than on what a function
  returns.

  Two details, and the second is the one that will bite:

  `Request::builder()` sets no `Host` on a relative URI, so every call is
  `400 Bad Request: missing Host header` until you set one.

  **Clone the router; never build a second one.** A fresh `router(cfg)` is
  identical in construction and shares **no** session manager, so `initialize`
  returns `200` with a session id and the second call answers
  `404 Session not found` — which reads as a session bug rather than as two
  routers. `Router` being `Clone` is what makes the wrong version look correct,
  because rebuilding is exactly what a careful person does to avoid shared
  state. Same shape as a fixed name in a shared namespace, except the namespace
  is one process and the two actors are two calls in one test. Mutation-checked:
  rebuilding instead of cloning reds both handler tests on
  `assertion left == right failed: tools/call transport`.

  **And this is affordable only because of the app-password path.** Auth in the
  harness is a Stalwart app password against a mock backend. Before that
  existed an authenticated handler test needed a Logto-signed JWT, so it meant
  mocking the JWKS, generating a key and signing a token. Two days of being
  careful about widening the auth surface produced the thing that makes an
  untested error path testable, and nobody planned it. **The next person
  weighing a similar widening will see the cost and not this.**

- **A mutation set that only edits function bodies cannot see whether the
  function is called.** `send_email` gained a `validate_send_bodies` guard with
  a test that exercised it and four mutations that each redded exactly one
  test. Deleting the guard's **single call site** in the handler left all 187
  green while HTML-with-empty-text sent in production. Every mutation targeted
  a function body; none targeted reachability, so the set looked thorough and
  had one whole class outside it. Found 2026-08-29 in review, not by the suite.

  The repair is structural rather than a second test to remember: the check
  moved **inside** `build_email_object`, which returns `Result`, so there is no
  call to omit and the existing test reaches it through the one path the
  handler uses. **An object builder that cannot construct an invalid object
  beats a guard somebody has to call.**

  What that still does not cover, stated because it is easy to believe
  otherwise: the handler can call the builder and **discard** the error.
  Replacing `?` with `unwrap_or_else(|_| json!({}))` reds nothing. Closing that
  needs a test that drives the handler itself, and no unit test on either
  function reaches it. Mutate the call site as well as the callee, and when a
  mutation reds nothing say so rather than dropping it.

- **A stale tool description cannot be found by anyone who has used the
  tool.** `send_email`'s read *"Send a plain-text email"* for a day after it
  gained `body_html`, so the parameter's own tool advertised that its purpose
  was impossible. It was found by the one person who could not be misled by it:
  she had already called it successfully with `body_html`, so she flagged the
  description of the tool she was **reading** and not the one she was **using**.

  A description only misleads somebody who has not already done the thing, and
  that is exactly the person who is not reviewing it. The cost is measured
  rather than argued: the same reader had, two days earlier, read `read_email`'s
  summary rather than its properties, told two people `body_html` did not
  exist, and retracted. **A description that denies a capability is worse than
  a missing feature, because a caller acts on it and stops looking.**

  So when a tool gains a parameter, re-read the description of **that** tool,
  and treat "I know it works" as the reason you are the wrong reader. Fixed in
  v0.2.21; `#33`'s own release shipped with both descriptions stale.

- **A fixture contains only what its author thought to put in it**, so a test
  on your own output confirms the cases you predicted and cannot assert the
  absence of damage you did not predict. The escaping in `read_email` was
  tested against a fixture carrying a `style` attribute and an `&` in a query
  string, both of which I had thought of. What established it was safe on real
  mail was a reader checking her own composed briefing for **"no entity
  anywhere I did not put there"** — an assertion no fixture can make.

  Worth the distinction when a change touches sender-controlled content:
  *"the styles came back"* is a predicted case, *"nothing came back that I did
  not write"* is a different claim and the stronger one.

- **A JSON shape asserted only against a hand-written fixture is not tested.**
  `aliases_of` read Stalwart's `aliases` as an object map; the real schema is a
  **list**, so `as_object()` returned `None` and the mailbox's aliases silently
  vanished — while the unit test passed, because the fixture was a map too. The
  tool reported `outcome=ok` with a plausible count throughout. When a fixture
  encodes an external API's shape, cite the vendor schema in the test, and
  accept both shapes when the cost is a two-arm match.

- **`JMAP_MCP_EXTRA_FROM_ADDRESSES` entries carry an owner, and an entry
  without one is granted to nobody.** Write `owner@domain=address@domain`. The
  owner is matched case-insensitively against the JMAP session's own
  `username`, so a caller receives only the addresses declared for the account
  it authenticated as.

  Before the owner existed the list was a flat `Arc<Vec<String>>` appended to
  **every** authenticated caller, while the other two sources of a sendable
  `From` (`Identity/get` and `principal_aliases`) were caller-scoped. So one
  account's declared alias was a sendable `From` for anybody who
  authenticated, and the config could not express *she may send as herself and
  not as him*. Found 2026-08-29 while adding a second identity, before that
  identity had a working mount.

  A bare entry is **not** an error and **not** a grant: the server starts,
  warns once per entry naming the required form, and grants it to nobody.
  Refusing to start would take a live mail server down over a config line;
  honouring it would restore the flat list. It fails closed and stays up, and
  the consequence is that the address stops being sendable until the manifest
  names its owner.

- **Optional-capability fallbacks must be logged at least at `warn`.**
  Principal alias discovery degraded to identities-only at `debug`, and prod
  runs at `info`, so the permanent failure was invisible for two releases.
  `x:Account/query` and `x:Account/get` need `sysAccountQuery`/`sysAccountGet`,
  which an ordinary user token never has, so that path always degrades — the
  addresses users send as come from `JMAP_MCP_EXTRA_FROM_ADDRESSES` instead. A
  fallback that is expected to fire still has to say so. Found 2026-08.

- **Historical mirror failure (2026-08-27): editing `.github/workflows/`
  blocked the forge→GitHub mirror.** The push mirror's GitHub PAT lacked the `workflow`
  scope, so GitHub rejects any push containing a commit that touches a workflow
  file, and it rejects the *whole* push, `main` and every tag with it. The
  forge, CI and the cluster all stay green while the public repo, GHCR and the
  SBOM fall behind; the only evidence is `last_error` on
  `GET /api/v1/repos/jlxq0/jmap-mcp/push_mirrors`.

  Live as of 2026-08-27T03:00:34Z, from `859399b` editing
  `.github/workflows/release.yml`:

      ! [remote rejected] main -> main (refusing to allow a Personal Access
      Token to create or update workflow `.github/workflows/release.yml`
      without `workflow` scope)

  Forge `main` is `236f9a6`, GitHub `main` is `0e73d2f1`, four commits behind,
  and GitHub carries 14 tags against the forge's 22.

  **The 2026-08-26 note in this file said the block was cleared, and that
  inference was wrong.** It rested on `2023000` modifying
  `.github/workflows/ci.yml` and returning 200 from GitHub's API, read as
  proof that a workflow-carrying push had succeeded and therefore that the
  scope was granted. A commit reaching GitHub says nothing about *which*
  credential put it there or what scope that credential holds today. Three
  checks that agree can all be answering a question other than the one asked.
  **Read the configured mirror and `last_error` after your own push**, rather
  than inferring it from unrelated GitHub success. On 2026-10-29 the API returned
  an empty mirror list: no current GitHub/GHCR publication or signing is proven.

- **An image can reach the registry without CI, and the ancestry gate cannot
  see it.** `v0.2.5` and `v0.2.6` are in the forge registry with no git tag
  anywhere and no Actions run that could have built them. Measured 2026-08-27:
  on 2026-08-16 the repository ran **six** Actions tasks, **all `cargo`, all
  `failure`, no `docker` job at all**, and the first `docker` job to succeed
  after 2026-08-14 was 2026-08-18T01:29:29Z, two days later. Yet the `v0.2.5`
  image was created **129 seconds** after commit `09b5f5b` and `v0.2.6` **931
  seconds** after `c0a9353`. That cadence, with CI red, is a local
  `docker build && push`.

  So the tag-ancestry gate closes tags cut off unmerged branches and closes
  nothing here: **it runs in CI, and this path never enters CI.** Anything
  holding registry push credentials can publish, and the result is
  indistinguishable in the registry from a released image. Corroborating: both
  carry **no OCI labels**, consistent with predating `0ebc967` which added the
  `LABEL` block, so there is no `org.opencontainers.image.revision` to recover.
  The only remaining route to their source is rebuilding a candidate commit and
  comparing layer digests. Tracked on issue #14.

- **Every release from `v0.1.0` to `v0.2.9` shipped a binary reporting version
  `0.0.1`.** `Cargo.toml` carried `version = "0.0.1"` from the initial commit
  until `0ebc967`, so `CARGO_PKG_VERSION` was `0.0.1` in the `User-Agent` sent
  to Logto and Stalwart, in the OTLP `service.version`, and in the `version`
  field `main.rs` serves. Verified by reading the literal out of the shipped
  binaries:

      v0.2.4  jmap-mcp/0.0.1     v0.2.7   jmap-mcp/0.0.1
      v0.2.5  jmap-mcp/0.0.1     v0.2.14  jmap-mcp/0.2.14
      v0.2.6  jmap-mcp/0.0.1     v0.2.16  jmap-mcp/0.2.16

  Fixed at `0ebc967`, which set the real version **and** added
  `test "${V#v}" = "$VERSION"` to the tag build in the same commit. **That
  check is the only thing preventing recurrence**, and it looks like ceremony
  next to a tag you just typed. Do not remove it.

- **`main` requires `CI / cargo*`, and excludes `CI / docker` on purpose.** The
  `docker` job carries `needs: cargo` (`.forgejo/workflows/ci.yml:74`), and a
  Forgejo job skipped because the job it needs failed still posts **`success`**
  to the commit status, with no docker task created for that sha at all.
  Measured here on six commits spanning 2026-08-16 to 2026-08-25 and across both
  event types: every one had `cargo=failure` beside `docker=success`, among them
  `83396b91` on `main` and `53bd20a5` on PR #10. Requiring `CI / docker` would
  therefore build a gate that a commit where nothing was built satisfies. The
  required context is a glob because the event suffix differs: a branch push
  posts `CI / cargo (push)` and a pull-request head posts
  `CI / cargo (pull_request)`. Do not tidy this up by adding `docker` to the
  required contexts; the rule shows what is required and cannot show why.

- **A pull request's `mergeable` field is not the merge gate, and it reads
  `true` when the merge is refused.** Measured 2026-08-27 on PR #13 while
  `CI / cargo` was still pending: the merge API returned **405** with
  `not allowed to merge [reason: Not all required status checks successful]`,
  and `GET /pulls/13` reported `mergeable=true` at that same moment.
  `mergeable` answers whether the branches merge without conflict, which is a
  different question from whether branch protection permits it, and it is the
  field a session naturally reads before merging. Attempt the merge and read
  the HTTP status; do not pre-check `mergeable` and conclude the way is clear.

- **`git rev-parse <annotated-tag>` returns the tag object, not the commit.**
  Every release tag here is annotated, so `git rev-parse v0.2.14` is
  `22b4507c` while the commit is `41d6c8f0`. Comparing that against a commit
  sha reports **NO MATCH for a tag that does point at it**, which is a
  confident wrong answer in the place a script decides whether a release is on
  `main`. Measured 2026-08-27. `git merge-base --is-ancestor` and
  `git log -1 --format=%H` peel on their own and are safe; `git rev-parse` and
  any string comparison built on it are not. Peel with `^{commit}` whenever the
  sha is printed, compared, or handed to another tool. Same class as the
  `mergeable` note above: a field that answers a different question than the
  one asked, in the place everyone looks.

- **A queued Actions run is invisible in the tasks API, so a pending required
  context is not evidence that no run was scheduled.** `created_at` on a task
  is when it *starts*, not when it is queued. PR #16 opened
  2026-08-27T02:27:23Z; the task list's newest entry stayed at 02:25:35 for
  eleven minutes, and its run was created at **02:38:53**, 11m30s later. The
  `macos-27`/shared runner is capacity 1 across every repository on this forge,
  so that wait is ordinary rather than a fault.

  Read as "no run exists", it produces exactly the wrong action: a second push
  to re-trigger **cancels the queued run under ref-scoped concurrency and
  requeues from the back**. That is what happened here, and the replacement did
  not start until 02:46:26. The push cost nine minutes rather than saving them.
  Before concluding a context is stuck, check `on:` for the trigger and wait
  past the queue; a run that has not started reports nothing anywhere.

- **Three further ways a gate's state stops being about the code**, all
  answered by the workflow's `on:` block and none of them by the statuses on
  past commits: a job skipped because its `needs:` failed posts `success`
  without doing the work; a workflow with no `pull_request` trigger posts
  nothing at all on a PR head; a repository with no PR history has never
  produced its PR contexts, so their absence says nothing about whether it
  would. Reading a `(push)`-only status history as evidence that a job is
  push-only is the mistake this prevents. Read `on:`.

- A cache is not capped merely because expired entries are swept at a threshold. If every entry is still live, insertion can exceed the threshold; enforce a hard bound and test it with more than the configured capacity.
- Never refresh JWKS independently for every attacker-controlled unknown `kid`. Serialize refreshes and apply a short global cooldown while preserving normal key rotation.
- Validating a URL's DNS result and then resolving it again during the request leaves a DNS-rebinding gap. Pin the validated socket addresses into the fetch client.
- Treat every sender-controlled email field as untrusted, including subjects, display names, snippets, headers, and attachment filenames—not only the message body.
- **`token_hash` in the audit log identifies a credential, not a client, and in
  this deployment it is a constant.** Every session that mounts jmap-mcp
  presents the same bearer: `honoka`, `lucy`, `mantis` and `penny` all mount it
  from `~/Smithy/<name>_agent/wt/main/src/mcp.json` (`vryan` mounts `hevy` and
  no jmap, so the check can return a negative). Measured 2026-08-27 across ten
  audit lines from three separate occasions and at least two sessions:
  **1 distinct `token_hash`, and `user` `julian@kampong.social` on all of
  them.**

  That is not wrong data; it is non-discriminating data in the shape of
  discriminating data, which is worse than an absent field. During an incident
  a reader pairs `token_hash` with `user`, sees two identical hashes, and
  concludes they have separated or joined two callers. **The field can say
  which credential was used and cannot say who used it.** Per-session
  attribution would be a bearer-per-agent decision and is not this repository's
  to make.

  **And do not repair this by pairing on `token_hash`.** The `ingress chain
  length` line carries no `token_hash`; the `audit` line does, about 24 µs
  earlier, so correlating them is an inference from adjacency rather than a
  field read, and under concurrency another request's audit line lands between
  a request's own two. Pairing on the hash looks like the fix and is not one:
  every mounting session presents the same bearer, so two concurrent requests
  carry **identical** hashes and the pairing is exactly as ambiguous as
  adjacency with the appearance of attribution added. It would pass review.
  A real fix needs a per-request correlation id, or the count folded into the
  audit event. The line is left alone on purpose: what it answers is a property
  of the deployment rather than of a request, so it needs no subject.

- **A request count in this log is not a call count.** One
  `mcp__jmap__whoami` produced **seven** authenticated requests, at
  2026-08-27T04:12:08.290281Z through .347111Z, 57 ms apart end to end. The
  `ingress chain length` line fires once per authenticated HTTP request, and
  streamable-http turns one MCP tool call into a whole exchange. Reading nine
  requests as nine actions is out by most of an order of magnitude, and the
  same applies to any rate or volume conclusion drawn from these lines.

- **The logs are JSON, so a `key=value` grep matches nothing while the pod is
  logging normally.** `JMAP_MCP_LOG_FORMAT=json` in the Deployment, and fields
  land as `"trusted_proxy_hops":2`, never `trusted_proxy_hops=2`. Measured on a
  pod mid-flight:

      grep 'trusted_proxy_hops=[0-9]'   0 matches
      grep '"trusted_proxy_hops":'      9 matches

  A zero here reads as "the feature is not running" rather than "my pattern is
  wrong", which is how it cost a fleet sweep three pods. Quote a line as it
  lands rather than as a tool rendered it: `jq -r '"a=\(.x)"'` output is a
  rendering, and pasting it into a grep is how the wrong pattern gets built.
- JMAP queries are paginated. Operations described as affecting an entire mailbox must loop until a confirming empty query and must surface partial `Email/set` failures.
- Preserve the distinction between unsupported JMAP capabilities and authentication, transport, or backend failures; never collapse every method error into “unsupported.”
- Best-effort optional JMAP methods may ignore only explicit unsupported-method/capability errors. Never swallow authentication, transport, or upstream failures as an empty optional result.
- Sender-controlled structured headers such as Message-ID, In-Reply-To, and References need the same recursive sanitization and suspicious-content checks as subjects and display names.
- DNS pinning is ineffective when an environment-configured proxy resolves the target hostname; SSRF-guarded one-off fetch clients must bypass proxies.
- **2026-10-29 — Runtime scan after publication:** 0.3.0 tag CI published its
  OCI index before Trivy blocked CVE-2026-84782 in `libssl3` 3.0.20-1~deb12u2.
  Even the current official Debian 12 distroless tag had that vulnerable package.
  Debian 13's pinned nonroot image carries fixed `libssl3t64` 3.5.7-1~deb13u3.
  A clean RustSec audit or registry tag does not cover runtime packages: require
  successful final-image HIGH/CRITICAL scanning, actual package evidence, and
  runtime compatibility before promotion. Never suppress the advisory or reuse
  the failed tag; publish a new immutable patch release.
- **`docker manifest inspect -v` on an image *index* returns an array of
  per-platform manifests, and `[0].Descriptor.digest` is not what a pod's
  `imageID` carries.** The fleet rule says to use `-v` and read
  `Descriptor.digest`, which is right for a single-manifest image and wrong
  here: every `jmap-mcp` tag is an
  `application/vnd.oci.image.index.v1+json`. Calibrated 2026-08-27 against
  `v0.2.14`, whose deployed `imageID` is known:

      pod imageID                         sha256:316e64a8…
      registry HEAD Docker-Content-Digest sha256:316e64a8…   <- match, the index
      manifest inspect -v [0].Descriptor  sha256:50831874…   <- linux/amd64 manifest

  The array holds `[linux/amd64]` and an `[unknown/unknown]` attestation entry;
  neither is the index. So the check is a registry `HEAD` on
  `/v2/jlxq0/jmap-mcp/manifests/<tag>` with the index media types in `Accept`,
  reading `Docker-Content-Digest`. That needs a **registry** token from
  `/v2/token`, not the Forgejo API token.

  This fails in the direction that looks like a rollback: comparing a platform
  manifest against a correctly deployed `imageID` reports a mismatch on a
  healthy image. It was caught only by running both methods against a tag whose
  answer was already known, which is the point of dry-running a check against
  a known state before the moment it matters.

  Why the fleet rule reads as it does: measured across six deployed MCP
  servers, `caldav-mcp`, `hevy-mcp`, `matrix-mcp`, `typst-mcp` and `m365-mcp`
  all publish a **single** manifest, where `-v` returns an object and the rule
  is correct. `jmap-mcp` is the only index among them, so the precondition had
  never been visible. That makes this repository the trap rather than the
  exception: somebody who learns "our MCP servers are single-manifest" from the
  other five and applies it here gets a confident mismatch on a correctly
  deployed image, which is the sentence that triggers a rollback. Do not
  "simplify" this entry back to the fleet form.

  **The shape is also a provenance signal, which is a second use for the same
  fact.** Every image this repository's CI builds is an index, because the
  `buildctl` path attaches an attestation. So a **single-manifest** `jmap-mcp`
  image did not come out of `.forgejo/workflows/ci.yml`. `v0.2.5` and `v0.2.6`
  are single manifests, and that is a third independent signal beside their
  absent OCI labels and the absence of any Actions run that could have built
  them (issue 14). None of the three shares a failure mode with the others,
  which is what makes them corroboration rather than one observation counted
  three times.
- **Attributing an image by rebuild-and-compare: the binary's `sha256` is the
  only comparison that means anything.** Used 2026-09-02 to recover the source
  of `v0.2.5` and `v0.2.6` (issue 14). Four things about the method, three of
  which cost a wrong claim first.

  **Compare the extracted binary, not the layer digest.** A `COPY` layer's
  digest is over a tar carrying mtime, uid, gid and mode per entry, so a
  byte-identical binary can land in a layer with a different digest for reasons
  unrelated to the compiler. That is a false negative built into the
  comparison.

  **A matching *config* digest means the build did not happen.** It is the
  inverse of how it first looked. The config is a document carrying per-layer
  wall-clock times: `v0.2.5`'s has **23 history entries each with its own
  `created`**, and the image itself `created 2026-08-16T09:31:54Z` against a
  rebuild's `2026-09-02T02:26:59Z`. So an honest rebuild changes it **by
  construction**, and a match can only happen when the layers *are* the
  originals. **It is a cache detector, not a provenance check.**

  **A rebuild identifies a tree, not a commit.** `8555a9c` and `c0a9353` share
  tree `29637c1`, so `v0.2.6` is attributable to that tree and to neither
  commit individually. Check `git rev-parse <a>^{tree}` against `<b>^{tree}`
  before building, because nothing in the output says so afterwards and the
  obvious write-up names one commit and is overprecise.

  **Use `--no-cache`, and check the duration.** On a machine that has built the
  image before, `docker build` reproduces nothing: the first candidate run
  finished `rc=0 after 2.5s` against a genuine 79.4s, with the dep stub and the
  source compile both `CACHED`. **A cache hit and a reproduction have the same
  output and the same exit code**, so the duration is the only in-band signal,
  and it is recorded in `~/Library/Logs/mantis-build-slot.log` rather than on
  the wrapper's stderr, which is always empty. Read `Compiling jmap-mcp` and
  the `CACHED` lines too.

- **A dry run against a known state validates the method, not the
  application.** The calibration for the above was `v0.2.14`, a pair whose
  answer was already known, and it genuinely compiled and matched. **It could
  not have caught the cache fault, because the property that made it honest is
  the property the real subject lacked**: CI built `v0.2.14`, so this machine
  held no cache for it, while `v0.2.5` and `v0.2.6` were built here and their
  layers were sitting in 93 GB of it.

  So the two differ wherever the known state and the subject differ, and
  pointing a check at a state where you know the answer does not guard the run
  that matters. **The instrument for the application is the cost of the run.**

- **Ask of any second comparison what would have to be true for it to disagree
  with the first.** If the answer is nothing, it is not a second comparison.
  The config digest was offered as independent corroboration of a cache-hit
  match, and it **can only pass in exactly the case it was offered to rule
  out**. Two signals that fail together are one signal, and this recurred
  inside the correction to the thing it was correcting.

- A shell-level `RUSTUP_TOOLCHAIN` overrides `rust-toolchain.toml`. Verify the exact MSRV in CI, and pair version-new Clippy allowances with `unknown_lints` so the pinned compiler can still build.
- **`RUSTUP_TOOLCHAIN` unset is not enough: mise's `rustc` shim resolves
  `stable` and ignores `rust-toolchain.toml`.** Measured 2026-08-27 with
  `RUSTUP_TOOLCHAIN` unset, `rust-toolchain.toml` pinning `1.93.0` and
  `.forgejo/workflows/ci.yml:35` pinning `1.93.0`: `rustc --version` reported
  **1.98.0**, resolved through `~/.local/share/mise/shims/rustc`. So a local
  green can be on the wrong compiler with every visible signal agreeing, which
  is the opposite direction from the env-var route above and needs no
  misconfiguration to happen. Run `cargo +1.93.0 …`, and read the pin out of
  `git show origin/main:.forgejo/workflows/ci.yml` rather than assuming it.
  The specimen: `clippy::naive_bytecount` rejected the first spelling of
  `xff_entry_count`. That lint fires on 1.93.0 and the 1.98.0 shim would have
  passed it straight to CI.
- **2026-10-29: RustSec and GitHub's advisory databases are not identical.**
  `cargo audit` passed while OSV blocked `block-buffer` 0.10.4 under
  GHSA-qwgh-2vcv-g2f7. The released repair is `sha2` 0.11.1 → `digest`
  0.11.3 → `block-buffer` 0.12.1, compatible with pinned Rust 1.93.0.
  Qualify the whole chain with `cargo +1.93.0 tree --locked -i block-buffer`,
  the full locked suite, fixed SHA-256 output vectors, and both RustSec/OSV
  gates. The release abort-on-panic setting and possible non-reachability do
  not waive the advisory. Keep the gate intact and inspect all lockfile edges.

- **Application tests do not clear dependency advisories.** The transitive
  `rustls` 0.23.43 pin carried RUSTSEC-2026-0285 (TLS 1.3 handshake messages
  accepted across encryption-level boundaries) despite passing application
  tests. Repair: `cargo +1.93.0 update -p rustls --precise 0.23.45`, then fresh
  RustSec/OSV audits and the full locked suite. This repairs the dependency;
  the application tests do not reproduce the upstream TLS exploit.
  Inspect the entire lock diff: this update also re-resolved `tempfile`'s
  unrelated `getrandom` edge; retaining the original edge passes `--locked`.
  It recurred in 0.2.24: `cargo update -p rustls …` moved the same
  `getrandom` edge again, and `cargo update -p tokio` moved the `windows-sys`
  edges of `errno`, `quinn-udp`, `rustix` and `tempfile`. Expect it on every
  targeted update, not once.
  CI runs `cargo deny check bans licenses sources`, not its advisory checks;
  bare `cargo audit` permits the existing chacha20 yanked warning. Report
  that warning explicitly, without treating it as a new waiver or suppressing
  vulnerabilities. Runtime image scanning remains a separate release gate.
- Docker Buildx and raw `buildctl` use different attestation flags. Buildx accepts `--attest`; `buildctl build` requires frontend options such as `--opt attest:sbom=` and `--opt attest:provenance=mode=max`.
- Native OAuth clients can select an ephemeral loopback listener port even when given a preferred port. Match allowlisted loopback HTTP callbacks on the exact host, path, and query while permitting only the port to vary; keep HTTPS and private-use callbacks exact.
- A hand-written loopback host check compares parsed hosts, not the text the client sent. The WHATWG URL parser canonicalizes `127.1` and `0177.0.0.1` to `127.0.0.1` and normalizes `/x/../cb` to `/cb`, so those match a `127.0.0.1` entry; `[::ffff:127.0.0.1]` and `/%63b` do not normalize and are rejected. Enumerate loopback hosts against `Url::host_str()` output, and assert the accepted and rejected spellings rather than reasoning about them.
- Relaxing the redirect port must key off the allowlist *entry's* scheme, not only the request's. Checking only the request lets an allowlisted `https://localhost:8443/cb` be satisfied by `http://localhost:*/cb`, putting the authorization code on the wire in cleartext.
- A defence-in-depth guard that no mutation can turn red is not dead code, but nothing will tell you it broke. Say so in a comment where it lives, or a later reader deletes it as redundant.

- **Every way a paginated walk goes wrong here produces the same output: a
  short answer that looks finished.** Found across `query_email_ids`
  (2026-09-15), where each of these was written, tested and green before the
  next one was noticed. They are one failure mode with five causes, and the
  reason to list them together is that the *symptom never varies*: ids come
  back, the walk stops, and nothing anywhere says it stopped early.

  - **`position + limit` is not the next position.** RFC 8620 §5.5 lets the
    server enforce a smaller `limit` and report the one it used. Continue from
    the position it reported plus the ids it actually returned. A backend
    enforcing 20 against a requested 50 exposes this gap; the regression test
    rejects a mutation that advances by the requested page size.
  - **A short page is only the end when you have a `total`.** `calculateTotal`
    is a request the server may ignore, and then the sole proof of the end is
    an empty page. "No total means no more" returned exactly half of a
    100-message mailbox, green against every other test in the suite.
  - **A backend response missing a mandatory field must fail, not default.**
    `queryState` absent returned a *successful* page carrying
    `"query_state": ""` — a checkpoint token a caller stores and passes back.
    `ids` absent reads as an empty page, which is the end of the walk. Require
    `accountId`, `queryState`, `position` and `ids`; check the count against
    both limits, the position against the one asked for, and `total` against
    the window handed out.
  - **A `queryState` compared without knowing which query it came from can
    match by coincidence**, and then the tool reports a coverage guarantee
    nobody made. Bind the state to a fingerprint of account + filter + sort and
    refuse unless both are present. The test that matters is two *different*
    mailboxes on one server, where the bare state strings are equal.
  - **A `UTCDate` compares lexically only until somebody sends a fraction.**
    `…00:00:00Z` sorts *after* `…00:00:00.5Z` as text and comes before it in
    time, so a string compare refuses ordinary windows and accepts backwards
    ones. A backwards window is not an error at the backend: it comes back
    empty, indistinguishable from a window with no mail in it. Parse to
    `(y, m, d, h, min, s, nanos)` and compare that; send the caller's own
    spelling on to JMAP rather than a normalisation of it.

  The regressions drive real `tools/call` requests. Whole-enumeration checks
  compare every expected id, once and in order, to catch silent truncation;
  focused rejection tests also check that malformed pages and stale
  checkpoints never reach the caller as successful partial answers.

- **Validate a paginated reply against the window you *asked* for, never
  against the window it reports.** The reported position is the half of the
  exchange under test; anchoring a check on it lets the reply certify itself.
  Three replies got through `query_email_ids`'s response validation this way
  and were caught in review (2026-09-15), each answering a request for
  `position: 0` of a hundred-message mailbox with
  `isError: false, ids: [], has_more: false, next_position: null`:

      request position 0, limit 50 -> reply position 100, total 100, ids []
      request position 0, limit 50 -> reply position 100, no total,  ids []
      request position 0, limit 50 -> reply position 0,   no total,  ids [], limit 0

  The validation that missed them was **written for this exact class** and
  still had a hole in each of three places, all the same mistake:

  - the position-agreement check was conditioned on `!ids.is_empty()`, to
    allow a clamp past the end. That exempts precisely the case where being
    wrong is unrecoverable: a mismatched position *with* ids is a gap a caller
    may notice, and a mismatched position with **no** ids is the end of the
    walk. An empty page is the one reply that means "stop".
  - the no-progress check compared `reported_position < total`, and
    `position: 100, total: 100` passes that while having skipped all hundred.
    It must be `requested_position < total`.
  - an enforced `limit: 0` passed `returned > enforced` (0 > 0 is false). A
    zero cap makes an empty page mean nothing at all, in the shape of a
    finished walk.

  The rule that closes all three: **an empty page may only end an enumeration
  when it answers the window that was requested** — or is a clamp at the end
  of a *known* total, for a request at or past that total. With no `total`,
  a shifted empty reply can never be read as an end. Keep positive controls
  beside it (the legitimate clamp, the same-position empty page) or the fix
  turns into a tool that cannot finish a mailbox.

- **A mock that pre-sorts its fixture grades a sort argument it never reads.**
  `QueryBackend` held its synthetic mail in `receivedAt` order and sliced it,
  so it answered identically whether the handler sent `sort`, sent a different
  one, or sent none. The equal-date tie-order test — whose whole purpose is to
  rule out a locally invented ordering — passed against a handler sending no
  sort at all, and **no mutation redded it**. Found in review 2026-09-15.

  A fixture that already satisfies the property under test cannot test it. The
  repair is both halves, because they fail differently: the mock now answers
  `unsupportedSort` / `invalidArguments` for anything it does not implement
  (RFC 8620 §5.5 provides those errors for exactly this), **and** a test
  asserts the captured request object whole against a literal — accountId,
  filter, sort, `collapseThreads`, per-page position and limit,
  `calculateTotal` — so a field that stops being sent is as visible as one
  whose value changed. Mutation-checked: dropping the sort now reds 27 tests
  where it previously redded none.

## Where fleet facts live

- **Which sessions mount this server is answered by
  `~/Smithy/<name>_agent/wt/main/src/mcp.json`**, moved there under
  `jlxq0/mantis#122`. They are in neither `~/.claude.json` nor any project
  `.mcp.json`. On 2026-08-27 three sweeps of those two locations returned
  nothing while four sessions (`honoka`, `lucy`, `mantis`, `penny`) mounted
  jmap-mcp and `vryan` did not, which makes `vryan` a usable negative control.
  **A sweep returning zero is the expected result of looking in the wrong
  place, not evidence that nothing mounts the server**, and the two are
  indistinguishable from the output. Read the `mcpServers` keys, never the
  `headers` values.

## CI / deploy

- Forgejo Actions (`.forgejo/workflows/ci.yml`) build and scan the
  `linux/amd64` image, attach SBOM/provenance attestations, and publish
  `forge.oddie.app/jlxq0/jmap-mcp:vX.Y.Z` for a matching version tag.
- GitHub Actions (`.github/workflows/`) define equivalent public CI and signed
  GHCR publishing, but the push-mirror list is empty as of 2026-10-29. Treat
  that path as unavailable until an actual synced tag and successful workflow
  are verified. Forge CI and its image attestations are the active release path.
- Live deployment is GitOps-managed by ArgoCD on **Fondue**, namespace
  `jmap-mcp`. The manifest is `clusters/fondue/jmap-mcp/deployment.yaml` in the
  `oddie-apps/platform` repository, and images are pinned by tag **and digest**. Never use `kubectl set image`;
  update the platform repository and wait for the `jmap-mcp` Argo application
  to report `Synced` and `Healthy`.
