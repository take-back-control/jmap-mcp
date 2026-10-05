//! Handler-level tests for acting on a shared account and writing on behalf
//! of its owner.
//!
//! The scenario is the delegate one: Lucy authenticates as herself, and
//! Julian's account appears in her JMAP session because he shared it. Every
//! test drives a real `tools/call` through the router built by
//! `crate::tests`, and asserts on the JMAP requests the backend received as
//! well as on what the caller got back, because "which account did this
//! touch" is a property of the request and not of the result.
//!
//! The backend is synthetic. Its session shape follows RFC 8620 §2
//! (`accounts` with `isPersonal`, `isReadOnly`, `accountCapabilities`) and
//! its mailbox rights RFC 8621 §2 (`myRights`). With `shared_is_member:
//! false` it also models one rule read from Stalwart's source (commit
//! `6cf6f3c6`, `crates/jmap/src/api/request.rs`): `Identity/get` and
//! `EmailSubmission/set` call `assert_is_member`, which admits only the
//! login's own account, a group it is `member_of`, or the `Impersonate`
//! permission, so a mailbox shared by ACL alone answers `forbidden` there
//! while its session entry still advertises submission and `isReadOnly:
//! false` (`crates/jmap/src/api/session.rs`). That is source reading, not a
//! live measurement: owner-authorised acceptance against the server is
//! still required.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};

use crate::tests::{call_tool, harness_config};

const LUCY: &str = "lucy@lindner.earth";
const JULIAN: &str = "julian@kampong.social";
const OWN: &str = "acct-lucy";
const SHARED: &str = "acct-julian";

/// How Julian's shared account looks to Lucy's login.
#[derive(Clone)]
struct DelegateBackend {
    base: String,
    shared_read_only: bool,
    shared_submission: bool,
    /// `Ok(identities)` or `Err(jmap error type)` for `Identity/get` on the
    /// shared account.
    shared_identities: Result<Vec<Value>, &'static str>,
    /// Whether Lucy is a member of Julian's account in Stalwart's sense
    /// (own account, group `member_of`, or `Impersonate`). `false` is the ACL
    /// share: `Identity/get` and `EmailSubmission/set` there are `forbidden`.
    shared_is_member: bool,
}

impl DelegateBackend {
    fn new(base: &str) -> Self {
        Self {
            base: base.to_owned(),
            shared_read_only: false,
            shared_submission: true,
            shared_identities: Ok(vec![
                json!({ "id": "id-julian", "email": JULIAN, "name": "Julian" }),
            ]),
            shared_is_member: true,
        }
    }

    fn session(&self) -> Value {
        let mut shared_caps = json!({ "urn:ietf:params:jmap:mail": {} });
        if self.shared_submission {
            shared_caps["urn:ietf:params:jmap:submission"] = json!({});
        }
        json!({
            "apiUrl": format!("{}/jmap/", self.base),
            "downloadUrl": format!("{}/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}", self.base),
            "uploadUrl": format!("{}/upload/{{accountId}}/", self.base),
            "username": LUCY,
            "primaryAccounts": {
                "urn:ietf:params:jmap:mail": OWN,
                "urn:ietf:params:jmap:submission": OWN
            },
            "accounts": {
                OWN: {
                    "name": LUCY, "isPersonal": true, "isReadOnly": false,
                    "accountCapabilities": {
                        "urn:ietf:params:jmap:mail": {},
                        "urn:ietf:params:jmap:submission": {}
                    }
                },
                SHARED: {
                    "name": JULIAN, "isPersonal": false,
                    "isReadOnly": self.shared_read_only,
                    "accountCapabilities": shared_caps
                }
            }
        })
    }

    fn answer(&self, name: &str, args: &Value, call_id: &str) -> Value {
        let account = args["accountId"].as_str().unwrap_or_default();
        let prefix = if account == SHARED { "julian" } else { "lucy" };
        let error = |kind: &str| json!(["error", { "type": kind }, call_id]);
        match name {
            "Mailbox/get" => json!(["Mailbox/get", { "accountId": account, "list": [
                { "id": format!("{prefix}-inbox"), "role": "inbox", "name": "Inbox",
                  "myRights": { "mayReadItems": true, "mayAddItems": true, "maySubmit": account == OWN } },
                { "id": format!("{prefix}-drafts"), "role": "drafts", "name": "Drafts",
                  "myRights": { "mayReadItems": true, "mayAddItems": true, "maySubmit": account == OWN } },
                { "id": format!("{prefix}-sent"), "role": "sent", "name": "Sent",
                  "myRights": { "mayReadItems": true, "mayAddItems": false, "maySubmit": false } }
            ] }, call_id]),
            "Identity/get" | "EmailSubmission/set"
                if account == SHARED && !self.shared_is_member =>
            {
                error("forbidden")
            }
            "Identity/get" if account == OWN => json!(["Identity/get", { "list": [
                { "id": "id-lucy", "email": LUCY, "name": "Lucy" }
            ] }, call_id]),
            "Identity/get" => match &self.shared_identities {
                Ok(list) => json!(["Identity/get", { "list": list }, call_id]),
                Err(kind) => error(kind),
            },
            "Email/get" => json!(["Email/get", { "accountId": account, "list": [{
                "id": "email-1",
                "from": [{ "email": "nat@example.test", "name": "Nat" }],
                "to": [{ "email": JULIAN }],
                "subject": "Dinner",
                "messageId": ["parent@example.test"],
                "references": ["root@example.test"],
                "textBody": [{ "partId": "b", "type": "text/plain" }],
                "bodyValues": { "b": { "value": "Are you free?" } },
                "attachments": [{ "blobId": "blob-1", "name": "menu.pdf",
                                  "type": "application/pdf", "size": 10 }]
            }] }, call_id]),
            "Email/set" => {
                let mut payload = json!({ "accountId": account });
                if let Some(create) = args["create"].as_object() {
                    let created: serde_json::Map<String, Value> = create
                        .keys()
                        .map(|k| (k.clone(), json!({ "id": format!("{prefix}-email-new") })))
                        .collect();
                    payload["created"] = Value::Object(created);
                }
                if let Some(update) = args["update"].as_object() {
                    let updated: serde_json::Map<String, Value> =
                        update.keys().map(|k| (k.clone(), Value::Null)).collect();
                    payload["updated"] = Value::Object(updated);
                }
                json!(["Email/set", payload, call_id])
            }
            "EmailSubmission/set" => {
                json!(["EmailSubmission/set", { "created": { "sub": { "id": "sub-1" } } }, call_id])
            }
            // An ordinary user token may not read principals; the server
            // already degrades this to identities-only.
            n if n.starts_with("x:") => error("forbidden"),
            _ => error("unknownMethod"),
        }
    }
}

impl wiremock::Respond for DelegateBackend {
    fn respond(&self, req: &wiremock::Request) -> wiremock::ResponseTemplate {
        use wiremock::ResponseTemplate;
        if req.method.as_str() == "GET" {
            return ResponseTemplate::new(200).set_body_json(self.session());
        }
        let body: Value = serde_json::from_slice(&req.body).expect("JMAP request body is JSON");
        let mut responses = Vec::new();
        for call in body["methodCalls"].as_array().cloned().unwrap_or_default() {
            let name = call[0].as_str().unwrap_or_default();
            let call_id = call[2].as_str().unwrap_or_default();
            responses.push(self.answer(name, &call[1], call_id));
        }
        ResponseTemplate::new(200).set_body_json(json!({ "methodResponses": responses }))
    }
}

async fn start(configure: impl FnOnce(&mut DelegateBackend)) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};
    let server = MockServer::start().await;
    let mut backend = DelegateBackend::new(&server.uri());
    configure(&mut backend);
    Mock::given(method("GET"))
        .and(path("/.well-known/jmap"))
        .respond_with(backend.clone())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/jmap/"))
        .respond_with(backend)
        .mount(&server)
        .await;
    server
}

/// Every JMAP method call the backend received, in order.
async fn calls(server: &wiremock::MockServer) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for req in server.received_requests().await.unwrap_or_default() {
        if req.method.as_str() != "POST" {
            continue;
        }
        let body: Value = serde_json::from_slice(&req.body).expect("JSON body");
        for call in body["methodCalls"].as_array().cloned().unwrap_or_default() {
            out.push((
                call[0].as_str().unwrap_or_default().to_owned(),
                call[1].clone(),
            ));
        }
    }
    out
}

fn calls_named<'a>(calls: &'a [(String, Value)], name: &str) -> Vec<&'a Value> {
    calls
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, a)| a)
        .collect()
}

/// The single created `Email` object across all `Email/set` calls.
fn created_email(calls: &[(String, Value)]) -> (String, Value) {
    let created: Vec<(String, Value)> = calls_named(calls, "Email/set")
        .into_iter()
        .filter_map(|a| {
            let obj = a["create"].as_object()?.values().next()?.clone();
            Some((a["accountId"].as_str()?.to_owned(), obj))
        })
        .collect();
    assert_eq!(
        created.len(),
        1,
        "exactly one email created, got: {calls:?}"
    );
    created.into_iter().next().expect("one")
}

/// The invariant the whole feature exists for: no message is ever created
/// `From:` the principal without a `Sender:` naming the person who sent it.
fn assert_never_silently_from_principal(calls: &[(String, Value)]) {
    for args in calls_named(calls, "Email/set") {
        for obj in args["create"]
            .as_object()
            .into_iter()
            .flat_map(|c| c.values())
        {
            let from_principal = obj["from"].as_array().into_iter().flatten().any(|a| {
                a["email"]
                    .as_str()
                    .is_some_and(|e| e.eq_ignore_ascii_case(JULIAN))
            });
            let is_draft_only = calls_named(calls, "EmailSubmission/set").is_empty();
            if from_principal && !is_draft_only {
                assert_eq!(
                    obj["sender"][0]["email"],
                    json!(LUCY),
                    "From: {JULIAN} went out without Sender: {LUCY}: {obj}"
                );
            }
        }
    }
}

/// Where a send left its traces: every write went to `account`, the draft was
/// created in that account's Drafts, and the submission moves it to that
/// account's Sent. `prefix` names the mock's mailbox ids for the account.
fn assert_filed_in(calls: &[(String, Value)], account: &str, prefix: &str) {
    let writes: Vec<&Value> = calls_named(calls, "Email/set")
        .into_iter()
        .chain(calls_named(calls, "EmailSubmission/set"))
        .collect();
    assert!(!writes.is_empty(), "nothing was written: {calls:?}");
    for args in &writes {
        assert_eq!(args["accountId"], json!(account), "write elsewhere: {args}");
    }
    let (_, email) = created_email(calls);
    assert_eq!(
        email["mailboxIds"],
        json!({ format!("{prefix}-drafts"): true }),
        "draft placement: {email}"
    );
    let subs = calls_named(calls, "EmailSubmission/set");
    assert_eq!(subs.len(), 1, "got: {calls:?}");
    assert_eq!(
        subs[0]["onSuccessUpdateEmail"]["#sub"],
        json!({
            "keywords/$draft": null,
            "keywords/$seen": true,
            format!("mailboxIds/{prefix}-sent"): true,
            format!("mailboxIds/{prefix}-drafts"): null
        }),
        "sent placement: {}",
        subs[0]
    );
}

fn is_error(out: &Value) -> bool {
    out["result"]["isError"].as_bool() == Some(true) || out.get("error").is_some()
}

// ----- account discovery -----

#[tokio::test]
async fn whoami_lists_every_account_with_its_rights() {
    let server = start(|b| b.shared_read_only = true).await;
    let out = call_tool(harness_config(&server.uri()), "whoami", json!({})).await;
    let r = &out["result"]["structuredContent"];
    assert_eq!(r["account_id"], json!(OWN), "got: {out}");
    assert_eq!(
        r["accounts"],
        json!([
            { "account_id": OWN, "name": LUCY, "primary": true, "personal": true,
              "read_only": false, "mail": true, "submission": true },
            { "account_id": SHARED, "name": JULIAN, "primary": false, "personal": false,
              "read_only": true, "mail": true, "submission": true }
        ]),
        "got: {out}"
    );
}

#[tokio::test]
async fn get_account_info_reports_mailbox_rights_per_account() {
    let server = start(|_| {}).await;
    let out = call_tool(harness_config(&server.uri()), "get_account_info", json!({})).await;
    let accounts = &out["result"]["structuredContent"]["accounts"];
    assert_eq!(accounts[1]["account_id"], json!(SHARED), "got: {out}");
    assert_eq!(
        accounts[1]["mailboxes"][1],
        json!({ "id": "julian-drafts", "name": "Drafts", "role": "drafts",
                "rights": { "mayAddItems": true, "mayReadItems": true, "maySubmit": false } }),
        "got: {out}"
    );
    let calls = calls(&server).await;
    let asked: Vec<&str> = calls_named(&calls, "Mailbox/get")
        .iter()
        .filter_map(|a| a["accountId"].as_str())
        .collect();
    assert_eq!(asked, vec![OWN, SHARED]);
}

// ----- account selection on reads and writes -----

#[tokio::test]
async fn without_account_id_every_request_stays_on_the_primary_account() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "read_email",
        json!({ "email_id": "email-1" }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let calls = calls(&server).await;
    assert!(!calls.is_empty());
    for (name, args) in &calls {
        assert_eq!(
            args["accountId"],
            json!(OWN),
            "{name} left the primary account"
        );
    }
}

#[tokio::test]
async fn read_email_with_account_id_reads_the_shared_account() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "read_email",
        json!({ "email_id": "email-1", "account_id": SHARED }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let gets = calls_named(&calls(&server).await, "Email/get")
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(gets.len(), 1);
    assert_eq!(gets[0]["accountId"], json!(SHARED));
}

#[tokio::test]
async fn an_account_outside_the_session_is_refused_before_any_request() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "read_email",
        json!({ "email_id": "email-1", "account_id": "acct-mallory" }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(
        out.to_string()
            .contains("not an account this login can access"),
        "got: {out}"
    );
    assert!(
        calls(&server).await.is_empty(),
        "nothing may be asked of an unlisted account"
    );
}

#[tokio::test]
async fn a_write_to_a_read_only_shared_account_is_refused_before_any_request() {
    let server = start(|b| b.shared_read_only = true).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "mark_read",
        json!({ "email_ids": ["email-1"], "account_id": SHARED }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(out.to_string().contains("read-only"), "got: {out}");
    assert!(calls_named(&calls(&server).await, "Email/set").is_empty());
}

#[tokio::test]
async fn a_write_to_a_writable_shared_account_goes_to_that_account() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "mark_read",
        json!({ "email_ids": ["email-1"], "account_id": SHARED }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let sets = calls_named(&calls(&server).await, "Email/set")
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0]["accountId"], json!(SHARED));
}

#[tokio::test]
async fn list_mailboxes_accepts_account_id() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "list_mailboxes",
        json!({ "account_id": SHARED }),
    )
    .await;
    assert_eq!(
        out["result"]["structuredContent"]["mailboxes"][0]["id"],
        json!("julian-inbox"),
        "got: {out}"
    );
}

// ----- replies into the principal's threads -----

#[tokio::test]
async fn reply_email_reads_the_shared_parent_and_sends_from_the_own_account() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "reply_email",
        json!({ "email_id": "email-1", "account_id": SHARED, "reply_to_all": false,
                "body": "Julian is free on Friday.", "from": LUCY }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let calls = calls(&server).await;
    assert_eq!(
        calls_named(&calls, "Email/get")[0]["accountId"],
        json!(SHARED)
    );
    let (account, email) = created_email(&calls);
    assert_eq!(account, OWN, "the reply is sent from Lucy's own account");
    assert_eq!(email["from"][0]["email"], json!(LUCY));
    assert_eq!(email["inReplyTo"], json!(["parent@example.test"]));
    assert_eq!(
        email["references"],
        json!(["root@example.test", "parent@example.test"])
    );
    for sub in calls_named(&calls, "EmailSubmission/set") {
        assert_eq!(sub["accountId"], json!(OWN));
    }
    assert_never_silently_from_principal(&calls);
}

#[tokio::test]
async fn send_email_threads_with_in_reply_to_and_references() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "Re: Dinner",
                "body_text": "Friday works.",
                "in_reply_to": "<parent@example.test>",
                "references": ["<root@example.test>", "parent@example.test"] }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let (_, email) = created_email(&calls(&server).await);
    assert_eq!(email["inReplyTo"], json!(["parent@example.test"]));
    assert_eq!(
        email["references"],
        json!(["root@example.test", "parent@example.test"])
    );
    assert!(
        out["result"]["structuredContent"]
            .get("on_behalf")
            .is_none(),
        "got: {out}"
    );
}

#[tokio::test]
async fn a_message_id_carrying_a_header_break_is_refused() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "x", "body_text": "x",
                "in_reply_to": "a@b\r\nBcc: someone@example.test" }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(calls_named(&calls(&server).await, "Email/set").is_empty());
}

// ----- on_behalf_of -----

#[tokio::test]
async fn on_behalf_with_the_principals_identity_sends_from_them_with_sender_you() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "Re: Dinner",
                "body_text": "Friday works.", "on_behalf_of": JULIAN,
                "in_reply_to": "parent@example.test" }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let calls = calls(&server).await;
    let (account, email) = created_email(&calls);
    assert_eq!(account, SHARED);
    assert_eq!(
        email["from"],
        json!([{ "name": "Julian", "email": JULIAN }])
    );
    assert_eq!(email["sender"], json!([{ "name": "Lucy", "email": LUCY }]));
    assert!(email.get("replyTo").is_none(), "got: {email}");
    assert_eq!(email["mailboxIds"], json!({ "julian-drafts": true }));
    let subs = calls_named(&calls, "EmailSubmission/set");
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0]["accountId"], json!(SHARED));
    assert_eq!(subs[0]["create"]["sub"]["identityId"], json!("id-julian"));

    // Reachable on Stalwart only when Lucy is a member of Julian's account;
    // the copy then lives in his mailbox, and the result has to say so.
    assert_filed_in(&calls, SHARED, "julian");

    let outcome = &out["result"]["structuredContent"]["on_behalf"];
    assert_eq!(outcome["mode"], json!("sender"), "got: {out}");
    assert_eq!(outcome["account_id"], json!(SHARED));
    assert_eq!(outcome["from"], json!(JULIAN));
    assert_eq!(outcome["sender"], json!(LUCY));
    assert!(
        outcome["notice"]
            .as_str()
            .unwrap_or_default()
            .contains("not in your own mailbox"),
        "got: {out}"
    );
    assert_never_silently_from_principal(&calls);
}

/// The deployment the delegate spec describes: Julian shares his mailbox to
/// Lucy by ACL, so she is not a member of his account. Stalwart then refuses
/// `Identity/get` there even though the account carries Julian's identity
/// and the session advertises submission on it, and the send must land
/// entirely in Lucy's own mailbox: draft, submission and Sent.
#[tokio::test]
async fn an_acl_share_refuses_the_identity_lookup_and_everything_stays_in_your_mailbox() {
    let server = start(|b| b.shared_is_member = false).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "Re: Dinner",
                "body_text": "Friday works.", "on_behalf_of": JULIAN,
                "in_reply_to": "parent@example.test" }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let calls = calls(&server).await;
    assert_eq!(
        calls_named(&calls, "Identity/get")
            .iter()
            .filter(|a| a["accountId"] == json!(SHARED))
            .count(),
        1,
        "the shared account is asked once and refuses: {calls:?}"
    );
    assert_filed_in(&calls, OWN, "lucy");
    let (_, email) = created_email(&calls);
    assert_eq!(email["from"][0]["email"], json!(LUCY));
    assert_eq!(email["replyTo"], json!([{ "email": JULIAN }]));
    assert!(email.get("sender").is_none(), "got: {email}");
    assert_eq!(email["inReplyTo"], json!(["parent@example.test"]));
    let subs = calls_named(&calls, "EmailSubmission/set");
    assert_eq!(subs[0]["create"]["sub"]["identityId"], json!("id-lucy"));

    let outcome = &out["result"]["structuredContent"]["on_behalf"];
    assert_eq!(outcome["mode"], json!("reply_to"), "got: {out}");
    assert_eq!(outcome["account_id"], json!(OWN));
    let notice = outcome["notice"].as_str().unwrap_or_default();
    assert!(notice.contains("refused"), "got: {notice}");
    assert!(notice.contains("filed in your own Sent"), "got: {notice}");
    assert!(
        notice.contains(&format!("it was not sent as {JULIAN}")),
        "got: {notice}"
    );
    assert_never_silently_from_principal(&calls);
}

#[tokio::test]
async fn on_behalf_without_an_identity_falls_back_to_reply_to_and_says_so() {
    let server = start(|b| b.shared_identities = Ok(vec![])).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "Dinner",
                "body_text": "Friday works.", "on_behalf_of": JULIAN }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    let calls = calls(&server).await;
    let (account, email) = created_email(&calls);
    assert_eq!(account, OWN);
    assert_eq!(email["from"][0]["email"], json!(LUCY));
    assert_eq!(email["replyTo"], json!([{ "email": JULIAN }]));
    assert!(email.get("sender").is_none(), "got: {email}");
    for sub in calls_named(&calls, "EmailSubmission/set") {
        assert_eq!(sub["accountId"], json!(OWN));
        assert_eq!(sub["create"]["sub"]["identityId"], json!("id-lucy"));
    }
    assert_filed_in(&calls, OWN, "lucy");
    let outcome = &out["result"]["structuredContent"]["on_behalf"];
    assert_eq!(outcome["mode"], json!("reply_to"), "got: {out}");
    assert_eq!(outcome["reply_to"], json!(JULIAN));
    let notice = outcome["notice"].as_str().unwrap_or_default();
    assert!(
        notice.contains(&format!("it was not sent as {JULIAN}")),
        "got: {notice}"
    );
    assert_never_silently_from_principal(&calls);
}

#[tokio::test]
async fn on_behalf_without_submission_on_the_shared_account_falls_back_without_asking() {
    let server = start(|b| b.shared_submission = false).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "Dinner",
                "body_text": "x", "on_behalf_of": JULIAN }),
    )
    .await;
    assert_eq!(
        out["result"]["structuredContent"]["on_behalf"]["mode"],
        json!("reply_to"),
        "got: {out}"
    );
    let calls = calls(&server).await;
    assert!(
        calls_named(&calls, "Identity/get")
            .iter()
            .all(|a| a["accountId"] == json!(OWN)),
        "an account without submission is never asked for identities"
    );
    assert_never_silently_from_principal(&calls);
}

#[tokio::test]
async fn on_behalf_falls_back_when_the_server_forbids_the_identity_lookup() {
    let server = start(|b| b.shared_identities = Err("forbidden")).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "Dinner",
                "body_text": "x", "on_behalf_of": JULIAN }),
    )
    .await;
    let outcome = &out["result"]["structuredContent"]["on_behalf"];
    assert_eq!(outcome["mode"], json!("reply_to"), "got: {out}");
    assert!(
        outcome["notice"]
            .as_str()
            .unwrap_or_default()
            .contains("refused"),
        "got: {out}"
    );
    assert_never_silently_from_principal(&calls(&server).await);
}

#[tokio::test]
async fn a_failed_identity_lookup_stops_the_send_instead_of_falling_back() {
    let server = start(|b| b.shared_identities = Err("serverFail")).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "Dinner",
                "body_text": "x", "on_behalf_of": JULIAN }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    let calls = calls(&server).await;
    assert!(
        calls_named(&calls, "Email/set").is_empty(),
        "nothing may be sent: {calls:?}"
    );
    assert!(calls_named(&calls, "EmailSubmission/set").is_empty());
}

#[tokio::test]
async fn on_behalf_of_yourself_is_refused() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "x",
                "body_text": "x", "on_behalf_of": LUCY.to_uppercase() }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(calls_named(&calls(&server).await, "Email/set").is_empty());
}

#[tokio::test]
async fn on_behalf_account_id_naming_your_own_account_is_refused() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": LUCY, "to": ["nat@example.test"], "subject": "x", "body_text": "x",
                "on_behalf_of": JULIAN, "on_behalf_of_account_id": OWN }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(calls_named(&calls(&server).await, "Email/set").is_empty());
}

#[tokio::test]
async fn sending_from_the_principals_address_directly_is_still_refused() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "send_email",
        json!({ "from": JULIAN, "to": ["nat@example.test"], "subject": "x", "body_text": "x" }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(calls_named(&calls(&server).await, "Email/set").is_empty());
}

// ----- drafts in the principal's account -----

#[tokio::test]
async fn save_draft_into_the_shared_account_lands_in_its_drafts_and_sends_nothing() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "save_draft",
        json!({ "account_id": SHARED, "from": JULIAN, "to": ["nat@example.test"],
                "subject": "Re: Dinner", "body": "Draft for Julian to finish.",
                "in_reply_to": "parent@example.test",
                "references": ["root@example.test", "parent@example.test"] }),
    )
    .await;
    assert_eq!(out["result"]["isError"], json!(false), "got: {out}");
    assert_eq!(
        out["result"]["structuredContent"]["email_id"],
        json!("julian-email-new")
    );
    let calls = calls(&server).await;
    let (account, email) = created_email(&calls);
    assert_eq!(account, SHARED);
    assert_eq!(email["mailboxIds"], json!({ "julian-drafts": true }));
    assert_eq!(email["keywords"]["$draft"], json!(true));
    assert_eq!(
        email["references"],
        json!(["root@example.test", "parent@example.test"])
    );
    assert!(
        calls_named(&calls, "EmailSubmission/set").is_empty(),
        "a draft is never submitted"
    );
}

#[tokio::test]
async fn save_draft_in_the_shared_account_refuses_an_unowned_from() {
    let server = start(|_| {}).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "save_draft",
        json!({ "account_id": SHARED, "from": "mallory@example.test", "to": ["nat@example.test"],
                "subject": "x", "body": "x" }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(calls_named(&calls(&server).await, "Email/set").is_empty());
}

#[tokio::test]
async fn save_draft_to_a_read_only_shared_account_is_refused() {
    let server = start(|b| b.shared_read_only = true).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "save_draft",
        json!({ "account_id": SHARED, "from": JULIAN, "to": ["nat@example.test"],
                "subject": "x", "body": "x" }),
    )
    .await;
    assert!(is_error(&out), "got: {out}");
    assert!(calls_named(&calls(&server).await, "Email/set").is_empty());
}

// ----- every tool that takes account_id honours it -----

/// Each tool that accepts `account_id`, called with the shared account, must
/// address every JMAP method call to that account and none to the caller's
/// own. Tested per tool rather than through a sample because each handler
/// threads the parameter through its own call site: a mutation that drops it
/// from `set_subscription` alone redded nothing until this existed.
#[tokio::test]
async fn every_tool_taking_account_id_addresses_only_that_account() {
    let ids = json!(["email-1"]);
    let cases = [
        ("list_mailboxes", json!({})),
        (
            "list_recent_emails",
            json!({ "mailbox_id": "julian-inbox" }),
        ),
        ("read_email", json!({ "email_id": "email-1" })),
        ("get_mailbox_info", json!({ "mailbox_id": "julian-inbox" })),
        ("search_emails", json!({ "query": "dinner" })),
        ("read_thread", json!({ "thread_id": "t-1" })),
        ("get_unread_summary", json!({})),
        ("list_recent_activity", json!({})),
        ("get_email_headers", json!({ "email_id": "email-1" })),
        ("list_attachments", json!({ "email_id": "email-1" })),
        (
            "download_attachment",
            json!({ "email_id": "email-1", "attachment_id": "blob-1" }),
        ),
        ("query_email_ids", json!({ "mailbox_id": "julian-inbox" })),
        ("get_identities", json!({})),
        ("mark_read", json!({ "email_ids": ids })),
        ("mark_unread", json!({ "email_ids": ids })),
        ("set_flag", json!({ "email_ids": ids, "flag": "flagged" })),
        ("unset_flag", json!({ "email_ids": ids, "flag": "flagged" })),
        (
            "set_keyword",
            json!({ "email_ids": ids, "keyword": "$todo" }),
        ),
        (
            "unset_keyword",
            json!({ "email_ids": ids, "keyword": "$todo" }),
        ),
        (
            "move_to_mailbox",
            json!({ "email_ids": ids, "target_mailbox_id": "julian-inbox" }),
        ),
        (
            "copy_to_mailbox",
            json!({ "email_ids": ids, "target_mailbox_id": "julian-inbox" }),
        ),
        ("delete_email", json!({ "email_ids": ids })),
        ("permanently_delete_email", json!({ "email_ids": ids })),
        ("mark_as_spam", json!({ "email_ids": ids })),
        ("mark_as_not_spam", json!({ "email_ids": ids })),
        ("create_mailbox", json!({ "name": "Lucy" })),
        (
            "rename_mailbox",
            json!({ "mailbox_id": "julian-inbox", "new_name": "In" }),
        ),
        ("delete_mailbox", json!({ "mailbox_id": "julian-inbox" })),
        ("subscribe_mailbox", json!({ "mailbox_id": "julian-inbox" })),
        (
            "unsubscribe_mailbox",
            json!({ "mailbox_id": "julian-inbox" }),
        ),
        (
            "update_draft",
            json!({ "email_id": "email-1", "subject": "x" }),
        ),
    ];
    for (tool, mut args) in cases {
        let server = start(|_| {}).await;
        args["account_id"] = json!(SHARED);
        let out = call_tool(harness_config(&server.uri()), tool, args).await;
        let calls = calls(&server).await;
        let addressed: Vec<(&str, &Value)> = calls
            .iter()
            .filter_map(|(n, a)| Some((n.as_str(), a.get("accountId")?)))
            .collect();
        assert!(!addressed.is_empty(), "{tool} made no account call: {out}");
        for (name, account) in addressed {
            assert_eq!(
                account,
                &json!(SHARED),
                "{tool} sent {name} to {account}: {out}"
            );
        }
        if tool == "download_attachment" {
            let downloads: Vec<String> = server
                .received_requests()
                .await
                .unwrap_or_default()
                .iter()
                .filter(|r| r.url.path().starts_with("/download/"))
                .map(|r| r.url.path().to_owned())
                .collect();
            assert!(
                !downloads.is_empty()
                    && downloads
                        .iter()
                        .all(|p| p.starts_with(&format!("/download/{SHARED}/"))),
                "the blob must be fetched from the shared account: {downloads:?} {out}"
            );
        }
    }
}
