//! Real MCP handler tests against a stateful, RFC-shaped synthetic JMAP.
//! RFC 8621 §4.1 makes message content immutable; RFC 8620 §5.3 provides
//! account-wide ifInState. The mock rejects illegal content updates and stale
//! writes, rather than always approving the author's intended sequence.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::tests::{call_tool, harness_config, list_tools};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{method, path},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    None,
    CreateRejected,
    CreateUnknown,
    ReadbackFailed,
    ReadbackWrongAccount,
    ReadbackChangedContent,
    EditBeforeCreate,
    EditOldAfterCreate,
    SendOldAfterCreate,
    EditNewBeforeRetire,
    RetireRejected,
    RetireUnknownAfterApply,
    CreateMalformed,
    RetireReadbackFailed,
    EditNewAfterRetire,
    StateBeforeRetire,
    StateAfterRetire,
    AuthCreate,
    AuthReadback,
    AuthRetire,
    AuthFinalReadback,
    ReadbackLostDraft,
    ReadbackLostKeyword,
    ReadbackChangedDate,
    NoTrash,
    NativePlainShape,
    ReadbackMovedNew,
    ReadbackAddedKeyword,
    DeleteOldAfterCreate,
    RfcNormalization,
}
struct MailboxData {
    emails: BTreeMap<String, Value>,
    state: u64,
    fault: Fault,
    requests: Vec<Value>,
    creates: usize,
    retires: usize,
}
#[derive(Clone)]
struct Backend(Arc<Mutex<MailboxData>>);
fn email(id: &str, content: &Value) -> Value {
    let mut value = json!({"id":id,"blobId":format!("blob-{id}"),"mailboxIds":{"drafts":true},"keywords":{"$draft":true,"$seen":true},"from":[{"email":"bob@example.com","name":"Bob"}],"to":[{"email":"recipient@example.test"}],"cc":null,"bcc":null,"replyTo":null,"sender":null,"subject":"Original","inReplyTo":["thread@example.test"],"references":["root@example.test"],"sentAt":"2026-10-28T00:00:00Z","headers":[{"name":"From","value":"Bob <bob@example.com>"},{"name":"Subject","value":"Original"}],"bodyStructure":{"partId":"b","type":"text/plain"},"textBody":[{"partId":"b","type":"text/plain"}],"htmlBody":[],"attachments":[],"bodyValues":{"b":{"value":"Original body","isTruncated":false,"isEncodingProblem":false}},"hasAttachment":false});
    for (key, value_in) in content.as_object().unwrap() {
        value[key] = value_in.clone();
    }
    value
}
impl Backend {
    fn new(fault: Fault) -> Self {
        Self(Arc::new(Mutex::new(MailboxData {
            emails: BTreeMap::from([("old".into(), email("old", &json!({})))]),
            state: 1,
            fault,
            requests: vec![],
            creates: 0,
            retires: 0,
        })))
    }
    fn mutate(&self, f: impl FnOnce(&mut Value)) {
        let mut s = self.0.lock().unwrap();
        f(s.emails.get_mut("old").unwrap());
        s.state += 1;
    }
    fn assert_no_writes(&self) {
        let s = self.0.lock().unwrap();
        assert_eq!(s.creates, 0);
        assert_eq!(s.retires, 0);
        drop(s);
    }
    fn assert_never_sent_or_destroyed(&self) {
        for request in &self.0.lock().unwrap().requests {
            for call in request["methodCalls"].as_array().unwrap() {
                assert_ne!(call[0], "EmailSubmission/set");
                if call[0] == "Email/set" {
                    assert!(call[1].get("destroy").is_none());
                    if let Some(updates) = call[1].get("update") {
                        for update in updates.as_object().unwrap().values() {
                            assert_eq!(
                                update.as_object().unwrap().keys().collect::<Vec<_>>(),
                                vec!["mailboxIds"]
                            );
                        }
                    }
                }
            }
        }
    }
}
impl Respond for Backend {
    #[allow(clippy::too_many_lines, clippy::panic)]
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let req: Value = request.body_json().unwrap();
        let mut s = self.0.lock().unwrap();
        s.requests.push(req.clone());
        let mut out = vec![];
        for call in req["methodCalls"].as_array().unwrap() {
            let name = call[0].as_str().unwrap();
            let a = &call[1];
            let cid = &call[2];
            assert_eq!(
                a["accountId"], "acct-1",
                "every call is bound to authenticated primary account"
            );
            let response = match name {
                "Mailbox/get" => {
                    if s.fault == Fault::NoTrash {
                        out.push(json!([name,{"accountId":"acct-1","state":"mailboxes","list":[{"id":"drafts","role":"drafts","name":"Drafts"}],"notFound":[]},cid]));
                        continue;
                    }
                    json!({"accountId":"acct-1","state":"mailboxes","list":[{"id":"drafts","role":"drafts","name":"Drafts"},{"id":"trash","role":"trash","name":"Trash"}],"notFound":[]})
                }
                "Identity/get" => {
                    json!({"accountId":"acct-1","state":"identities","list":[{"id":"identity","email":"bob@example.com","name":"Bob"}],"notFound":[]})
                }
                "Email/get" => {
                    if s.retires > 0 {
                        if s.fault == Fault::AuthFinalReadback {
                            return ResponseTemplate::new(401);
                        }
                        if s.fault == Fault::StateAfterRetire {
                            s.state += 1;
                        }
                        if s.fault == Fault::RetireReadbackFailed {
                            return ResponseTemplate::new(503);
                        }
                        if s.fault == Fault::EditNewAfterRetire {
                            s.emails.get_mut("new-1").unwrap()["blobId"] =
                                json!("human-edited-after-retire");
                            s.state += 1;
                        }
                    }
                    let asks = |name: &str| {
                        let mut properties = a["properties"].as_array().unwrap().iter();
                        properties.any(|p| p == name)
                    };
                    // The email that a draft answers is read for its envelope only.
                    if !asks("messageId") {
                        assert_eq!(a["fetchTextBodyValues"], true);
                        assert!(asks("blobId"));
                    }
                    if s.creates > 0 {
                        match s.fault {
                            Fault::AuthReadback => return ResponseTemplate::new(401),
                            Fault::ReadbackAddedKeyword => {
                                s.emails.get_mut("new-1").unwrap()["keywords"]["$notjunk"] =
                                    json!(true);
                            }
                            Fault::DeleteOldAfterCreate => {
                                s.emails.remove("old");
                            }
                            Fault::ReadbackMovedNew => {
                                s.emails.get_mut("new-1").unwrap()["mailboxIds"] =
                                    json!({"trash":true});
                            }
                            Fault::ReadbackLostDraft => {
                                s.emails.get_mut("new-1").unwrap()["keywords"] =
                                    json!({"$seen":true});
                            }
                            Fault::ReadbackLostKeyword => {
                                s.emails.get_mut("new-1").unwrap()["keywords"] =
                                    json!({"$draft":true});
                            }
                            Fault::ReadbackChangedDate => {
                                s.emails.get_mut("new-1").unwrap()["sentAt"] =
                                    json!("2026-10-29T01:00:00Z");
                            }
                            Fault::ReadbackFailed => return ResponseTemplate::new(503),
                            Fault::EditOldAfterCreate => {
                                s.emails.get_mut("old").unwrap()["blobId"] = json!("human-edit");
                                s.state += 1;
                            }
                            Fault::SendOldAfterCreate => {
                                s.emails.get_mut("old").unwrap()["keywords"] =
                                    json!({"$seen":true});
                                s.state += 1;
                            }
                            Fault::ReadbackChangedContent => {
                                let id = format!("new-{}", s.creates);
                                s.emails.get_mut(&id).unwrap()["subject"] =
                                    json!("unexpected backend value");
                            }
                            _ => {}
                        }
                    }
                    let mut list = vec![];
                    let mut not_found = vec![];
                    for id in a["ids"].as_array().unwrap() {
                        if let Some(e) = s.emails.get(id.as_str().unwrap()) {
                            let mut response_email = e.clone();
                            if s.fault == Fault::NativePlainShape {
                                // Sanitized live shape (29 Oct): server partId differs;
                                // both display lists contain the same text/plain part.
                                response_email["bodyStructure"] = json!({"partId":"1","blobId":"part-blob","size":42,"name":null,"type":"text/plain","charset":"utf-8","disposition":null,"cid":null,"language":null,"location":null});
                                response_email["textBody"] =
                                    json!([response_email["bodyStructure"].clone()]);
                                response_email["htmlBody"] = response_email["textBody"].clone();
                                response_email["bodyValues"] =
                                    json!({"1":response_email["bodyValues"]["b"].clone()});
                                response_email["keywords"]["$notjunk"] = json!(true);
                                response_email["keywords"]["NotJunk"] = json!(true);
                                response_email["headers"] = json!([{"name":"To","value":"recipient@example.test"},{"name":"From","value":"Bob <bob@example.com>"},{"name":"Subject","value":"Original"},{"name":"Message-ID","value":"<sample@example.test>"},{"name":"Date","value":"Wed, 28 Oct 2026 00:00:00 +0000"},{"name":"MIME-Version","value":"1.0"},{"name":"Content-Type","value":"text/plain; charset=utf-8"},{"name":"Content-Transfer-Encoding","value":"quoted-printable"}]);
                            }
                            list.push(response_email);
                        } else {
                            not_found.push(id.clone());
                        }
                    }
                    json!({"accountId":if s.creates>0 && s.fault==Fault::ReadbackWrongAccount {"foreign"}else{"acct-1"},"state":s.state.to_string(),"list":list,"notFound":not_found})
                }
                "Email/set" => {
                    assert!(
                        a.get("destroy").is_none(),
                        "draft repair must never destroy"
                    );
                    let creating = a.get("create").is_some();
                    if (creating && s.fault == Fault::AuthCreate)
                        || (!creating && s.fault == Fault::AuthRetire)
                    {
                        return ResponseTemplate::new(401);
                    }
                    if !creating && s.fault == Fault::StateBeforeRetire {
                        s.state += 1;
                    }
                    if creating && s.fault == Fault::EditBeforeCreate {
                        s.state += 1;
                        s.emails.get_mut("old").unwrap()["blobId"] = json!("human-edit");
                    }
                    if !creating && s.fault == Fault::EditNewBeforeRetire {
                        s.state += 1;
                        let id = format!("new-{}", s.creates);
                        s.emails.get_mut(&id).unwrap()["blobId"] = json!("human-edit-new");
                    }
                    if a.get("ifInState").is_some_and(|v| !v.is_null())
                        && a["ifInState"] != json!(s.state.to_string())
                    {
                        out.push(json!(["error",{"type":"stateMismatch"},cid]));
                        continue;
                    }
                    let old_state = s.state.to_string();
                    if creating {
                        if s.fault == Fault::CreateRejected {
                            out.push(json!([name,{"accountId":"acct-1","oldState":old_state,"newState":old_state,"created":null,"notCreated":{"draft":{"type":"overQuota"}}},cid]));
                            continue;
                        }
                        s.creates += 1;
                        let id = format!("new-{}", s.creates);
                        let mut created = email(
                            &id,
                            &json!({"from":null,"to":null,"cc":null,"bcc":null,"replyTo":null,"sender":null,"subject":null,"inReplyTo":null,"references":null}),
                        );
                        for (key, value) in a["create"]["draft"].as_object().unwrap() {
                            created[key] = value.clone();
                        }
                        if s.fault == Fault::RfcNormalization {
                            for part in created["bodyValues"].as_object_mut().unwrap().values_mut()
                            {
                                part["value"] =
                                    json!(part["value"].as_str().unwrap().replace("\r\n", "\n"));
                            }
                            if created["subject"] == "" {
                                created["subject"] = Value::Null;
                            }
                            if let Some(ids) = created["inReplyTo"].as_array_mut() {
                                for id in ids {
                                    *id = json!(
                                        id.as_str()
                                            .unwrap()
                                            .trim_start_matches('<')
                                            .trim_end_matches('>')
                                    );
                                }
                            }
                        }
                        s.emails.insert(id.clone(), created);
                        s.state += 1;
                        if s.fault == Fault::CreateUnknown {
                            return ResponseTemplate::new(503);
                        }
                        json!({"accountId":"acct-1","oldState":old_state,"newState":s.state.to_string(),"created":if s.fault==Fault::CreateMalformed {Value::Null}else{json!({"draft":{"id":id}})},"notCreated":null})
                    } else {
                        let updates = a["update"].as_object().unwrap();
                        for update in updates.values() {
                            assert_eq!(
                                update.as_object().unwrap().keys().collect::<Vec<_>>(),
                                vec!["mailboxIds"],
                                "RFC8621 immutable content may not be updated"
                            );
                        }
                        if s.fault == Fault::RetireRejected {
                            json!({"accountId":"acct-1","oldState":old_state,"newState":old_state,"updated":null,"notUpdated":{"old":{"type":"forbidden"}}})
                        } else {
                            s.retires += 1;
                            for (id, patch) in updates {
                                s.emails.get_mut(id).unwrap()["mailboxIds"] =
                                    patch["mailboxIds"].clone();
                            }
                            s.state += 1;
                            if s.fault == Fault::RetireUnknownAfterApply {
                                return ResponseTemplate::new(503);
                            }
                            json!({"accountId":"acct-1","oldState":old_state,"newState":s.state.to_string(),"updated":{"old":null},"notUpdated":null})
                        }
                    }
                }
                other => panic!("unexpected JMAP method {other}"),
            };
            out.push(json!([name, response, cid]));
        }
        drop(s);
        ResponseTemplate::new(200)
            .set_body_json(json!({"methodResponses":out,"sessionState":"session"}))
    }
}
async fn setup(fault: Fault) -> (MockServer, Backend) {
    let server = MockServer::start().await;
    let backend = Backend::new(fault);
    Mock::given(method("GET")).and(path("/.well-known/jmap")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"apiUrl":format!("{}/jmap/",server.uri()),"downloadUrl":"d","uploadUrl":"u","username":"bob@example.com","primaryAccounts":{"urn:ietf:params:jmap:mail":"acct-1"}}))).mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/jmap/"))
        .respond_with(backend.clone())
        .mount(&server)
        .await;
    (server, backend)
}
fn data(reply: &Value) -> &Value {
    assert!(reply.get("error").is_none(), "{reply}");
    assert_ne!(reply["result"]["isError"], true, "{reply}");
    &reply["result"]["structuredContent"]
}
fn failed(reply: &Value) {
    assert!(
        reply.get("error").is_some() || reply["result"]["isError"] == true,
        "must fail closed: {reply}"
    );
}
async fn version(server: &MockServer) -> Value {
    let reply = call_tool(
        harness_config(&server.uri()),
        "get_draft_version",
        json!({"email_id":"old"}),
    )
    .await;
    data(&reply).clone()
}
fn update_args(version: &Value) -> Value {
    json!({"email_id":"old","expected_state":version["state"],"expected_revision":version["revision"],"body":"Replacement body"})
}
async fn replace(server: &MockServer, version: &Value) -> Value {
    call_tool(
        harness_config(&server.uri()),
        "update_draft",
        update_args(version),
    )
    .await
}

#[tokio::test]
async fn save_returns_verified_version_without_submitting() {
    let (s, b) = setup(Fault::None).await;
    let reply=call_tool(harness_config(&s.uri()),"save_draft",json!({"from":"bob@example.com","to":["recipient@example.test"],"subject":"Original","body":"Original body","in_reply_to":"thread@example.test"})).await;
    assert_eq!(data(&reply)["email_id"], "new-1");
    assert_eq!(data(&reply)["state"], "2");
    assert_eq!(data(&reply)["revision"].as_str().unwrap().len(), 64);
    b.assert_never_sent_or_destroyed();
}
#[tokio::test]
async fn a_draft_that_answers_takes_the_rest_from_the_email() {
    let (s, b) = setup(Fault::None).await;
    let save = async |args| call_tool(harness_config(&s.uri()), "save_draft", args).await;
    // One's own email: the answer goes where the email went.
    let reply = save(json!({"body":"Hi","in_reply_to":"old"})).await;
    assert_eq!(data(&reply)["from"], "bob@example.com");
    assert_eq!(data(&reply)["to"], json!(["recipient@example.test"]));
    assert_eq!(data(&reply)["subject"], "Re: Original");
    let reply = save(json!({"body":"Hi","in_reply_to":"old","subject":"Other"})).await;
    assert_eq!(data(&reply)["subject"], "Other");
    let refused = save(json!({"body":"Hi","to":["recipient@example.test"]})).await;
    assert!(
        refused.to_string().contains("Give `to` and `subject`"),
        "{refused}"
    );
    b.assert_never_sent_or_destroyed();
}
#[tokio::test]
async fn replacement_round_trips_then_retires_original_to_trash() {
    let (s, b) = setup(Fault::None).await;
    let v = version(&s).await;
    let reply = replace(&s, &v).await;
    let result = data(&reply);
    assert_eq!(result["email_id"], "new-1");
    assert_eq!(result["previous_email_id"], "old");
    assert_eq!(result["state"], "3");
    let state = b.0.lock().unwrap();
    assert_eq!(state.emails["old"]["mailboxIds"], json!({"trash":true}));
    assert_eq!(
        state.emails["old"]["bodyValues"]["b"]["value"],
        "Original body"
    );
    assert_eq!(
        state.emails["new-1"]["bodyValues"]["b"]["value"],
        "Replacement body"
    );
    assert_eq!(
        state.emails["new-1"]["references"],
        json!(["root@example.test"])
    );
    drop(state);
    b.assert_never_sent_or_destroyed();
}
#[tokio::test]
async fn replay_of_old_generation_cannot_create_a_second_replacement() {
    let (s, b) = setup(Fault::None).await;
    let v = version(&s).await;
    data(&replace(&s, &v).await);
    failed(&replace(&s, &v).await);
    assert_eq!(b.0.lock().unwrap().creates, 1);
    b.assert_never_sent_or_destroyed();
}
#[tokio::test]
async fn human_edit_and_unrelated_state_change_both_refuse_before_writing() {
    for edit in [false, true] {
        let (s, b) = setup(Fault::None).await;
        let v = version(&s).await;
        if edit {
            b.mutate(|e| e["blobId"] = json!("human-edit"));
        } else {
            b.0.lock().unwrap().state += 1;
        }
        let reply = replace(&s, &v).await;
        failed(&reply);
        let message = reply["error"]["message"].as_str().unwrap();
        // Only the account state may be refreshed, never a changed revision.
        assert_eq!(message.contains("get_draft_version"), !edit, "{message}");
        assert_eq!(message.contains("read_email"), edit, "{message}");
        b.assert_no_writes();
    }
}
#[tokio::test]
async fn fresh_state_cannot_authorize_a_changed_generation_revision() {
    let (s, b) = setup(Fault::None).await;
    let mut v = version(&s).await;
    b.mutate(|e| e["blobId"] = json!("human-edit"));
    v["state"] = version(&s).await["state"].clone();
    failed(&replace(&s, &v).await);
    b.assert_no_writes();
}
#[tokio::test]
async fn unrelated_state_can_be_refreshed_only_with_the_unchanged_revision() {
    let (s, b) = setup(Fault::None).await;
    let mut v = version(&s).await;
    b.0.lock().unwrap().state += 1;
    let new = version(&s).await;
    assert_eq!(v["revision"], new["revision"]);
    v["state"] = new["state"].clone();
    data(&replace(&s, &v).await);
}
#[tokio::test]
async fn draft_must_be_owned_and_exclusively_in_drafts() {
    for case in ["sent", "moved", "multiple", "foreign-from", "missing"] {
        let (s, b) = setup(Fault::None).await;
        let v = version(&s).await;
        match case {
            "sent" => b.mutate(|e| e["keywords"] = json!({"$seen":true})),
            "moved" => b.mutate(|e| e["mailboxIds"] = json!({"trash":true})),
            "multiple" => b.mutate(|e| e["mailboxIds"] = json!({"drafts":true,"sent":true})),
            "foreign-from" => b.mutate(|e| e["from"] = json!([{"email":"other@example.test"}])),
            _ => {
                b.0.lock().unwrap().emails.remove("old");
            }
        }
        let mut v = v;
        v["state"] = json!(b.0.lock().unwrap().state.to_string());
        failed(&replace(&s, &v).await);
        b.assert_no_writes();
    }
}
#[tokio::test]
async fn unsupported_content_is_preserved_instead_of_silently_dropped() {
    for case in ["html", "attachment", "truncated", "encoding", "header"] {
        let (s, b) = setup(Fault::None).await;
        b.mutate(|e| match case {
            "html" => e["htmlBody"] = json!([{"type":"text/html"}]),
            "attachment" => e["attachments"] = json!([{"blobId":"photo"}]),
            "truncated" => e["bodyValues"]["b"]["isTruncated"] = json!(true),
            "encoding" => e["bodyValues"]["b"]["isEncodingProblem"] = json!(true),
            _ => e["headers"] = json!([{"name":"X-Important","value":"retain me"}]),
        });
        let v = version(&s).await;
        failed(&replace(&s, &v).await);
        b.assert_no_writes();
    }
}
#[tokio::test]
async fn backend_precondition_blocks_an_edit_between_read_and_create() {
    let (s, b) = setup(Fault::EditBeforeCreate).await;
    let v = version(&s).await;
    failed(&replace(&s, &v).await);
    b.assert_no_writes();
}
#[tokio::test]
async fn every_post_create_failure_preserves_both_content_copies() {
    for fault in [
        Fault::CreateUnknown,
        Fault::ReadbackFailed,
        Fault::ReadbackWrongAccount,
        Fault::ReadbackChangedContent,
        Fault::EditOldAfterCreate,
        Fault::SendOldAfterCreate,
        Fault::EditNewBeforeRetire,
        Fault::RetireRejected,
        Fault::RetireUnknownAfterApply,
        Fault::CreateMalformed,
    ] {
        let (s, b) = setup(fault).await;
        let v = version(&s).await;
        let reply = replace(&s, &v).await;
        failed(&reply);
        let state = b.0.lock().unwrap();
        assert!(state.emails.contains_key("old"), "{fault:?}");
        assert!(state.emails.contains_key("new-1"), "{fault:?}");
        assert_eq!(
            state.emails["old"]["bodyValues"]["b"]["value"], "Original body",
            "{fault:?}"
        );
        assert_eq!(state.creates, 1, "never retry {fault:?}");
        if fault != Fault::RetireUnknownAfterApply {
            assert_eq!(state.retires, 0, "{fault:?}");
        }
        drop(state);
        b.assert_never_sent_or_destroyed();
    }
}
#[tokio::test]
async fn create_rejection_keeps_original_without_cleanup() {
    let (s, b) = setup(Fault::CreateRejected).await;
    let v = version(&s).await;
    failed(&replace(&s, &v).await);
    b.assert_no_writes();
    assert!(b.0.lock().unwrap().emails.contains_key("old"));
}
#[tokio::test]
async fn changing_from_to_unowned_address_is_refused() {
    let (s, b) = setup(Fault::None).await;
    let v = version(&s).await;
    let mut args = update_args(&v);
    args["from"] = json!("other@example.test");
    failed(&call_tool(harness_config(&s.uri()), "update_draft", args).await);
    b.assert_no_writes();
}
#[tokio::test]
async fn both_preconditions_are_required_and_unknown_arguments_rejected() {
    let (s, b) = setup(Fault::None).await;
    let v = version(&s).await;
    for key in ["expected_state", "expected_revision"] {
        let mut args = update_args(&v);
        args.as_object_mut().unwrap().remove(key);
        failed(&call_tool(harness_config(&s.uri()), "update_draft", args).await);
    }
    let mut args = update_args(&v);
    args["send"] = json!(true);
    failed(&call_tool(harness_config(&s.uri()), "update_draft", args).await);
    b.assert_no_writes();
    let tools = list_tools(harness_config(&s.uri())).await;
    let t = tools["result"]["tools"].as_array().unwrap();
    let update = t.iter().find(|x| x["name"] == "update_draft").unwrap();
    // Fixed public contract, including nullable types and closed fields.
    assert_eq!(
        update["inputSchema"],
        json!({
          "additionalProperties": false,
          "properties": {
            "body": {
              "description": "New plain-text body up to 512 KiB after CRLF-to-LF normalization; LF/tab are the only controls accepted.",
              "type": [
                "string",
                "null"
              ]
            },
            "email_id": {
              "description": "JMAP Email id of the owned draft to replace.",
              "type": "string"
            },
            "expected_revision": {
              "description": "Exact draft revision retained from its last accepted generation. Never adopt human edits automatically.",
              "type": "string"
            },
            "expected_state": {
              "description": "Exact account Email state returned by `save_draft` or `get_draft_version`.",
              "type": "string"
            },
            "from": {
              "description": "New bare From email address owned by the caller; no whitespace or display-name form.",
              "type": [
                "string",
                "null"
              ]
            },
            "subject": {
              "description": "New single-line subject without controls; leading spaces are stripped.",
              "type": [
                "string",
                "null"
              ]
            },
            "to": {
              "description": "New bare recipient email addresses (replaces the list); no display names or groups.",
              "items": {
                "type": "string"
              },
              "type": [
                "array",
                "null"
              ]
            }
          },
          "required": [
            "email_id",
            "expected_state",
            "expected_revision"
          ],
          "type": "object"
        })
    );
    assert_eq!(update["annotations"]["destructiveHint"], true);
    assert_eq!(update["annotations"]["idempotentHint"], false);
    for name in ["email_id", "expected_state", "expected_revision"] {
        assert!(
            update["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .contains(&json!(name))
        );
    }
    let read = t.iter().find(|x| x["name"] == "get_draft_version").unwrap();
    assert_eq!(read["annotations"]["readOnlyHint"], true);
}

#[tokio::test]
async fn final_cleanup_readback_failure_never_claims_completion() {
    for fault in [Fault::RetireReadbackFailed, Fault::EditNewAfterRetire] {
        let (s, b) = setup(fault).await;
        let v = version(&s).await;
        let reply = replace(&s, &v).await;
        failed(&reply);
        assert_eq!(reply["error"]["data"]["retry_safe"], false);
        let state = b.0.lock().unwrap();
        assert_eq!(state.emails["old"]["mailboxIds"], json!({"trash":true}));
        assert_eq!(
            state.emails["old"]["bodyValues"]["b"]["value"],
            "Original body"
        );
        assert!(state.emails.contains_key("new-1"));
        drop(state);
        b.assert_never_sent_or_destroyed();
    }
}

#[tokio::test]
async fn configured_alias_is_bound_to_the_authenticated_owner() {
    for owner in ["bob@example.com", "other@example.test"] {
        let (s, b) = setup(Fault::None).await;
        b.mutate(|e| e["from"] = json!([{"email":"alias@example.test","name":null}]));
        let mut cfg = harness_config(&s.uri());
        cfg.extra_from_addresses = vec![crate::config::OwnedFromAddress {
            owner: owner.to_owned(),
            email: "alias@example.test".to_owned(),
        }];
        let v = call_tool(cfg.clone(), "get_draft_version", json!({"email_id":"old"})).await;
        if owner == "other@example.test" {
            failed(&v);
            b.assert_no_writes();
            continue;
        }
        let args = update_args(data(&v));
        let reply = call_tool(cfg, "update_draft", args).await;
        data(&reply);
        assert_eq!(
            b.0.lock().unwrap().emails["new-1"]["from"][0]["email"],
            "alias@example.test"
        );
        b.assert_never_sent_or_destroyed();
    }
}

#[tokio::test]
async fn unspecified_body_flags_and_nullable_names_follow_rfc_defaults() {
    let (s, b) = setup(Fault::None).await;
    b.mutate(|e| {
        e["bodyValues"]["b"] = json!({"value":"Original body"});
        e["to"][0]["name"] = Value::Null;
    });
    let v = version(&s).await;
    data(&replace(&s, &v).await);
}

#[tokio::test]
async fn rich_mime_and_duplicate_headers_are_refused_without_writes() {
    for case in [
        "multipart",
        "metadata",
        "duplicate",
        "flowed",
        "disposition",
        "group",
    ] {
        let (s, b) = setup(Fault::None).await;
        b.mutate(|e| match case {
            "multipart" => e["bodyStructure"]["type"] = json!("multipart/mixed"),
            "metadata" => e["bodyStructure"]["name"] = json!("inline-file.txt"),
            "flowed" => e["headers"] = json!([{"name":"Content-Type","value":"text/plain; charset=utf-8; format=flowed"}]),
            "disposition" => e["bodyStructure"]["disposition"] = json!("inline"),
            "group" => e["headers"] = json!([{"name":"To","value":"Team: one@example.test;"}]),
            _ => {
                e["headers"] =
                    json!([{"name":"Subject","value":"one"},{"name":"subject","value":"two"}]);
            }
        });
        let v = version(&s).await;
        failed(&replace(&s, &v).await);
        b.assert_no_writes();
    }
}

#[tokio::test]
async fn version_refuses_sent_and_moved_emails_without_mutating_them() {
    for case in ["sent", "moved"] {
        let (s, b) = setup(Fault::None).await;
        b.mutate(|e| {
            if case == "sent" {
                e["keywords"] = json!({"$seen":true});
            } else {
                e["mailboxIds"] = json!({"trash":true});
            }
        });
        failed(
            &call_tool(
                harness_config(&s.uri()),
                "get_draft_version",
                json!({"email_id":"old"}),
            )
            .await,
        );
        b.assert_no_writes();
    }
}

#[tokio::test]
async fn unrelated_or_audit_write_before_retire_keeps_both_and_consumes_generation() {
    let (s, b) = setup(Fault::StateBeforeRetire).await;
    let v = version(&s).await;
    let reply = replace(&s, &v).await;
    failed(&reply);
    assert_eq!(reply["error"]["data"]["retry_safe"], false);
    assert_eq!(reply["error"]["data"]["replacement_email_id"], "new-1");
    let fresh = version(&s).await;
    assert_eq!(fresh["revision"], v["revision"]);
    assert_ne!(fresh["state"], v["state"]);
    // Even though the revision is unchanged, the client must consume v and
    // must not refresh/retry it. The server has no authorship/retry ledger.
    failed(&replace(&s, &v).await);
    let state = b.0.lock().unwrap();
    assert_eq!(state.creates, 1);
    assert_eq!(state.retires, 0);
    assert_eq!(state.emails["old"]["mailboxIds"], json!({"drafts":true}));
    assert_eq!(state.emails["new-1"]["mailboxIds"], json!({"drafts":true}));
    drop(state);
}

#[tokio::test]
async fn unrelated_state_after_retire_returns_current_state_without_adopting_edits() {
    let (s, b) = setup(Fault::StateAfterRetire).await;
    let v = version(&s).await;
    let reply = replace(&s, &v).await;
    assert_eq!(data(&reply)["state"], "4");
    assert_eq!(b.0.lock().unwrap().retires, 1);
    b.assert_never_sent_or_destroyed();
}

#[tokio::test]
async fn auth_failure_keeps_auth_code_and_recovery_ids_without_blind_retry_advice() {
    for fault in [
        Fault::AuthCreate,
        Fault::AuthReadback,
        Fault::AuthRetire,
        Fault::AuthFinalReadback,
    ] {
        let (s, b) = setup(fault).await;
        let v = version(&s).await;
        let reply = replace(&s, &v).await;
        failed(&reply);
        assert_eq!(
            reply["error"]["code"],
            crate::audit::AUTH_EXPIRED_CODE,
            "{fault:?}: {reply}"
        );
        assert_eq!(reply["error"]["data"]["retry_safe"], false);
        assert_eq!(reply["error"]["data"]["cause_class"], "auth");
        assert_eq!(reply["error"]["data"]["original_email_id"], "old");
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Do not retry")
        );
        if fault != Fault::AuthCreate {
            assert_eq!(reply["error"]["data"]["replacement_email_id"], "new-1");
        }
        b.assert_never_sent_or_destroyed();
    }
}

#[tokio::test]
async fn replacement_must_keep_draft_keywords_and_date_before_original_is_retired() {
    for fault in [
        Fault::ReadbackLostDraft,
        Fault::ReadbackMovedNew,
        Fault::ReadbackAddedKeyword,
        Fault::ReadbackLostKeyword,
        Fault::ReadbackChangedDate,
    ] {
        let (s, b) = setup(fault).await;
        let v = version(&s).await;
        failed(&replace(&s, &v).await);
        assert_eq!(b.0.lock().unwrap().retires, 0, "{fault:?}");
        b.assert_never_sent_or_destroyed();
    }
}

#[tokio::test]
async fn missing_trash_and_sender_change_are_refused_before_create() {
    let (s, b) = setup(Fault::NoTrash).await;
    let v = version(&s).await;
    failed(&replace(&s, &v).await);
    b.assert_no_writes();
    let (s, b) = setup(Fault::None).await;
    b.mutate(|e| e["sender"] = json!([{"email":"bob@example.com"}]));
    let v = version(&s).await;
    let mut args = update_args(&v);
    args["from"] = json!("bob@example.com");
    failed(&call_tool(harness_config(&s.uri()), "update_draft", args).await);
    b.assert_no_writes();
}

#[tokio::test]
async fn oversized_body_is_rejected_before_creating_an_unverifiable_draft() {
    let (s, b) = setup(Fault::None).await;
    let oversized = "x".repeat(512 * 1024 + 1);
    failed(
        &call_tool(
            harness_config(&s.uri()),
            "save_draft",
            json!({"from":"bob@example.com","to":[],"subject":"Large","body":oversized}),
        )
        .await,
    );
    let v = version(&s).await;
    let mut args = update_args(&v);
    args["body"] = json!(oversized);
    failed(&call_tool(harness_config(&s.uri()), "update_draft", args).await);
    b.assert_no_writes();
}

#[tokio::test]
async fn native_plain_display_fallback_part_ids_and_server_keywords_are_preserved() {
    let (s, b) = setup(Fault::NativePlainShape).await;
    let v = version(&s).await;
    let reply = replace(&s, &v).await;
    data(&reply);
    assert_eq!(
        b.0.lock().unwrap().emails["new-1"]["keywords"]["$notjunk"],
        true
    );
    let (s, b) = setup(Fault::NativePlainShape).await;
    data(&call_tool(harness_config(&s.uri()),"save_draft",json!({"from":"bob@example.com","to":["recipient@example.test"],"subject":"Original","body":"Original body"})).await);
    b.assert_never_sent_or_destroyed();
}

#[tokio::test]
async fn html_fallback_must_be_the_same_plain_part() {
    for html in [
        json!([{"partId":"b","type":"text/html"}]),
        json!([{"partId":"other","type":"text/plain"}]),
    ] {
        let (s, b) = setup(Fault::None).await;
        b.mutate(|e| e["htmlBody"] = html);
        let v = version(&s).await;
        failed(&replace(&s, &v).await);
        b.assert_no_writes();
    }
}

#[tokio::test]
async fn client_destroy_and_recreate_of_original_after_creation_refuses_retirement() {
    let (s, b) = setup(Fault::DeleteOldAfterCreate).await;
    let v = version(&s).await;
    let reply = replace(&s, &v).await;
    failed(&reply);
    assert_eq!(
        reply["error"]["data"]["stage"],
        "replacement_readback_failed"
    );
    assert_eq!(reply["error"]["data"]["retry_safe"], false);
    assert_eq!(reply["error"]["data"]["replacement_email_id"], "new-1");
    assert_eq!(b.0.lock().unwrap().retires, 0);
    b.assert_never_sent_or_destroyed();
}

#[tokio::test]
async fn blank_original_from_never_falls_back_to_the_session_owner() {
    for from in ["", " ", "\t", " bob@example.com "] {
        let (s, b) = setup(Fault::None).await;
        let mut v = version(&s).await;
        b.mutate(|e| e["from"][0]["email"] = json!(from));
        let read = call_tool(
            harness_config(&s.uri()),
            "get_draft_version",
            json!({"email_id":"old"}),
        )
        .await;
        failed(&read);
        assert!(
            read["error"]["message"]
                .as_str()
                .unwrap()
                .contains("owned From")
        );
        // A malformed backend field must fail even when state/revision match.
        v["state"] = json!(b.0.lock().unwrap().state.to_string());
        let update = replace(&s, &v).await;
        failed(&update);
        assert!(
            update["error"]["message"]
                .as_str()
                .unwrap()
                .contains("owned From")
        );
        b.assert_no_writes();
    }
}

#[tokio::test]
async fn rfc_line_endings_empty_subject_and_bracketed_reply_id_are_normalized_before_create() {
    let (s, b) = setup(Fault::RfcNormalization).await;
    let reply=call_tool(harness_config(&s.uri()),"save_draft",json!({"from":"bob@example.com","to":["recipient@example.test"],"subject":"","body":"Hi 👋\r\nSecond line\r\n","in_reply_to":"<thread@example.test>"})).await;
    data(&reply);
    {
        let state = b.0.lock().unwrap();
        let create = &state
            .requests
            .iter()
            .flat_map(|r| r["methodCalls"].as_array().unwrap())
            .find(|c| c[1].get("create").is_some())
            .unwrap()[1]["create"]["draft"];
        assert_eq!(create["bodyValues"]["b"]["value"], "Hi 👋\nSecond line\n");
        assert_eq!(create["inReplyTo"], json!(["thread@example.test"]));
        drop(state);
    }
    let (s, b) = setup(Fault::RfcNormalization).await;
    let v = version(&s).await;
    let mut args = update_args(&v);
    args["body"] = json!("one\r\ntwo");
    args["subject"] = json!("  Updated");
    data(&call_tool(harness_config(&s.uri()), "update_draft", args).await);
    assert_eq!(
        b.0.lock().unwrap().emails["new-1"]["bodyValues"]["b"]["value"],
        "one\ntwo"
    );
    assert_eq!(b.0.lock().unwrap().emails["new-1"]["subject"], "Updated");
}

#[tokio::test]
async fn invalid_caller_content_is_refused_before_any_email_is_created() {
    for (key, value) in [
        ("from", json!(" ")),
        ("to", json!(["Name <recipient@example.test>"])),
        ("subject", json!("line\r\nbreak")),
        ("body", json!("lone\rcarriage")),
        ("body", json!("nul\u{0}byte")),
        ("in_reply_to", json!("<>")),
    ] {
        let (s, b) = setup(Fault::None).await;
        let mut args = json!({"from":"bob@example.com","to":["recipient@example.test"],"subject":"Original","body":"Original body"});
        args[key] = value.clone();
        failed(&call_tool(harness_config(&s.uri()), "save_draft", args).await);
        if key != "in_reply_to" {
            let v = version(&s).await;
            let mut args = update_args(&v);
            args[key] = value;
            failed(&call_tool(harness_config(&s.uri()), "update_draft", args).await);
        }
        b.assert_no_writes();
    }
}
