//! Handler-level tests for `list_emails_since` and `get_emails`.
//!
//! Like `query_ids_tests`, every test drives a real `tools/call` through the
//! router, so assertions are on what a client receives. The backend is a
//! synthetic Stalwart that resolves JMAP back-references itself, so a request
//! that names the wrong `resultOf` or path gets nothing back, the way a real
//! server would answer it. Nothing here touches a real mailbox.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};

use crate::tests::{call_tool, harness_config, list_tools};

const ACCOUNT: &str = "acct-1";
const STATE: &str = "st-7";

#[derive(Clone)]
enum Changes {
    /// Answer `Email/changes` from `old` with these lists.
    Log {
        old: &'static str,
        new: &'static str,
        created: Vec<&'static str>,
        updated: Vec<&'static str>,
        destroyed: Vec<&'static str>,
        has_more: bool,
    },
    /// RFC 8620 §5.2: the state is too old or unknown.
    CannotCalculate,
    /// Any other method failure.
    ServerFail,
}

#[derive(Clone)]
struct MailBackend {
    /// Newest first, the order the server sorts `receivedAt` descending in.
    emails: Vec<Value>,
    changes: Changes,
}

/// `n` emails one minute apart from 2026-11-26T00:00:00Z. Every fifth one is
/// in the archive rather than the inbox.
fn synthetic(n: usize) -> Vec<Value> {
    let mut v: Vec<Value> = (0..n)
        .map(|i| {
            let mailbox = if i % 5 == 3 { "mb-archive" } else { "mb-inbox" };
            json!({
                "id": format!("e-{i:04}"),
                "threadId": format!("t-{i}"),
                "mailboxIds": { mailbox: true },
                "from": [{ "name": "Alice Chen", "email": "alice.chen@example.net" }],
                "to": [{ "email": "bob@example.com" }],
                "subject": format!("note {i}"),
                "receivedAt": format!("2026-11-26T{:02}:{:02}:00Z", i / 60, i % 60),
                "preview": "short preview",
                "keywords": { "$seen": true },
                "hasAttachment": false,
                "size": 1200,
                "textBody": [{ "partId": "1", "type": "text/plain" }],
                "bodyValues": { "1": { "value": format!("body of {i}"), "isTruncated": false } },
                "attachments": []
            })
        })
        .collect();
    v.reverse();
    v
}

fn backend(n: usize) -> MailBackend {
    MailBackend {
        emails: synthetic(n),
        changes: Changes::CannotCalculate,
    }
}

impl MailBackend {
    fn email_get(&self, args: &Value, ids: &[String]) -> Value {
        let mut list = Vec::new();
        let mut not_found = Vec::new();
        for id in ids {
            match self.emails.iter().find(|e| e["id"] == json!(id)) {
                Some(e) => {
                    let mut e = e.clone();
                    if args["fetchTextBodyValues"] != json!(true) {
                        e.as_object_mut().unwrap().remove("bodyValues");
                    }
                    if let Some(cap) = args["maxBodyValueBytes"].as_u64()
                        && let Some(values) = e["bodyValues"].as_object_mut()
                    {
                        for v in values.values_mut() {
                            let text = v["value"].as_str().unwrap_or_default().to_owned();
                            if text.len() as u64 > cap {
                                // Fixtures are ASCII, so a byte cut is a char cut.
                                v["value"] = json!(text[..usize::try_from(cap).unwrap()]);
                                v["isTruncated"] = json!(true);
                            }
                        }
                    }
                    list.push(e);
                }
                None => not_found.push(id.clone()),
            }
        }
        json!({ "accountId": ACCOUNT, "state": STATE, "list": list, "notFound": not_found })
    }

    fn email_query(&self, args: &Value) -> Result<Value, (&'static str, String)> {
        if args["sort"] != json!([{ "property": "receivedAt", "isAscending": false }]) {
            return Err(("unsupportedSort", format!("got {}", args["sort"])));
        }
        let filter = &args["filter"];
        let hits: Vec<&Value> = self
            .emails
            .iter()
            .filter(|e| {
                filter["inMailbox"]
                    .as_str()
                    .is_none_or(|m| e["mailboxIds"][m] == json!(true))
            })
            // Whole-second fixture dates of one width compare correctly as text.
            .filter(|e| {
                filter["after"]
                    .as_str()
                    .is_none_or(|a| e["receivedAt"].as_str().unwrap() >= a)
            })
            .filter(|e| {
                filter["before"]
                    .as_str()
                    .is_none_or(|b| e["receivedAt"].as_str().unwrap() < b)
            })
            .filter(|e| {
                filter["notKeyword"]
                    .as_str()
                    .is_none_or(|k| e["keywords"][k].is_null())
            })
            .filter(|e| {
                filter["from"]
                    .as_str()
                    .is_none_or(|from| e["from"].to_string().contains(from))
            })
            .collect();
        let position = usize::try_from(args["position"].as_u64().unwrap_or(0)).unwrap();
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(u64::MAX)).unwrap();
        let ids: Vec<&Value> = hits
            .iter()
            .skip(position)
            .take(limit)
            .map(|e| &e["id"])
            .collect();
        Ok(json!({
            "accountId": ACCOUNT,
            "queryState": "qs-1",
            "canCalculateChanges": true,
            "position": position,
            "ids": ids,
            "total": hits.len(),
        }))
    }

    fn email_changes(&self, args: &Value) -> Result<Value, (&'static str, String)> {
        match &self.changes {
            Changes::CannotCalculate => Err(("cannotCalculateChanges", "state too old".into())),
            Changes::ServerFail => Err(("serverFail", "the change log is broken".into())),
            Changes::Log {
                old,
                new,
                created,
                updated,
                destroyed,
                has_more,
            } => {
                if args["sinceState"] != json!(old) {
                    return Err(("cannotCalculateChanges", "unknown state".into()));
                }
                Ok(json!({
                    "accountId": ACCOUNT,
                    "oldState": old,
                    "newState": new,
                    "hasMoreChanges": has_more,
                    "created": created,
                    "updated": updated,
                    "destroyed": destroyed,
                }))
            }
        }
    }
}

/// Resolve a `#ids` back-reference against the responses already produced in
/// this request, as RFC 8620 §3.7 specifies. Only the simple `/key` paths the
/// tools use are supported; anything else resolves to nothing.
fn resolve_ids(args: &Value, done: &[Value]) -> Vec<String> {
    if let Some(ids) = args["ids"].as_array() {
        return ids
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
    }
    let r = &args["#ids"];
    let Some(prior) = done
        .iter()
        .find(|resp| resp[2] == r["resultOf"] && resp[0] == r["name"])
    else {
        return Vec::new();
    };
    let key = r["path"]
        .as_str()
        .unwrap_or_default()
        .trim_start_matches('/');
    prior[1][key]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

impl wiremock::Respond for MailBackend {
    fn respond(&self, req: &wiremock::Request) -> wiremock::ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).expect("JMAP request body is JSON");
        let mut done: Vec<Value> = Vec::new();
        for call in body["methodCalls"].as_array().cloned().unwrap_or_default() {
            let name = call[0].as_str().unwrap_or_default();
            let args = &call[1];
            let call_id = call[2].clone();
            let answer = match name {
                "Email/get" => Ok(self.email_get(args, &resolve_ids(args, &done))),
                "Email/query" => self.email_query(args),
                "Email/changes" => self.email_changes(args),
                "Mailbox/get" => Ok(json!({ "list": [
                    { "id": "mb-archive", "role": "archive", "name": "Archive" },
                    { "id": "mb-inbox", "role": "inbox", "name": "Inbox" },
                ], "notFound": args["ids"].as_array().into_iter().flatten()
                    .filter(|id| !matches!(id.as_str(), Some("mb-archive" | "mb-inbox")))
                    .collect::<Vec<_>>() })),
                other => Err(("unknownMethod", format!("unexpected method {other}"))),
            };
            match answer {
                Ok(payload) => done.push(json!([name, payload, call_id])),
                Err((kind, description)) => {
                    done.push(
                        json!(["error", { "type": kind, "description": description }, call_id]),
                    );
                }
            }
        }
        wiremock::ResponseTemplate::new(200).set_body_json(json!({ "methodResponses": done }))
    }
}

async fn mock(backend: MailBackend) -> wiremock::MockServer {
    use wiremock::matchers::{method as wm, path as wp};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(wm("GET"))
        .and(wp("/.well-known/jmap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "apiUrl": format!("{}/jmap/", server.uri()),
            "downloadUrl": "d", "uploadUrl": "u",
            "username": "bob@example.com",
            "primaryAccounts": { "urn:ietf:params:jmap:mail": ACCOUNT }
        })))
        .mount(&server)
        .await;
    Mock::given(wm("POST"))
        .and(wp("/jmap/"))
        .respond_with(backend)
        .mount(&server)
        .await;
    server
}

/// Every JMAP request body the backend received, in order.
async fn requests(server: &wiremock::MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path() == "/jmap/")
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .collect()
}

fn methods(request: &Value) -> Vec<String> {
    request["methodCalls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c[0].as_str().unwrap().to_owned())
        .collect()
}

fn ok(out: &Value) -> &Value {
    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    &out["result"]["structuredContent"]
}

fn ids(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_owned())
        .collect()
}

fn expected(range: impl Iterator<Item = usize>) -> Vec<String> {
    range.map(|i| format!("e-{i:04}")).collect()
}

#[tokio::test]
async fn both_tools_are_advertised_read_only_with_their_bounds() {
    let stalwart = mock(backend(0)).await;
    let out = list_tools(harness_config(&stalwart.uri())).await;
    let tools = out["result"]["tools"].as_array().unwrap();
    let tool = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == json!(name))
            .expect("the tool is advertised")
            .clone()
    };
    let list = tool("list_emails_since");
    let get = tool("get_emails");
    for t in [&list, &get] {
        assert_eq!(t["annotations"]["readOnlyHint"], json!(true), "{t}");
        assert_eq!(t["annotations"]["destructiveHint"], json!(false), "{t}");
        assert_eq!(
            t["inputSchema"]["additionalProperties"],
            json!(false),
            "{t}"
        );
    }
    let limit = &list["inputSchema"]["properties"]["limit"];
    assert_eq!(limit["minimum"], 1, "{list}");
    assert_eq!(limit["maximum"], 200, "{list}");
    let ids = &get["inputSchema"]["properties"]["ids"];
    assert_eq!(ids["minItems"], 1, "{get}");
    assert_eq!(ids["maxItems"], 100, "{get}");
    assert_eq!(get["inputSchema"]["required"], json!(["ids"]), "{get}");
}

/// 250 messages in a day are two list calls of one JMAP request each, newest
/// first, continued with the tool's own `next_position`.
#[tokio::test]
async fn a_day_of_mail_is_two_list_calls() {
    let stalwart = mock(backend(250)).await;
    let cfg = harness_config(&stalwart.uri());

    let out = call_tool(
        cfg.clone(),
        "list_emails_since",
        json!({ "received_after": "2026-11-26T00:00:00Z", "limit": 200 }),
    )
    .await;
    let page = ok(&out);
    assert_eq!(page["mode"], json!("query"));
    assert_eq!(ids(&page["emails"]), expected((50..250).rev()));
    assert_eq!(page["has_more"], json!(true));
    assert_eq!(page["next_position"], json!(200));
    assert_eq!(page["total"], json!(250));
    assert_eq!(page["state"], json!(STATE));
    let first = &page["emails"][0];
    assert_eq!(first["thread_id"], json!("t-249"));
    assert_eq!(
        first["from"],
        json!(["Alice Chen <alice.chen@example.net>"])
    );
    assert_eq!(first["mailbox_ids"], json!(["mb-inbox"]));
    assert_eq!(first["keywords"], json!(["$seen"]));
    assert!(
        first["preview"]
            .as_str()
            .unwrap()
            .contains("trust=\"external\""),
        "{first}"
    );

    let out = call_tool(
        cfg,
        "list_emails_since",
        json!({ "received_after": "2026-11-26T00:00:00Z", "limit": 200, "position": 200 }),
    )
    .await;
    let page = ok(&out);
    assert_eq!(ids(&page["emails"]), expected((0..50).rev()));
    assert_eq!(page["has_more"], json!(false));
    assert_eq!(page["next_position"], Value::Null);

    let sent = requests(&stalwart).await;
    assert_eq!(sent.len(), 2, "one JMAP request per call");
    assert_eq!(
        methods(&sent[0]),
        vec!["Email/get", "Email/query", "Email/get"],
        "the state is read before the query, in the same request"
    );
}

#[tokio::test]
async fn mailbox_and_window_go_to_the_server_as_the_filter() {
    let stalwart = mock(backend(20)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "list_emails_since",
        json!({ "mailbox_id": "mb-inbox", "received_after": "2026-11-26T00:10:00Z" }),
    )
    .await;
    let page = ok(&out);
    // 10..20 minus the archived 13 and 18.
    assert_eq!(
        ids(&page["emails"]),
        expected([19, 17, 16, 15, 14, 12, 11, 10].into_iter())
    );
    let sent = requests(&stalwart).await;
    assert_eq!(
        sent[0]["methodCalls"][1][1]["filter"],
        json!({ "inMailbox": "mb-inbox", "after": "2026-11-26T00:10:00Z" })
    );
    assert_eq!(
        sent[0]["methodCalls"][1][1]["limit"],
        json!(100),
        "default page"
    );
}

/// With a saved state, only the change log is read: one request, three
/// methods, and the next state is the log's `newState`.
#[tokio::test]
async fn since_state_returns_only_what_changed() {
    let mut b = backend(10);
    b.changes = Changes::Log {
        old: STATE,
        new: "st-8",
        created: vec!["e-0009", "e-0007"],
        updated: vec!["e-0003", "e-0002"],
        destroyed: vec!["e-0001"],
        has_more: false,
    };
    let stalwart = mock(b).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "list_emails_since",
        json!({ "mailbox_id": "mb-inbox", "since_state": STATE }),
    )
    .await;
    let page = ok(&out);
    assert_eq!(page["mode"], json!("changes"));
    assert_eq!(page["state"], json!("st-8"));
    assert_eq!(page["has_more"], json!(false));
    // e-0003 is archived, so it is filtered rather than shown.
    assert_eq!(ids(&page["emails"]), expected([9, 7, 2].into_iter()));
    assert_eq!(page["filtered_out"], json!(1));
    assert_eq!(page["emails"][0]["change"], json!("created"));
    assert_eq!(page["emails"][2]["change"], json!("updated"));
    assert_eq!(page["destroyed_ids"], json!(["e-0001"]));

    let sent = requests(&stalwart).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(
        methods(&sent[0]),
        vec!["Email/changes", "Email/get", "Email/get", "Mailbox/get"]
    );
    assert_eq!(sent[0]["methodCalls"][0][1]["maxChanges"], json!(100));
}

/// A state the server can no longer resume falls back to the window, and
/// says so; the caller gets a fresh state to resume from next time.
#[tokio::test]
async fn cannot_calculate_changes_falls_back_to_the_window() {
    let stalwart = mock(backend(30)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "list_emails_since",
        json!({ "since_state": "st-ancient", "received_after": "2026-11-26T00:25:00Z" }),
    )
    .await;
    let page = ok(&out);
    assert_eq!(page["mode"], json!("query_fallback"));
    assert!(
        page["fallback_reason"]
            .as_str()
            .unwrap()
            .contains("cannotCalculateChanges"),
        "{page}"
    );
    assert_eq!(ids(&page["emails"]), expected((25..30).rev()));
    assert_eq!(page["state"], json!(STATE));

    let sent = requests(&stalwart).await;
    assert_eq!(sent.len(), 2);
    assert_eq!(methods(&sent[0])[0], "Email/changes");
    assert_eq!(
        methods(&sent[1]),
        vec!["Email/get", "Email/query", "Email/get"]
    );
}

/// Only `cannotCalculateChanges` falls back. Any other failure is the
/// caller's to see, not something to answer with a plausible query.
#[tokio::test]
async fn other_change_log_failures_are_not_papered_over() {
    let mut b = backend(5);
    b.changes = Changes::ServerFail;
    let stalwart = mock(b).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "list_emails_since",
        json!({ "since_state": STATE, "received_after": "2026-11-26T00:00:00Z" }),
    )
    .await;
    assert_ne!(out["result"]["isError"].as_bool(), Some(false), "{out}");
    assert!(out.to_string().contains("serverFail"), "{out}");
    assert_eq!(requests(&stalwart).await.len(), 1, "no fallback request");
}

#[tokio::test]
async fn a_change_log_that_cannot_advance_is_refused() {
    let mut b = backend(5);
    b.changes = Changes::Log {
        old: STATE,
        new: STATE,
        created: vec![],
        updated: vec![],
        destroyed: vec![],
        has_more: true,
    };
    let stalwart = mock(b).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "list_emails_since",
        json!({ "since_state": STATE }),
    )
    .await;
    assert_ne!(out["result"]["isError"].as_bool(), Some(false), "{out}");
    assert!(out.to_string().contains("hasMoreChanges"), "{out}");
}

#[tokio::test]
async fn a_change_log_longer_than_max_changes_is_refused() {
    let mut b = backend(5);
    b.changes = Changes::Log {
        old: STATE,
        new: "st-8",
        created: vec!["e-0004", "e-0003"],
        updated: vec!["e-0002"],
        destroyed: vec![],
        has_more: false,
    };
    let stalwart = mock(b).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "list_emails_since",
        json!({ "since_state": STATE, "limit": 2 }),
    )
    .await;
    assert_ne!(out["result"]["isError"].as_bool(), Some(false), "{out}");
    assert!(out.to_string().contains("maxChanges"), "{out}");
}

#[tokio::test]
async fn an_over_limit_page_is_refused_before_the_backend_is_asked() {
    let stalwart = mock(backend(5)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "list_emails_since",
        json!({ "limit": 201 }),
    )
    .await;
    assert_ne!(out["result"]["isError"].as_bool(), Some(false), "{out}");
    assert!(requests(&stalwart).await.is_empty());
}

/// Many whole messages in one `Email/get`, in the caller's order, with the
/// missing ones named rather than dropped.
#[tokio::test]
async fn get_emails_reads_many_messages_in_one_request() {
    let stalwart = mock(backend(10)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "get_emails",
        json!({ "ids": ["e-0007", "e-0002", "gone", "e-0007"] }),
    )
    .await;
    let res = ok(&out);
    assert_eq!(ids(&res["emails"]), vec!["e-0007", "e-0002"]);
    assert_eq!(res["not_found"], json!(["gone"]));
    let first = &res["emails"][0];
    let body = first["body_text"].as_str().unwrap();
    assert!(body.contains("body of 7"), "{body}");
    assert!(body.contains("trust=\"external\""), "{body}");
    assert_eq!(first["body_truncated"], json!(false));
    assert_eq!(first["untrusted_content"], json!(true));

    let sent = requests(&stalwart).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(methods(&sent[0]), vec!["Email/get"]);
    let args = &sent[0]["methodCalls"][0][1];
    assert_eq!(args["ids"], json!(["e-0007", "e-0002", "gone"]));
    assert_eq!(args["fetchTextBodyValues"], json!(true));
    assert_eq!(args["maxBodyValueBytes"], json!(32768));
}

#[tokio::test]
async fn get_emails_reports_a_body_cut_by_the_server() {
    let mut b = backend(1);
    b.emails[0]["bodyValues"]["1"]["value"] = json!("x".repeat(5000));
    let stalwart = mock(b).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "get_emails",
        json!({ "ids": ["e-0000"], "max_body_bytes": 1024 }),
    )
    .await;
    let res = ok(&out);
    assert_eq!(res["emails"][0]["body_truncated"], json!(true), "{res}");
    assert_eq!(
        requests(&stalwart).await[0]["methodCalls"][0][1]["maxBodyValueBytes"],
        json!(1024)
    );
}

/// The start of a newsletter is often only styles, so the cap counts for the
/// text, and only an HTML email that was cut is fetched again.
#[tokio::test]
async fn get_emails_caps_the_text_of_an_html_email_not_its_markup() {
    let mut b = backend(3);
    b.emails[0]["textBody"][0]["type"] = json!("text/html");
    b.emails[0]["bodyValues"]["1"]["value"] = json!(format!(
        "<style>{}</style><p>The one sentence</p>",
        ".a{}".repeat(1000)
    ));
    b.emails[1]["bodyValues"]["1"]["value"] = json!("x".repeat(5000));
    let stalwart = mock(b).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "get_emails",
        json!({ "ids": ["e-0000", "e-0001", "e-0002"], "max_body_bytes": 1024 }),
    )
    .await;
    let emails = &ok(&out)["emails"];
    assert_eq!(ids(emails), ["e-0000", "e-0001", "e-0002"]);
    assert_eq!(emails[1]["body_truncated"], json!(true));
    let body = emails[2]["body_text"].as_str().unwrap();
    assert!(body.contains("\nThe one sentence\n"), "{body}");
    assert_eq!(emails[2]["body_truncated"], json!(false));

    let sent = requests(&stalwart).await;
    assert_eq!(sent.len(), 2);
    let args = &sent[1]["methodCalls"][0][1];
    assert_eq!(args["ids"], json!(["e-0002"]));
    assert_eq!(args["maxBodyValueBytes"], json!(262_144));
}

#[tokio::test]
async fn get_emails_refuses_more_than_100_ids_before_the_backend_is_asked() {
    let stalwart = mock(backend(1)).await;
    let many: Vec<String> = (0..101).map(|i| format!("e-{i:04}")).collect();
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "get_emails",
        json!({ "ids": many }),
    )
    .await;
    assert_ne!(out["result"]["isError"].as_bool(), Some(false), "{out}");
    assert!(requests(&stalwart).await.is_empty());
}

#[tokio::test]
async fn recent_emails_are_those_of_the_inbox_unless_told_otherwise() {
    let server = mock(backend(5)).await;
    for (args, expected) in [
        (json!({}), vec!["e-0004", "e-0002", "e-0001", "e-0000"]),
        (json!({ "mailbox_id": "mb-archive" }), vec!["e-0003"]),
    ] {
        let out = call_tool(harness_config(&server.uri()), "list_recent_emails", args).await;
        assert_eq!(ids(&ok(&out)["emails"]), expected);
    }
    let out = call_tool(
        harness_config(&server.uri()),
        "list_recent_emails",
        json!({ "limit": 1 }),
    )
    .await;
    let answer = ok(&out);
    assert_eq!(ids(&answer["emails"]), ["e-0004"]);
    assert_eq!(answer["total"], 4);
}

#[tokio::test]
async fn a_search_needs_no_text_and_combines_its_conditions() {
    let mut mails = backend(6);
    // Newest first, so these are e-0005 and e-0001.
    mails.emails[0]["keywords"] = json!({});
    mails.emails[4]["keywords"] = json!({});
    mails.emails[4]["from"] = json!([{ "email": "carol@example.net" }]);
    let server = mock(mails).await;
    for (args, expected) in [
        (json!({ "unread_only": true }), vec!["e-0005", "e-0001"]),
        (
            json!({ "unread_only": true, "from": " carol " }),
            vec!["e-0001"],
        ),
        (
            json!({ "received_after": "2026-11-26T00:04:00Z", "received_before": "2026-11-27" }),
            vec!["e-0005", "e-0004"],
        ),
        (json!({ "received_before": "2026-11-26" }), vec![]),
        (
            json!({ "from": "alice", "mailbox_id": "mb-archive" }),
            vec!["e-0003"],
        ),
    ] {
        let out = call_tool(harness_config(&server.uri()), "search_emails", args.clone()).await;
        let results = &ok(&out)["results"];
        assert_eq!(ids(results), expected, "{args}");
        for hit in results.as_array().unwrap() {
            let archived = hit["id"] == "e-0003";
            let name = if archived { "Archive" } else { "Inbox" };
            assert_eq!(hit["mailboxes"], json!([name]), "{hit}");
        }
    }
    // None of them has a passage to show, so none was asked for.
    let asked = requests(&server).await;
    assert!(
        asked
            .iter()
            .flat_map(methods)
            .all(|m| m != "SearchSnippet/get")
    );
}

#[tokio::test]
async fn a_search_without_a_usable_condition_is_refused() {
    let server = mock(backend(1)).await;
    for args in [
        json!({}),
        json!({ "query": " ", "mailbox_id": "mb-inbox" }),
        json!({ "received_after": "yesterday" }),
        json!({ "received_after": "2026-13-01" }),
    ] {
        let out = call_tool(harness_config(&server.uri()), "search_emails", args.clone()).await;
        assert!(out["error"]["message"].is_string(), "{args}: {out}");
    }
    assert!(requests(&server).await.is_empty());
}

#[tokio::test]
async fn an_unknown_folder_is_not_an_empty_one() {
    let server = mock(backend(1)).await;
    for (tool, more) in [
        ("list_recent_emails", json!({})),
        ("search_emails", json!({ "query": "x" })),
        (
            "list_emails_since",
            json!({ "received_after": "2026-11-01T00:00:00Z" }),
        ),
    ] {
        let mut args = json!({ "mailbox_id": "mb-gone" });
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let out = call_tool(harness_config(&server.uri()), tool, args).await;
        let message = out["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("list_mailboxes"), "{tool}: {out}");
    }
    let args = json!({ "mailbox_ids": ["mb-gone"] });
    let out = call_tool(harness_config(&server.uri()), "get_unread_summary", args).await;
    let message = out["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("list_mailboxes"), "{out}");
}
