//! Handler-level tests for `query_email_ids`.
//!
//! Every test drives a real `tools/call` through the router built by
//! `crate::tests` — `initialize`, then the call, on a **cloned** router — so
//! each assertion is on what a client receives rather than on what a function
//! returns. The backend is a synthetic Stalwart; nothing here touches a real
//! mailbox.
//!
//! They live in their own file rather than in `main.rs` because there are
//! enough of them to bury the transport tests that module exists for.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::config::Config;
use crate::tests::{call_tool, harness_config, list_tools};

// ----- query_email_ids harness -----
//
// A synthetic Stalwart that serves `Email/query` the way RFC 8620 §5.5
// permits: it owns the sort order (including the tie order between equal
// `receivedAt` values), it may enforce a smaller `limit` than the one
// asked for, and it may decline to compute `total`. Everything the tool
// must cope with is a field of this struct rather than a separate mock.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The JMAP endpoint itself fails (503).
    HttpFailure,
    /// `Email/query` answers a method-level JMAP error.
    MethodError,
    /// The response window is not the one that was asked for.
    ShiftedPosition,
    /// The response is for a different account.
    ForeignAccount,
    /// More ids than the limit allowed.
    OverLongPage,
    /// No `queryState` at all.
    MissingQueryState,
    /// No `position` at all.
    MissingPosition,
    /// No `ids` at all.
    MissingIds,
    /// An id repeated inside one page.
    DuplicateIds,
    /// An empty string where an id belongs.
    EmptyId,
    /// A `total` smaller than the window already handed out.
    TotalBehindTheWindow,
    /// A `total` that is not an unsigned integer at all.
    TotalNotANumber,
    /// A page whose position plus its ids runs past what a `position`
    /// argument can even express.
    PositionBeyondTheAddressableRange,
    /// An empty page while `total` says results remain — the shape that
    /// makes an enumerator stop early and believe it saw everything.
    EmptyPageWithResultsRemaining,
}

#[derive(Clone)]
struct QueryBackend {
    mailbox_id: String,
    /// `(id, receivedAt)` in the server's own stable `receivedAt`
    /// ascending order. Ties are written in the order this server always
    /// returns them, so a test can assert the tool never re-orders or
    /// locally sorts a page.
    emails: Vec<(String, String)>,
    /// The cap this server enforces on `limit`; RFC 8620 §5.5 says the
    /// enforced limit comes back with the response.
    server_max_limit: usize,
    /// Whether the server honours `calculateTotal`.
    calculate_total: bool,
    /// The account id this server hands out at session discovery.
    account_id: String,
    query_state: String,
    fault: Fault,
}

impl QueryBackend {
    /// The ids matching `filter`, in this server's stable order.
    fn matching(&self, filter: &serde_json::Value) -> Vec<&(String, String)> {
        if filter.get("inMailbox").and_then(|v| v.as_str()) != Some(self.mailbox_id.as_str()) {
            return Vec::new();
        }
        // `after` is inclusive and `before` exclusive (RFC 8621 §4.4.1).
        let after = filter.get("after").and_then(|v| v.as_str());
        let before = filter.get("before").and_then(|v| v.as_str());
        self.emails
            .iter()
            .filter(|(_, at)| {
                after.is_none_or(|a| !instant_lt(at, a)) && before.is_none_or(|b| instant_lt(at, b))
            })
            .collect()
    }

    /// Refuse a request this backend does not implement, the way a JMAP server
    /// would.
    ///
    /// Without this the mock is a **grader with the same blind spot as the
    /// code**: it holds its fixture in `receivedAt` order and slices it, so it
    /// answers identically whether the `sort` argument arrived, arrived
    /// changed, or never arrived at all. The equal-date tie-order test then
    /// passes on a handler that sends no sort — which is the one thing that
    /// test exists to rule out. RFC 8620 §5.5 gives a server `unsupportedSort`
    /// for exactly this, so the mock uses it.
    fn unsupported(&self, args: &serde_json::Value) -> Option<(&'static str, String)> {
        let sort = args.get("sort");
        if sort != Some(&serde_json::json!([{ "property": "receivedAt", "isAscending": true }])) {
            return Some((
                "unsupportedSort",
                format!("this backend sorts by receivedAt ascending only, got {sort:?}"),
            ));
        }
        for (name, expected) in [
            ("collapseThreads", serde_json::json!(false)),
            ("calculateTotal", serde_json::json!(true)),
        ] {
            if args.get(name) != Some(&expected) {
                return Some((
                    "invalidArguments",
                    format!(
                        "{name} must be sent as {expected}, got {:?}",
                        args.get(name)
                    ),
                ));
            }
        }
        if args.get("accountId").and_then(|v| v.as_str()) != Some(self.account_id.as_str()) {
            return Some((
                "invalidArguments",
                format!("wrong accountId: {:?}", args.get("accountId")),
            ));
        }
        for name in ["position", "limit"] {
            if args.get(name).and_then(serde_json::Value::as_u64).is_none() {
                return Some((
                    "invalidArguments",
                    format!(
                        "{name} must be an unsigned integer, got {:?}",
                        args.get(name)
                    ),
                ));
            }
        }
        None
    }

    fn query_response(&self, args: &serde_json::Value, call_id: &str) -> serde_json::Value {
        if let Some((error_type, description)) = self.unsupported(args) {
            return serde_json::json!([
                "error",
                { "type": error_type, "description": description },
                call_id
            ]);
        }
        let hits = self.matching(args.get("filter").unwrap_or(&serde_json::Value::Null));
        let total = hits.len();
        let position = args
            .get("position")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| usize::try_from(p).ok())
            .unwrap_or(0);
        let requested = args
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .and_then(|l| usize::try_from(l).ok())
            .unwrap_or(usize::MAX);
        let enforced = requested.min(self.server_max_limit);
        let take = if self.fault == Fault::OverLongPage {
            enforced + 1
        } else {
            enforced
        };
        let mut ids: Vec<String> = hits
            .iter()
            .skip(position)
            .take(take)
            .map(|(id, _)| id.clone())
            .collect();
        match self.fault {
            Fault::EmptyPageWithResultsRemaining => ids.clear(),
            // An id at whatever position was asked for, so that a caller
            // asking for the last addressable position gets a page whose
            // continuation cannot be named.
            Fault::PositionBeyondTheAddressableRange => ids = vec!["e-tail".to_owned()],
            Fault::DuplicateIds => {
                if let Some(first) = ids.first().cloned()
                    && ids.len() > 1
                {
                    ids[1] = first;
                }
            }
            Fault::EmptyId => {
                if !ids.is_empty() {
                    ids[0] = String::new();
                }
            }
            _ => {}
        }
        let account = if self.fault == Fault::ForeignAccount {
            "acct-somebody-else".to_owned()
        } else {
            args.get("accountId")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let reported_position = if self.fault == Fault::ShiftedPosition {
            position + 1
        } else {
            position
        };
        let mut payload = serde_json::json!({
            "accountId": account,
            "canCalculateChanges": false,
            "ids": ids,
        });
        if self.fault != Fault::MissingPosition {
            payload["position"] = serde_json::json!(reported_position);
        }
        if self.fault == Fault::MissingIds {
            payload
                .as_object_mut()
                .expect("payload object")
                .remove("ids");
        }
        if self.fault != Fault::MissingQueryState {
            payload["queryState"] = serde_json::json!(self.query_state);
        }
        if self.calculate_total
            && args.get("calculateTotal") == Some(&serde_json::Value::Bool(true))
        {
            payload["total"] = match self.fault {
                Fault::TotalBehindTheWindow => serde_json::json!(position.saturating_sub(1)),
                Fault::TotalNotANumber => serde_json::json!("lots"),
                _ => serde_json::json!(total),
            };
        }
        if enforced < requested {
            payload["limit"] = serde_json::json!(enforced);
        }
        serde_json::json!(["Email/query", payload, call_id])
    }
}

/// Is `a` chronologically before `b`, for two `UTCDate` strings?
///
/// The whole-second prefix is fixed-width and zero-padded, so it compares
/// lexically; the fractional second does not, and `…00Z` sorts *after*
/// `…00.1Z` as text while coming before it in time. The backend has to model
/// that correctly or a test of the tool's own date handling would be graded by
/// a mock with the same bug.
fn instant_lt(a: &str, b: &str) -> bool {
    fn parts(v: &str) -> (&str, u64) {
        let (seconds, tail) = v.split_at(19.min(v.len()));
        let fraction = tail
            .trim_start_matches('.')
            .trim_end_matches('Z')
            .chars()
            .chain(std::iter::repeat('0'))
            .take(9)
            .collect::<String>()
            .parse()
            .unwrap_or(0);
        (seconds, fraction)
    }
    let (a_secs, a_frac) = parts(a);
    let (b_secs, b_frac) = parts(b);
    (a_secs, a_frac) < (b_secs, b_frac)
}

impl wiremock::Respond for QueryBackend {
    fn respond(&self, req: &wiremock::Request) -> wiremock::ResponseTemplate {
        use wiremock::ResponseTemplate;
        if self.fault == Fault::HttpFailure {
            return ResponseTemplate::new(503);
        }
        let body: serde_json::Value =
            serde_json::from_slice(&req.body).expect("JMAP request body is JSON");
        let calls = body["methodCalls"].as_array().cloned().unwrap_or_default();
        let mut responses = Vec::new();
        for call in &calls {
            let name = call[0].as_str().unwrap_or_default();
            let call_id = call[2].as_str().unwrap_or_default();
            if name != "Email/query" {
                // Not an assertion in here: a panic on the server task is a
                // hang or a 500 rather than a diagnosis. The test asserts on
                // `received_requests` instead.
                responses.push(serde_json::json!([
                    "error",
                    { "type": "forbidden", "description": format!("unexpected method {name}") },
                    call_id
                ]));
                continue;
            }
            if self.fault == Fault::MethodError {
                responses.push(serde_json::json!([
                    "error",
                    { "type": "serverFail", "description": "the query backend failed" },
                    call_id
                ]));
                continue;
            }
            responses.push(self.query_response(&call[1], call_id));
        }
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "methodResponses": responses }))
    }
}

/// `n` emails one minute apart. Ids are zero-padded so that a lexical id
/// sort would agree with the `receivedAt` order — the tool must never need
/// either, and a test that relied on it would not notice.
fn synthetic_emails(n: usize) -> Vec<(String, String)> {
    (0..n)
        .map(|i| {
            (
                format!("e-{i:04}"),
                format!("2026-01-01T{:02}:{:02}:00Z", i / 60, i % 60),
            )
        })
        .collect()
}

fn backend(n: usize) -> QueryBackend {
    QueryBackend {
        mailbox_id: "mb-1".to_owned(),
        emails: synthetic_emails(n),
        server_max_limit: 100,
        calculate_total: true,
        account_id: "acct-1".to_owned(),
        query_state: "qs-1".to_owned(),
        fault: Fault::None,
    }
}

fn faulty(fault: Fault, n: usize) -> QueryBackend {
    QueryBackend {
        fault,
        ..backend(n)
    }
}

async fn mock_query_jmap(backend: QueryBackend) -> wiremock::MockServer {
    use wiremock::matchers::{method as wm, path as wp};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let account_id = backend.account_id.clone();
    Mock::given(wm("GET"))
        .and(wp("/.well-known/jmap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "apiUrl": format!("{}/jmap/", server.uri()),
            "downloadUrl": "d", "uploadUrl": "u",
            "username": "paging@example.test",
            "primaryAccounts": { "urn:ietf:params:jmap:mail": account_id }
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

fn ids_of(page: &serde_json::Value) -> Vec<String> {
    page["ids"]
        .as_array()
        .expect("ids is an array")
        .iter()
        .map(|v| v.as_str().expect("id is a string").to_owned())
        .collect()
}

fn expected_ids(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("e-{i:04}")).collect()
}

/// Every JMAP method name the backend was actually asked for, in order.
async fn methods_called(server: &wiremock::MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path() == "/jmap/")
        .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
        .flat_map(|b| {
            b["methodCalls"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter_map(|c| c[0].as_str().map(ToOwned::to_owned))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The default page: ids for one mailbox, bounded, in the server's order.
#[tokio::test]
async fn query_email_ids_returns_a_bounded_first_page() {
    let stalwart = mock_query_jmap(backend(137)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1" }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    let page = &out["result"]["structuredContent"];
    assert_eq!(page["position"], 0, "got: {out}");
    assert_eq!(ids_of(page), expected_ids(0..50), "got: {out}");
}

/// Follow the tool's own continuation until it says there is no more.
/// Returns every id it produced, in order, and the number of pages.
///
/// The continuation is the tool's `next_position`, never the requested
/// page size added to the requested position: a server that enforces a
/// smaller limit makes those two different numbers, and the difference is
/// a silently skipped id.
async fn enumerate_all(cfg: &Config, args: &serde_json::Value) -> (Vec<String>, usize) {
    let mut ids = Vec::new();
    let mut position = 0_u64;
    let mut pages = 0_usize;
    loop {
        let mut call_args = args.clone();
        call_args["position"] = serde_json::json!(position);
        let out = call_tool(cfg.clone(), "query_email_ids", call_args).await;
        assert_eq!(
            out["result"]["isError"].as_bool(),
            Some(false),
            "page {pages}: {out}"
        );
        let page = &out["result"]["structuredContent"];
        pages += 1;
        assert_eq!(
            page["position"].as_u64(),
            Some(position),
            "the page must start where it was asked to: {out}"
        );
        ids.extend(ids_of(page));
        if page["has_more"] == serde_json::json!(false) {
            assert!(
                page["next_position"].is_null(),
                "a terminal page offers no continuation: {out}"
            );
            break;
        }
        assert_eq!(
            page["has_more"],
            serde_json::json!(true),
            "has_more must be a boolean: {out}"
        );
        position = page["next_position"]
            .as_u64()
            .unwrap_or_else(|| panic_on_missing_next(&out.to_string()));
        assert!(pages < 64, "runaway enumeration at page {pages}");
    }
    (ids, pages)
}

#[allow(clippy::panic)] // a continuing page with no continuation is the bug
fn panic_on_missing_next(rendered: &str) -> u64 {
    panic!("has_more is true but next_position is not a number: {rendered}")
}

/// Enumeration across pages must cover the mailbox exactly: every id once,
/// in the server's order, with nothing skipped at a page seam.
#[tokio::test]
async fn query_email_ids_enumeration_of_137_has_no_gap_and_no_duplicate() {
    let stalwart = mock_query_jmap(backend(137)).await;
    let cfg = harness_config(&stalwart.uri());
    let (ids, pages) = enumerate_all(
        &cfg,
        &serde_json::json!({ "mailbox_id": "mb-1", "limit": 50 }),
    )
    .await;

    assert_eq!(pages, 3, "137 ids at 50 per page is 50 + 50 + 37");
    assert_eq!(ids, expected_ids(0..137), "every id once, in server order");
    let unique: std::collections::BTreeSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "no id may repeat across a seam");
}

/// `total` and the continuation an enumerator needs, on the first page.
#[tokio::test]
async fn query_email_ids_first_page_carries_total_and_a_continuation() {
    let stalwart = mock_query_jmap(backend(137)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 50 }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    let page = &out["result"]["structuredContent"];
    assert_eq!(page["total"], serde_json::json!(137), "got: {out}");
    assert_eq!(page["has_more"], serde_json::json!(true), "got: {out}");
    assert_eq!(page["next_position"], serde_json::json!(50), "got: {out}");
}

/// A backend that ignores `calculateTotal`, which RFC 8620 §5.5 allows.
/// Then a short page proves nothing and only an empty page ends the walk.
fn backend_without_total(n: usize) -> QueryBackend {
    QueryBackend {
        calculate_total: false,
        ..backend(n)
    }
}

/// No `total`: the walk must continue past a full page and stop only on an
/// empty one. 100 ids at 50 per page is also the exact-multiple case, where
/// guessing from a short page would never fire at all.
#[tokio::test]
async fn query_email_ids_without_a_total_continues_until_an_empty_page() {
    let stalwart = mock_query_jmap(backend_without_total(100)).await;
    let cfg = harness_config(&stalwart.uri());
    let (ids, pages) = enumerate_all(
        &cfg,
        &serde_json::json!({ "mailbox_id": "mb-1", "limit": 50 }),
    )
    .await;

    assert_eq!(ids, expected_ids(0..100), "every id once");
    assert_eq!(pages, 3, "50 + 50 + the empty page that proves the end");
}

/// The server may enforce a smaller `limit` than the one asked for. An
/// enumerator that added the *requested* size to the position would skip
/// 30 ids at every seam.
#[tokio::test]
async fn query_email_ids_follows_a_server_enforced_smaller_limit() {
    let stalwart = mock_query_jmap(QueryBackend {
        server_max_limit: 20,
        ..backend_without_total(100)
    })
    .await;
    let cfg = harness_config(&stalwart.uri());
    let (ids, pages) = enumerate_all(
        &cfg,
        &serde_json::json!({ "mailbox_id": "mb-1", "limit": 50 }),
    )
    .await;

    assert_eq!(ids, expected_ids(0..100), "no id skipped at a seam");
    assert_eq!(pages, 6, "five pages of 20 plus the empty one");
}

/// An empty mailbox is a terminal page, not an error.
#[tokio::test]
async fn query_email_ids_on_an_empty_mailbox_is_a_terminal_page() {
    let stalwart = mock_query_jmap(backend(0)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1" }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    let page = &out["result"]["structuredContent"];
    assert_eq!(ids_of(page), Vec::<String>::new(), "got: {out}");
    assert_eq!(page["total"], serde_json::json!(0), "got: {out}");
    assert_eq!(page["has_more"], serde_json::json!(false), "got: {out}");
    assert!(page["next_position"].is_null(), "got: {out}");
}

/// With a `total`, an exact multiple of the page size must end on the last
/// full page rather than spending a round-trip proving it.
#[tokio::test]
async fn query_email_ids_exact_multiple_with_a_total_spends_no_extra_call() {
    let stalwart = mock_query_jmap(backend(100)).await;
    let cfg = harness_config(&stalwart.uri());
    let (ids, pages) = enumerate_all(
        &cfg,
        &serde_json::json!({ "mailbox_id": "mb-1", "limit": 50 }),
    )
    .await;

    assert_eq!(ids, expected_ids(0..100));
    assert_eq!(pages, 2, "the total makes the empty page unnecessary");
    assert_eq!(
        methods_called(&stalwart).await,
        vec!["Email/query", "Email/query"],
        "and no third query was issued"
    );
}

/// Emails sharing a `receivedAt` come back in the server's own tie order.
/// RFC 8620 §5.5 makes that order server-dependent but stable, so the tool
/// must pass it through: a local sort — by id, which is the tempting one —
/// would re-order this page and desynchronise it from the next.
#[tokio::test]
async fn query_email_ids_preserves_the_servers_tie_order_for_equal_dates() {
    let same_moment = "2026-03-01T09:00:00Z";
    let stalwart = mock_query_jmap(QueryBackend {
        emails: vec![
            ("z-1".to_owned(), same_moment.to_owned()),
            ("a-2".to_owned(), same_moment.to_owned()),
            ("m-3".to_owned(), same_moment.to_owned()),
            ("b-4".to_owned(), "2026-03-01T09:01:00Z".to_owned()),
        ],
        ..backend(0)
    })
    .await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1" }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    assert_eq!(
        ids_of(&out["result"]["structuredContent"]),
        vec!["z-1", "a-2", "m-3", "b-4"],
        "the server's tie order, not a local one: {out}"
    );
}

/// The date window's two edges, asserted on the ids at the edges rather
/// than on the filter we sent: RFC 8621 §4.4.1 makes `after` inclusive of
/// its instant and `before` exclusive of it, and getting either backwards
/// costs exactly one email at a window seam — the one an enumerator that
/// walks day by day would drop or double.
#[tokio::test]
async fn query_email_ids_window_is_after_inclusive_and_before_exclusive() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "received_after": "2026-01-01T00:02:00Z",
            "received_before": "2026-01-01T00:05:00Z",
        }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    let page = &out["result"]["structuredContent"];
    assert_eq!(
        ids_of(page),
        expected_ids(2..5),
        "e-0002 is exactly at `after` and must be in; e-0005 is exactly at \
         `before` and must be out: {out}"
    );
    assert_eq!(page["total"], serde_json::json!(3), "got: {out}");
}

/// Each boundary must also work on its own.
#[tokio::test]
async fn query_email_ids_accepts_one_sided_windows() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let cfg = harness_config(&stalwart.uri());

    let from_seven = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "received_after": "2026-01-01T00:07:00Z" }),
    )
    .await;
    assert_eq!(
        ids_of(&from_seven["result"]["structuredContent"]),
        expected_ids(7..10),
        "got: {from_seven}"
    );

    let before_three = call_tool(
        cfg,
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "received_before": "2026-01-01T00:03:00Z" }),
    )
    .await;
    assert_eq!(
        ids_of(&before_three["result"]["structuredContent"]),
        expected_ids(0..3),
        "got: {before_three}"
    );
}

/// Arguments the tool must refuse, and the word the refusal has to carry
/// so the caller can fix it. Nothing here may reach the mail backend: a
/// rejected argument that still costs a query is a rejected argument the
/// caller can use to make the server work.
#[tokio::test]
async fn query_email_ids_rejects_invalid_arguments() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let cfg = harness_config(&stalwart.uri());
    let cases: Vec<(serde_json::Value, &str)> = vec![
        (serde_json::json!({}), "mailbox_id"),
        (serde_json::json!({ "mailbox_id": "" }), "mailbox_id"),
        (serde_json::json!({ "mailbox_id": "   " }), "mailbox_id"),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "limit": 0 }),
            "limit",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "limit": 101 }),
            "limit",
        ),
        // A non-integer or negative paging argument is refused by the
        // schema before the handler runs. serde names the expected type
        // rather than the field — the tool never sees the call, so it
        // cannot improve on the wording — and the refusal is the property
        // that matters here.
        (
            serde_json::json!({ "mailbox_id": "mb-1", "limit": 2.5 }),
            "expected u32",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "position": -1 }),
            "expected u32",
        ),
        // No raw JMAP passthrough: a filter or a sort of one's own is an
        // unknown field, not a widening of the query.
        (
            serde_json::json!({ "mailbox_id": "mb-1", "filter": { "inMailbox": "mb-2" } }),
            "filter",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "sort": [{ "property": "size" }] }),
            "sort",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "received_after": "2026-01-01" }),
            "received_after",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "received_after": "2026-02-30T00:00:00Z" }),
            "received_after",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "received_after": "2026-01-01T24:00:00Z" }),
            "received_after",
        ),
        // A naive local time and a numeric offset both silently shift the
        // window by the caller's timezone; RFC 8620 names a literal Z.
        (
            serde_json::json!({ "mailbox_id": "mb-1", "received_before": "2026-01-01T00:00:00" }),
            "received_before",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "received_before": "2026-01-01T00:00:00+01:00" }),
            "received_before",
        ),
        (
            serde_json::json!({ "mailbox_id": "mb-1", "received_before": "2026-01-01t00:00:00z" }),
            "received_before",
        ),
        (
            serde_json::json!({
                "mailbox_id": "mb-1",
                "received_after": "2026-02-02T00:00:00Z",
                "received_before": "2026-01-01T00:00:00Z",
            }),
            "later than",
        ),
    ];

    for (args, needle) in cases {
        let out = call_tool(cfg.clone(), "query_email_ids", args.clone()).await;
        assert_ne!(
            out["result"]["isError"].as_bool(),
            Some(false),
            "must be refused: {args} -> {out}"
        );
        let rendered = out.to_string();
        assert!(
            rendered.contains(needle),
            "the refusal must name `{needle}`: {args} -> {rendered}"
        );
    }

    assert_eq!(
        methods_called(&stalwart).await,
        Vec::<String>::new(),
        "a refused call must not reach the mail backend at all"
    );
}

/// The cap is the tool's own, and it holds at its edge.
#[tokio::test]
async fn query_email_ids_accepts_the_page_limit_at_its_cap() {
    let stalwart = mock_query_jmap(backend(137)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 100 }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    assert_eq!(
        ids_of(&out["result"]["structuredContent"]).len(),
        100,
        "got: {out}"
    );
}

/// The 47 tools this server advertised before `query_email_ids` existed,
/// captured from a `tools/list` against the base commit. This change is
/// additive, and the cheapest way for that claim to stop being true is for
/// somebody to edit a neighbouring tool's name while working in `mcp.rs`.
const BASELINE_TOOLS: [&str; 47] = [
    "copy_to_mailbox",
    "create_identity",
    "create_mailbox",
    "delete_email",
    "delete_mailbox",
    "download_attachment",
    "empty_spam",
    "empty_trash",
    "forward_email",
    "get_account_info",
    "get_email_headers",
    "get_identities",
    "get_mailbox_info",
    "get_profile",
    "get_unread_summary",
    "get_vacation_response",
    "list_attachments",
    "list_mailboxes",
    "list_recent_activity",
    "list_recent_emails",
    "mark_as_not_spam",
    "mark_as_spam",
    "mark_read",
    "mark_unread",
    "move_to_mailbox",
    "permanently_delete_email",
    "read_email",
    "read_thread",
    "rename_mailbox",
    "reply_email",
    "save_draft",
    "search_emails",
    "send_email",
    "send_email_with_attachments",
    "send_email_with_url_attachment",
    "set_audit_mailbox",
    "set_flag",
    "set_keyword",
    "set_vacation_response",
    "subscribe_mailbox",
    "unset_flag",
    "unset_keyword",
    "unsubscribe_mailbox",
    "update_draft",
    "upload_blob_from_url",
    "verify_session",
    "whoami",
];

/// The tool as a client discovers it: one new entry, read-only, with a schema
/// that admits exactly seven named arguments and nothing else.
#[tokio::test]
async fn query_email_ids_is_advertised_read_only_with_a_closed_schema() {
    let stalwart = mock_query_jmap(backend(0)).await;
    let out = list_tools(harness_config(&stalwart.uri())).await;
    let tools = out["result"]["tools"]
        .as_array()
        .expect("tools/list returns tools");
    let tool = tools
        .iter()
        .find(|t| t["name"] == serde_json::json!("query_email_ids"))
        .expect("query_email_ids is advertised");

    assert_eq!(
        tool["annotations"]["readOnlyHint"],
        serde_json::json!(true),
        "got: {tool}"
    );
    assert_eq!(
        tool["annotations"]["destructiveHint"],
        serde_json::json!(false),
        "got: {tool}"
    );

    let schema = &tool["inputSchema"];
    assert_eq!(schema["properties"]["limit"]["minimum"], 1);
    assert_eq!(schema["properties"]["limit"]["maximum"], 100);
    assert_eq!(
        schema["required"],
        serde_json::json!(["mailbox_id"]),
        "mailbox_id is the only required argument: {tool}"
    );
    let mut properties: Vec<&String> = schema["properties"]
        .as_object()
        .expect("an object schema")
        .keys()
        .collect();
    properties.sort();
    assert_eq!(
        properties,
        vec![
            "expected_query_fingerprint",
            "expected_query_state",
            "limit",
            "mailbox_id",
            "position",
            "received_after",
            "received_before",
        ],
        "exactly these arguments — anything else would be a way to widen the \
         query from outside: {tool}"
    );
    assert_eq!(
        schema["additionalProperties"],
        serde_json::json!(false),
        "the schema must be closed, so an unknown argument is a refusal rather \
         than something quietly ignored: {tool}"
    );

    // The description has to say what the tool does *not* do, because the
    // caller choosing between this and `list_recent_emails` is choosing on
    // exactly that.
    let description = tool["description"].as_str().unwrap_or_default();
    assert!(
        description.contains("ids") && description.contains("never"),
        "got: {description}"
    );
}

/// The catalogue this change was allowed to touch: none of it.
#[tokio::test]
async fn query_email_ids_leaves_the_existing_catalogue_intact() {
    let stalwart = mock_query_jmap(backend(0)).await;
    let out = list_tools(harness_config(&stalwart.uri())).await;
    let names: std::collections::BTreeSet<String> = out["result"]["tools"]
        .as_array()
        .expect("tools/list returns tools")
        .iter()
        .filter_map(|t| t["name"].as_str().map(ToOwned::to_owned))
        .collect();

    for baseline in BASELINE_TOOLS {
        assert!(
            names.contains(baseline),
            "{baseline} disappeared from the catalogue"
        );
    }
    assert_eq!(
        names.len(),
        BASELINE_TOOLS.len() + 4,
        "only the query, draft-version and batch-read tools extend the baseline, \
         got: {names:?}"
    );
    assert!(names.contains("query_email_ids"));
    assert!(names.contains("get_draft_version"));
    assert!(names.contains("list_emails_since"));
    assert!(names.contains("get_emails"));
}

/// Across a whole multi-page walk and a checkpointed continuation, the only
/// JMAP method this tool ever calls is `Email/query`. No `Email/get` means no
/// body, no subject, no address and no header can pass through it, and no
/// `/set` means it cannot change anything — which is what the read-only
/// annotation promises a client that is deciding whether to auto-approve it.
#[tokio::test]
async fn query_email_ids_calls_nothing_but_email_query() {
    let stalwart = mock_query_jmap(backend(137)).await;
    let cfg = harness_config(&stalwart.uri());
    let (ids, _) = enumerate_all(
        &cfg,
        &serde_json::json!({ "mailbox_id": "mb-1", "limit": 50 }),
    )
    .await;
    assert_eq!(ids.len(), 137);

    let first = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5 }),
    )
    .await;
    let _checkpointed = call_tool(
        cfg,
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "limit": 5,
            "position": 5,
            "expected_query_state": first["result"]["structuredContent"]["query_state"],
            "expected_query_fingerprint": fingerprint_of(&first),
        }),
    )
    .await;

    let methods = methods_called(&stalwart).await;
    assert!(
        methods.iter().all(|m| m == "Email/query"),
        "only Email/query may ever be issued, saw: {methods:?}"
    );
    assert_eq!(
        methods.len(),
        5,
        "137 ids at 50 a page is three calls, and the checkpointed pair is two \
         more: {methods:?}"
    );
}

/// A mailbox whose messages land inside one second of each other, which is
/// what a fractional `UTCDate` is for.
fn sub_second_backend() -> QueryBackend {
    QueryBackend {
        emails: vec![
            ("e-whole".to_owned(), "2026-01-01T00:00:00Z".to_owned()),
            ("e-quarter".to_owned(), "2026-01-01T00:00:00.25Z".to_owned()),
            ("e-half".to_owned(), "2026-01-01T00:00:00.5Z".to_owned()),
            ("e-next".to_owned(), "2026-01-01T00:00:01Z".to_owned()),
        ],
        ..backend(0)
    }
}

/// A fractional window, with both edges inside the same second.
///
/// The whole-second prefix of a `UTCDate` is fixed-width and compares
/// lexically;
/// the fraction does not. `…00Z` sorts *after* `…00.25Z` as text and comes
/// before it in time, so any ordering the tool does on these must be on the
/// instant, never on the string.
#[tokio::test]
async fn query_email_ids_window_edges_compare_as_instants_not_as_text() {
    let stalwart = mock_query_jmap(sub_second_backend()).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "received_after": "2026-01-01T00:00:00.25Z",
            "received_before": "2026-01-01T00:00:01Z",
        }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    assert_eq!(
        ids_of(&out["result"]["structuredContent"]),
        vec!["e-quarter", "e-half"],
        "after is inclusive of .25 and before excludes the next whole second: {out}"
    );
}

/// A whole second as the lower edge and a fraction of it as the upper edge is
/// an ordinary window — and the pair whose text ordering is reversed.
#[tokio::test]
async fn query_email_ids_accepts_a_window_that_only_looks_reversed_as_text() {
    let stalwart = mock_query_jmap(sub_second_backend()).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "received_after": "2026-01-01T00:00:00Z",
            "received_before": "2026-01-01T00:00:00.5Z",
        }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "00:00:00Z is before 00:00:00.5Z; only the text says otherwise: {out}"
    );
    assert_eq!(
        ids_of(&out["result"]["structuredContent"]),
        vec!["e-whole", "e-quarter"],
        "got: {out}"
    );
}

/// And the genuinely backwards window whose text ordering looks fine. Left
/// alone it reaches the backend and comes back empty, which reads exactly like
/// a window with no mail in it.
#[tokio::test]
async fn query_email_ids_refuses_a_window_that_runs_backwards_by_a_fraction() {
    let stalwart = mock_query_jmap(sub_second_backend()).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "received_after": "2026-01-01T00:00:00.5Z",
            "received_before": "2026-01-01T00:00:00Z",
        }),
    )
    .await;

    assert!(refusal_text(&out).contains("later than"), "got: {out}");
    assert_eq!(
        methods_called(&stalwart).await,
        Vec::<String>::new(),
        "and it must not have been asked of the backend"
    );
}

/// `.1Z` and `.100Z` are the same instant written two ways. Equal edges are a
/// legitimately empty window, in either order, and neither spelling may be
/// read as running backwards.
#[tokio::test]
async fn query_email_ids_treats_trailing_fraction_zeros_as_the_same_instant() {
    let stalwart = mock_query_jmap(sub_second_backend()).await;
    let cfg = harness_config(&stalwart.uri());

    for (after, before) in [
        ("2026-01-01T00:00:00.1Z", "2026-01-01T00:00:00.100Z"),
        ("2026-01-01T00:00:00.100Z", "2026-01-01T00:00:00.1Z"),
    ] {
        let out = call_tool(
            cfg.clone(),
            "query_email_ids",
            serde_json::json!({
                "mailbox_id": "mb-1",
                "received_after": after,
                "received_before": before,
            }),
        )
        .await;

        assert_eq!(
            out["result"]["isError"].as_bool(),
            Some(false),
            "{after} .. {before} is an empty window, not a backwards one: {out}"
        );
        assert_eq!(
            ids_of(&out["result"]["structuredContent"]),
            Vec::<String>::new(),
            "got: {out}"
        );
    }
}

/// The deliberate edges of the accepted `UTCDate` subset. Each of these is
/// refused with a reason, rather than passed to the backend to interpret.
#[tokio::test]
async fn query_email_ids_refuses_dates_outside_the_supported_subset() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let cfg = harness_config(&stalwart.uri());
    let cases: Vec<(&str, &str)> = vec![
        // RFC 8620 §1.4: the normalised form omits an all-zero fractional
        // second. Accepting it would mean two spellings of one instant.
        ("2026-01-01T00:00:00.000Z", "fractional second"),
        ("2026-01-01T00:00:00.Z", "received_after"),
        // More precision than a nanosecond is not compared, so it is not
        // accepted either.
        ("2026-01-01T00:00:00.1234567890Z", "fractional second"),
        // A leap second is only ever 23:59:60 UTC, and no JMAP backend stores
        // one. Refused outright rather than half-supported.
        ("2026-06-30T23:59:60Z", "leap second"),
        ("2026-01-01T12:34:60Z", "leap second"),
    ];

    for (value, needle) in cases {
        let out = call_tool(
            cfg.clone(),
            "query_email_ids",
            serde_json::json!({ "mailbox_id": "mb-1", "received_after": value }),
        )
        .await;
        let rendered = refusal_text(&out);
        assert!(
            rendered.contains(needle),
            "{value} must be refused naming `{needle}`: {rendered}"
        );
    }

    assert_eq!(
        methods_called(&stalwart).await,
        Vec::<String>::new(),
        "none of them may reach the backend"
    );
}

/// A backend response that cannot be trusted must fail loudly.
///
/// Every case here is a shape a real server should never send, and every one
/// of them has a *plausible-looking* reading that silently loses mail: a
/// missing `ids` reads as an empty page and ends the walk, a shifted
/// `position` reads as a page that skipped its first entries, a `total` behind
/// the window reads as "done". None may be answered with a page — a partial or
/// empty success here is indistinguishable, to the caller, from a mailbox that
/// really did end there.
#[tokio::test]
async fn query_email_ids_refuses_a_malformed_upstream_response() {
    let cases: Vec<(Fault, &str)> = vec![
        (Fault::MissingQueryState, "queryState"),
        (Fault::MissingPosition, "position"),
        (Fault::MissingIds, "ids"),
        (Fault::ForeignAccount, "accountId"),
        (Fault::OverLongPage, "more ids"),
        (Fault::DuplicateIds, "duplicate"),
        (Fault::EmptyId, "empty id"),
        (Fault::TotalBehindTheWindow, "total"),
        (Fault::TotalNotANumber, "total"),
        (Fault::EmptyPageWithResultsRemaining, "no ids"),
        (Fault::ShiftedPosition, "position"),
    ];

    for (fault, needle) in cases {
        let stalwart = mock_query_jmap(faulty(fault, 10)).await;
        let out = call_tool(
            harness_config(&stalwart.uri()),
            "query_email_ids",
            serde_json::json!({ "mailbox_id": "mb-1", "limit": 5 }),
        )
        .await;

        let rendered = refusal_text(&out);
        assert!(
            rendered.contains("upstream_response_invalid"),
            "must be machine-recognisable as a backend fault: {rendered}"
        );
        assert!(
            rendered.contains(needle),
            "the refusal must say which field: expected `{needle}` in {rendered}"
        );
        assert!(
            out["result"]["structuredContent"].is_null(),
            "a malformed response must yield no page at all: {rendered}"
        );
    }
}

/// The enforced cap the *server* reported, not just the one we asked for.
/// A page of 21 against a requested 50 looks fine until you notice the server
/// said its own limit was 20.
#[tokio::test]
async fn query_email_ids_refuses_a_page_longer_than_the_servers_own_limit() {
    let stalwart = mock_query_jmap(QueryBackend {
        server_max_limit: 20,
        ..faulty(Fault::OverLongPage, 100)
    })
    .await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 50 }),
    )
    .await;

    let rendered = refusal_text(&out);
    assert!(
        rendered.contains("upstream_response_invalid") && rendered.contains("more ids"),
        "got: {rendered}"
    );
}

/// A continuation that cannot be expressed must be refused rather than
/// wrapped, truncated or quietly dropped: `next_position` is a u32, and a
/// caller handed a wrong one walks the mailbox from somewhere else entirely.
#[tokio::test]
async fn query_email_ids_refuses_a_page_past_the_addressable_range() {
    let stalwart = mock_query_jmap(QueryBackend {
        calculate_total: false,
        ..faulty(Fault::PositionBeyondTheAddressableRange, 10)
    })
    .await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5, "position": 4_294_967_295_u32 }),
    )
    .await;

    let rendered = refusal_text(&out);
    assert!(
        rendered.contains("past the largest position"),
        "got: {rendered}"
    );
    assert!(
        rendered.contains("upstream_response_invalid"),
        "got: {rendered}"
    );
    assert!(
        out["result"]["structuredContent"].is_null(),
        "got: {rendered}"
    );
}

/// Every `Email/query` argument object the backend actually received.
async fn captured_query_args(server: &wiremock::MockServer) -> Vec<serde_json::Value> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path() == "/jmap/")
        .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
        .flat_map(|b| {
            b["methodCalls"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter(|c| c[0] == serde_json::json!("Email/query"))
                .map(|c| c[1].clone())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The request this tool issues, asserted whole rather than field by field.
///
/// Two pages of one windowed walk, compared against a literal. A field that
/// stops being sent, one that starts being sent, and one whose value changes
/// are all the same kind of mistake here — the query two pages of a walk ask
/// must be identical apart from `position` — so the assertion is on the entire
/// object and not on the parts somebody thought to check.
#[tokio::test]
async fn query_email_ids_issues_the_same_fixed_query_for_every_page() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let cfg = harness_config(&stalwart.uri());
    let args = serde_json::json!({
        "mailbox_id": "mb-1",
        "limit": 4,
        "received_after": "2026-01-01T00:01:00Z",
        "received_before": "2026-01-01T00:09:00Z",
    });

    for position in [0, 4] {
        let mut page = args.clone();
        page["position"] = serde_json::json!(position);
        let out = call_tool(cfg.clone(), "query_email_ids", page).await;
        assert_eq!(
            out["result"]["isError"].as_bool(),
            Some(false),
            "got: {out}"
        );
    }

    let captured = captured_query_args(&stalwart).await;
    for (call, position) in captured.iter().zip([0, 4]) {
        assert_eq!(
            call,
            &serde_json::json!({
                "accountId": "acct-1",
                "filter": {
                    "inMailbox": "mb-1",
                    "after": "2026-01-01T00:01:00Z",
                    "before": "2026-01-01T00:09:00Z",
                },
                "sort": [{ "property": "receivedAt", "isAscending": true }],
                "collapseThreads": false,
                "position": position,
                "limit": 4,
                "calculateTotal": true,
            }),
            "the page at position {position} asked a different question"
        );
    }
    assert_eq!(captured.len(), 2, "one query per page, got: {captured:?}");
}

// ----- false terminals -----
//
// Ported from the probes a parent review ran against a frozen copy of this
// source on 2026-09-15 (`../evidence/terminal_probe.rs`, RED log
// `../evidence/alan-false-terminal-red.log`). All three arrived as
// `isError: false, ids: [], has_more: false, next_position: null` — the exact
// shape a caller reads as "this mailbox ends here", for a request that had
// asked for position 0 of a hundred messages.
//
// They are one family: **an empty page that answers a different question than
// the one asked cannot certify that the answer is nothing.**

/// Serve one fixed `Email/query` payload, whatever is asked.
///
/// A higher-priority mock over the ordinary backend, so the session discovery
/// still works and only the query answer is replaced. This is how a response
/// no honest server would send gets in front of the real handler.
async fn mock_fixed_query_response(payload: serde_json::Value) -> wiremock::MockServer {
    use wiremock::matchers::{method as wm, path as wp};
    use wiremock::{Mock, ResponseTemplate};

    let server = mock_query_jmap(backend(100)).await;
    Mock::given(wm("POST"))
        .and(wp("/jmap/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "methodResponses": [["Email/query", payload, "q"]]
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    server
}

/// Ask for the first page of a hundred-message mailbox and require that the
/// answer is not a claim of completion.
async fn assert_not_a_terminal_page(payload: serde_json::Value) {
    let server = mock_fixed_query_response(payload).await;
    let out = call_tool(
        harness_config(&server.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "position": 0, "limit": 50 }),
    )
    .await;

    assert!(
        out.get("error").is_some() || out["result"]["isError"] == serde_json::json!(true),
        "unsafe false terminal success: {out}"
    );
    assert_eq!(methods_called(&server).await, vec!["Email/query"]);
}

/// Position 0 asked for, position 100 answered, `total` 100, no ids. Every one
/// of those hundred ids exists and none of them was returned.
#[tokio::test]
async fn query_email_ids_empty_shift_must_not_certify_an_unread_mailbox() {
    assert_not_a_terminal_page(serde_json::json!({
        "accountId": "acct-1", "queryState": "qs-1",
        "position": 100, "ids": [], "total": 100
    }))
    .await;
}

/// The same shift with no `total` at all. There is then nothing that could
/// make the moved window consistent, so it cannot be read as an end.
#[tokio::test]
async fn query_email_ids_empty_shift_without_a_total_must_not_certify_completion() {
    assert_not_a_terminal_page(serde_json::json!({
        "accountId": "acct-1", "queryState": "qs-1",
        "position": 100, "ids": []
    }))
    .await;
}

/// The window is right and the page is empty, but the server reports that it
/// enforced a limit of **zero**. That page is empty because nothing could fit
/// in it, which says nothing whatever about the mailbox.
#[tokio::test]
async fn query_email_ids_zero_backend_cap_must_not_certify_an_empty_mailbox() {
    assert_not_a_terminal_page(serde_json::json!({
        "accountId": "acct-1", "queryState": "qs-1",
        "position": 0, "ids": [], "limit": 0
    }))
    .await;
}

/// Positive control for the rule above: the window asked for is at or past a
/// known `total`, and the server answers at the end of the result set. That
/// mismatch is a clamp, it is the one shift that certifies anything, and
/// refusing it would make a mailbox impossible to finish walking.
#[tokio::test]
async fn query_email_ids_accepts_an_end_clamp_for_a_request_past_a_known_total() {
    let server = mock_fixed_query_response(serde_json::json!({
        "accountId": "acct-1", "queryState": "qs-1",
        "position": 100, "ids": [], "total": 100
    }))
    .await;
    let out = call_tool(
        harness_config(&server.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "position": 150, "limit": 50 }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    let page = &out["result"]["structuredContent"];
    assert_eq!(ids_of(page), Vec::<String>::new(), "got: {out}");
    assert_eq!(page["has_more"], serde_json::json!(false), "got: {out}");
    assert!(page["next_position"].is_null(), "got: {out}");
}

/// Positive control for the other side: with no `total`, an empty page that
/// keeps the position it was asked for is the ordinary end of a walk. This is
/// the only thing that ends an unknown-total enumeration, so it must not be
/// caught by the rule that refuses a moved one.
#[tokio::test]
async fn query_email_ids_accepts_a_same_position_empty_page_without_a_total() {
    let server = mock_fixed_query_response(serde_json::json!({
        "accountId": "acct-1", "queryState": "qs-1",
        "position": 0, "ids": []
    }))
    .await;
    let out = call_tool(
        harness_config(&server.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "position": 0, "limit": 50 }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    assert_eq!(
        out["result"]["structuredContent"]["has_more"],
        serde_json::json!(false),
        "got: {out}"
    );
}

/// A reported enforced limit *larger* than the one requested is legitimate —
/// RFC 8620 §5.5 has the server report the maximum it enforces, which may sit
/// above what this call asked for. The requested limit still bounds the page,
/// so nothing about coverage changes and the call must not be refused.
#[tokio::test]
async fn query_email_ids_accepts_an_enforced_limit_above_the_requested_one() {
    let server = mock_fixed_query_response(serde_json::json!({
        "accountId": "acct-1", "queryState": "qs-1",
        "position": 0, "ids": ["e-0000", "e-0001"], "limit": 200, "total": 2
    }))
    .await;
    let out = call_tool(
        harness_config(&server.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "position": 0, "limit": 50 }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    assert_eq!(
        ids_of(&out["result"]["structuredContent"]),
        vec!["e-0000", "e-0001"],
        "got: {out}"
    );
}

/// A window that starts past the end is an ordinary terminal page. This is the
/// one empty page that is *not* a fault, and the distinction from
/// `EmptyPageWithResultsRemaining` is the whole point: there, `total` said
/// results remained.
#[tokio::test]
async fn query_email_ids_beyond_the_end_is_an_empty_terminal_page() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "position": 50 }),
    )
    .await;

    assert_eq!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "got: {out}"
    );
    let page = &out["result"]["structuredContent"];
    assert_eq!(ids_of(page), Vec::<String>::new(), "got: {out}");
    assert_eq!(page["has_more"], serde_json::json!(false), "got: {out}");
    assert!(page["next_position"].is_null(), "got: {out}");
}

/// The transport failing and the method failing are different failures, and
/// neither may be answered with an empty page: "the mailbox has no more mail"
/// and "the mail server did not answer" are the two readings an enumerator
/// must never confuse.
#[tokio::test]
async fn query_email_ids_propagates_upstream_failures() {
    // The transport's status and the JMAP error type respectively: the two
    // failures must stay distinguishable in what the caller is told, not be
    // flattened into one house error.
    for (fault, needle) in [
        (Fault::HttpFailure, "503"),
        (Fault::MethodError, "serverFail"),
    ] {
        let stalwart = mock_query_jmap(faulty(fault, 10)).await;
        let out = call_tool(
            harness_config(&stalwart.uri()),
            "query_email_ids",
            serde_json::json!({ "mailbox_id": "mb-1" }),
        )
        .await;

        let rendered = refusal_text(&out);
        assert!(
            out["result"]["structuredContent"].is_null(),
            "an upstream failure must not become an empty page: {rendered}"
        );
        assert!(
            rendered.contains(needle),
            "the failure must reach the caller as itself, expected `{needle}`: {rendered}"
        );
    }
}

/// The refusal a caller can read, whichever transport the error took:
/// rmcp answers some failures as a JSON-RPC error and some as a tool
/// result with `isError`, and a caller must be able to recognise a
/// checkpoint mismatch either way.
fn refusal_text(out: &serde_json::Value) -> String {
    assert_ne!(
        out["result"]["isError"].as_bool(),
        Some(false),
        "expected a refusal, got: {out}"
    );
    out.to_string()
}

/// Every page carries the state and the fingerprint that a later call
/// needs to prove it is still looking at the same query.
#[tokio::test]
async fn query_email_ids_page_carries_a_state_and_a_fingerprint() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let out = call_tool(
        harness_config(&stalwart.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1" }),
    )
    .await;

    let page = &out["result"]["structuredContent"];
    assert_eq!(page["query_state"], serde_json::json!("qs-1"), "got: {out}");
    let fp = page["query_fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic_on_missing_fingerprint(&out.to_string()));
    assert_eq!(fp.len(), 64, "a sha256 in hex: {out}");
    assert!(
        fp.bytes().all(|b| b.is_ascii_hexdigit()),
        "a sha256 in hex: {out}"
    );
}

#[allow(clippy::panic)] // the field's absence is the finding
fn panic_on_missing_fingerprint(rendered: &str) -> &'static str {
    panic!("no query_fingerprint on the page: {rendered}")
}

fn fingerprint_of(out: &serde_json::Value) -> String {
    out["result"]["structuredContent"]["query_fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic_on_missing_fingerprint(&out.to_string()))
        .to_owned()
}

/// The fingerprint must be the same for every page of one query and
/// different for a query that would return a different ordered set —
/// otherwise it cannot tell a continuation from a fresh question.
#[tokio::test]
async fn query_email_ids_fingerprint_tracks_the_query_not_the_page() {
    let stalwart = mock_query_jmap(QueryBackend {
        emails: [
            synthetic_emails(10),
            vec![("m2-1".to_owned(), "2026-01-01T00:00:00Z".to_owned())],
        ]
        .concat(),
        ..backend(0)
    })
    .await;
    let cfg = harness_config(&stalwart.uri());

    let page_one = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5 }),
    )
    .await;
    let page_two = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5, "position": 5 }),
    )
    .await;
    assert_eq!(
        fingerprint_of(&page_one),
        fingerprint_of(&page_two),
        "the same query, one page later"
    );

    let other_mailbox = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-2" }),
    )
    .await;
    assert_ne!(
        fingerprint_of(&page_one),
        fingerprint_of(&other_mailbox),
        "a different mailbox is a different query"
    );

    let windowed = call_tool(
        cfg,
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "received_after": "2026-01-01T00:03:00Z" }),
    )
    .await;
    assert_ne!(
        fingerprint_of(&page_one),
        fingerprint_of(&windowed),
        "a different date window is a different query"
    );
}

/// The checkpoint is opt-in, and when it holds the call proceeds normally.
#[tokio::test]
async fn query_email_ids_continues_when_the_checkpoint_matches() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let cfg = harness_config(&stalwart.uri());
    let first = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5 }),
    )
    .await;

    let second = call_tool(
        cfg,
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "limit": 5,
            "position": 5,
            "expected_query_state": first["result"]["structuredContent"]["query_state"],
            "expected_query_fingerprint": fingerprint_of(&first),
        }),
    )
    .await;

    assert_eq!(
        second["result"]["isError"].as_bool(),
        Some(false),
        "got: {second}"
    );
    assert_eq!(
        ids_of(&second["result"]["structuredContent"]),
        expected_ids(5..10),
        "got: {second}"
    );
}

/// The ordered set changed under the enumerator. The call must refuse,
/// recognisably, and hand back no ids at all: a page from the new ordering
/// spliced onto pages from the old one is a result that looks complete and
/// is not.
#[tokio::test]
async fn query_email_ids_refuses_a_changed_query_state() {
    let before = mock_query_jmap(backend(10)).await;
    let cfg_before = harness_config(&before.uri());
    let first = call_tool(
        cfg_before,
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5 }),
    )
    .await;

    // The same query against a mailbox that has since gained a message at
    // the front: same account, same filter, same sort — so the fingerprint
    // still matches and only the state has moved.
    let after = mock_query_jmap(QueryBackend {
        emails: [
            vec![("e-new".to_owned(), "2025-12-31T23:59:00Z".to_owned())],
            synthetic_emails(10),
        ]
        .concat(),
        query_state: "qs-2".to_owned(),
        ..backend(0)
    })
    .await;
    let out = call_tool(
        harness_config(&after.uri()),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "limit": 5,
            "position": 5,
            "expected_query_state": first["result"]["structuredContent"]["query_state"],
            "expected_query_fingerprint": fingerprint_of(&first),
        }),
    )
    .await;

    let rendered = refusal_text(&out);
    assert!(
        rendered.contains("query_state_changed"),
        "the refusal must be machine-recognisable: {rendered}"
    );
    assert!(
        !rendered.contains("e-000"),
        "a refused page must carry no ids: {rendered}"
    );
    assert!(
        rendered.contains("qs-1") && rendered.contains("qs-2"),
        "and must name both states so the caller can reconcile: {rendered}"
    );
}

/// A state from another account, mailbox or window must not be able to
/// match. The fingerprint is what makes the state comparison mean
/// something, so a mismatched one is refused before the query is issued.
#[tokio::test]
async fn query_email_ids_refuses_a_checkpoint_from_a_different_query() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let cfg = harness_config(&stalwart.uri());
    let first = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5 }),
    )
    .await;
    let calls_before = methods_called(&stalwart).await.len();

    // Same server, same `queryState` string — so a bare state comparison
    // would pass — but a different mailbox, which is a different ordered
    // set entirely.
    let out = call_tool(
        cfg,
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-2",
            "expected_query_state": first["result"]["structuredContent"]["query_state"],
            "expected_query_fingerprint": fingerprint_of(&first),
        }),
    )
    .await;

    let rendered = refusal_text(&out);
    assert!(
        rendered.contains("query_fingerprint_mismatch"),
        "the refusal must be machine-recognisable: {rendered}"
    );
    assert_eq!(
        methods_called(&stalwart).await.len(),
        calls_before,
        "and must land before the query is issued"
    );
}

/// The two halves of "same query" that a mailbox id alone does not cover: the
/// account the session resolves to, and the date window.
///
/// The account one is the reason the fingerprint is not simply a hash of the
/// arguments. Two accounts can hold a mailbox with the same id, the caller
/// sends the same `mailbox_id` either way, and the `queryState` strings are
/// each server's own — so nothing in the request distinguishes them and a
/// state from one account could be accepted as a continuation in the other.
#[tokio::test]
async fn query_email_ids_refuses_a_checkpoint_from_another_account_or_window() {
    let theirs = mock_query_jmap(backend(10)).await;
    let first = call_tool(
        harness_config(&theirs.uri()),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1", "limit": 5 }),
    )
    .await;
    let checkpoint = serde_json::json!({
        "expected_query_state": first["result"]["structuredContent"]["query_state"],
        "expected_query_fingerprint": fingerprint_of(&first),
    });

    // Same mailbox id, same queryState, different account.
    let mine = mock_query_jmap(QueryBackend {
        account_id: "acct-2".to_owned(),
        ..backend(10)
    })
    .await;
    let across_accounts = call_tool(
        harness_config(&mine.uri()),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "limit": 5,
            "position": 5,
            "expected_query_state": checkpoint["expected_query_state"],
            "expected_query_fingerprint": checkpoint["expected_query_fingerprint"],
        }),
    )
    .await;
    assert!(
        refusal_text(&across_accounts).contains("query_fingerprint_mismatch"),
        "a checkpoint from another account must not be accepted: {across_accounts}"
    );
    assert_eq!(
        methods_called(&mine).await,
        Vec::<String>::new(),
        "and must be refused before the other account is queried"
    );

    // Same account and mailbox, but a date window the checkpoint knows nothing
    // about: a different ordered set, so a different query.
    let narrowed = call_tool(
        harness_config(&theirs.uri()),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "limit": 5,
            "position": 5,
            "received_after": "2026-01-01T00:03:00Z",
            "expected_query_state": checkpoint["expected_query_state"],
            "expected_query_fingerprint": checkpoint["expected_query_fingerprint"],
        }),
    )
    .await;
    assert!(
        refusal_text(&narrowed).contains("query_fingerprint_mismatch"),
        "a checkpoint from a wider window must not be accepted: {narrowed}"
    );
}

/// Half a checkpoint is not a checkpoint. A state with no fingerprint
/// beside it can only be compared blind, which is the failure mode the
/// fingerprint exists to close; a fingerprint with no state asks for a
/// check that does not happen.
#[tokio::test]
async fn query_email_ids_refuses_half_a_checkpoint() {
    let stalwart = mock_query_jmap(backend(10)).await;
    let cfg = harness_config(&stalwart.uri());
    let first = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({ "mailbox_id": "mb-1" }),
    )
    .await;

    let state_only = call_tool(
        cfg.clone(),
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "expected_query_state": first["result"]["structuredContent"]["query_state"],
        }),
    )
    .await;
    assert!(
        refusal_text(&state_only).contains("expected_query_fingerprint"),
        "got: {state_only}"
    );

    let fingerprint_only = call_tool(
        cfg,
        "query_email_ids",
        serde_json::json!({
            "mailbox_id": "mb-1",
            "expected_query_fingerprint": fingerprint_of(&first),
        }),
    )
    .await;
    assert!(
        refusal_text(&fingerprint_only).contains("expected_query_state"),
        "got: {fingerprint_only}"
    );
}
