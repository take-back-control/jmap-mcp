//! `query_email_ids` — bounded, read-only forward pagination over the ids of
//! one mailbox.
//!
//! The tool issues exactly one `Email/query` (plus the account discovery every
//! tool does) and returns ids and pagination metadata. It never calls
//! `Email/get`, so no body, subject, address or header ever passes through it.

use sha2::{Digest as _, Sha256};

use super::*;

/// The fixed sort. Not a parameter: RFC 8620 §5.5 leaves the tie order between
/// equal `receivedAt` values to the server, and the only thing that makes
/// position-based paging safe is that every page of a walk asks the same
/// question. A caller-chosen comparator would let two pages disagree.
const SORT_CANONICAL: &str = "receivedAt:asc";

/// Sent explicitly rather than left to the default, and fixed for the same
/// reason the sort is. `collapseThreads: true` answers with one Email per
/// Thread, which is a **different ordered set** under the same filter — so a
/// server whose default ever differed, or changed, would silently give two
/// pages of one walk different contents. RFC 8621 §4.4.2 defaults it to false;
/// this says so out loud, and it is part of the query fingerprint.
const COLLAPSE_THREADS: bool = false;

/// Domain separator for the query fingerprint. Versioned so that a change to
/// what the fingerprint covers cannot look like a query that merely moved.
const FINGERPRINT_DOMAIN: &str = "jmap-mcp/query_email_ids/fingerprint/v1";

/// Default page size, and the hard cap on a caller-supplied `limit`.
///
/// The cap is ours, not the backend's: RFC 8620 §5.5 lets the server enforce a
/// smaller one and report it, which is handled separately.
const DEFAULT_ID_PAGE: u32 = 50;
const MAX_ID_PAGE: u32 = 100;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryEmailIdsParams {
    /// The mailbox to enumerate, as an opaque JMAP Mailbox id.
    pub mailbox_id: String,
    /// Only emails received at or after this JMAP `UTCDate`
    /// (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`, at most 9 fractional digits;
    /// zero-only fractions and leap seconds are rejected). Inclusive.
    pub received_after: Option<String>,
    /// Only emails received strictly before this JMAP `UTCDate`
    /// (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`, at most 9 fractional digits;
    /// zero-only fractions and leap seconds are rejected). Exclusive.
    pub received_before: Option<String>,
    /// Zero-based index of the first id to return. Defaults to 0.
    pub position: Option<u32>,
    /// Maximum ids to return. Defaults to 50; values outside 1..=100 are rejected.
    #[schemars(range(min = 1, max = 100))]
    pub limit: Option<u32>,
    /// The `query_state` a previous page returned. When given, the call is
    /// refused unless the backend still reports the same state — so a walk
    /// that would splice pages from two different orderings stops instead.
    /// Must be sent together with `expected_query_fingerprint`.
    pub expected_query_state: Option<String>,
    /// The `query_fingerprint` a previous page returned. Identifies the
    /// account, mailbox, date window and sort the state belongs to. Must be
    /// sent together with `expected_query_state`, copied exactly (case-sensitive).
    pub expected_query_fingerprint: Option<String>,
    /// Account to act on: an `account_id` from `whoami`'s `accounts`, such
    /// as a mailbox another user has shared with you. Omit it for your own
    /// primary account.
    #[serde(default)]
    pub account_id: Option<String>,
}

/// A caller-supplied `UTCDate`: the caller's own text, and the instant it
/// names.
///
/// Both, because the two jobs conflict. Ordering the window's edges needs a
/// comparable value, and **what is sent to the backend must be the caller's
/// own token, byte for byte** — a normalised rewrite is this tool answering a
/// question the caller did not ask, and the difference would never appear in
/// the result.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct UtcDate {
    /// `(year, month, day, hour, minute, second, nanosecond)`. Field order is
    /// most-significant first, so the derived `Ord` is chronological order.
    instant: (u32, u32, u32, u32, u32, u32, u32),
    text: String,
}

/// Nanoseconds is the accepted precision: the comparison above holds exactly
/// nine fractional digits, and a tenth would be a difference this tool could
/// not see between two dates it had accepted as distinct.
const MAX_FRACTION_DIGITS: usize = 9;

/// A JMAP `UTCDate` as RFC 8620 §1.4 defines it: RFC 3339 `date-time` with a
/// literal `Z` offset, optionally carrying a fractional second.
///
/// Validated here rather than forwarded, because a malformed date is not
/// inert: a backend is free to reject the whole query, or — worse — to parse
/// it differently than the caller meant and answer a window nobody asked for.
///
/// The accepted subset, stated because each exclusion is deliberate:
///
/// * uppercase `T` and a literal `Z` offset, as RFC 8620 §1.4 requires. A
///   naive local time or a numeric offset silently shifts the window by the
///   caller's timezone.
/// * an optional fractional second of 1 to 9 digits, which must not be all
///   zeroes — §1.4's normalised form omits an all-zero fraction, and accepting
///   it would give one instant two spellings that this tool would then have to
///   keep telling apart.
/// * seconds 00–59. A leap second is refused: it is only ever `23:59:60Z`, no
///   JMAP backend stores a message at one, and half-supporting it would mean
///   inventing which side of the boundary it falls on.
fn validated_utc_date(field: &str, value: &str) -> Result<UtcDate, ErrorData> {
    let invalid = |why: &str| {
        ErrorData::invalid_params(
            format!(
                "{field}: {why} — expected a JMAP UTCDate like 2026-01-31T09:30:00Z \
                 (RFC 3339 date-time with a literal Z offset)"
            ),
            None,
        )
    };
    let bytes = value.as_bytes();
    if bytes.len() < 20 || !value.is_ascii() {
        return Err(invalid("not a UTCDate"));
    }
    let digits = |from: usize, to: usize| -> Option<u32> {
        let slice = value.get(from..to)?;
        if slice.bytes().all(|b| b.is_ascii_digit()) {
            slice.parse().ok()
        } else {
            None
        }
    };
    let punctuation_ok = bytes[4] == b'-' && bytes[7] == b'-';
    let (Some(year), Some(month), Some(day)) = (digits(0, 4), digits(5, 7), digits(8, 10)) else {
        return Err(invalid("not a UTCDate"));
    };
    let time_ok = bytes[10] == b'T' && bytes[13] == b':' && bytes[16] == b':';
    let (Some(hour), Some(minute), Some(second)) = (digits(11, 13), digits(14, 16), digits(17, 19))
    else {
        return Err(invalid("not a UTCDate"));
    };
    if !punctuation_ok || !time_ok {
        return Err(invalid("not a UTCDate"));
    }
    // Tail: `Z`, or a fractional second and then `Z`. A lowercase `z`, an
    // offset like `+00:00`, and a missing offset are all rejected — RFC 8620
    // names `Z` specifically, and a naive local time is exactly the value that
    // silently shifts a window by the caller's timezone.
    let tail = value.get(19..).unwrap_or_default();
    let nanosecond = if tail == "Z" {
        0
    } else {
        let Some(digits) = tail.strip_prefix('.').and_then(|t| t.strip_suffix('Z')) else {
            return Err(invalid("the offset must be a literal Z"));
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid("the fractional second must be digits"));
        }
        if digits.len() > MAX_FRACTION_DIGITS {
            return Err(invalid(
                "the fractional second may carry at most 9 digits (nanoseconds)",
            ));
        }
        if digits.bytes().all(|b| b == b'0') {
            return Err(invalid(
                "an all-zero fractional second must be omitted (RFC 8620 §1.4)",
            ));
        }
        // Right-pad to nanoseconds so `.1Z` and `.100Z` — the same instant
        // written two ways — compare equal rather than by digit count.
        let mut padded = digits.to_owned();
        while padded.len() < MAX_FRACTION_DIGITS {
            padded.push('0');
        }
        padded.parse().map_err(|_| invalid("not a UTCDate"))?
    };
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Err(invalid("that calendar date does not exist"));
    }
    if second == 60 {
        return Err(invalid(
            "a leap second is not supported here; use the following whole second",
        ));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(invalid("that time of day does not exist"));
    }
    Ok(UtcDate {
        instant: (year, month, day, hour, minute, second, nanosecond),
        text: value.to_owned(),
    })
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

/// A query this tool is willing to issue.
///
/// Every field is checked in [`Self::new`], which is the only constructor, so
/// there is no validated-or-not distinction for a caller to get wrong and no
/// guard for a later edit to stop calling: an unvalidated `ValidatedQuery`
/// cannot be built.
struct ValidatedQuery {
    filter: Value,
    position: u32,
    limit: u32,
    checkpoint: Option<Checkpoint>,
}

/// The caller's claim about *which* query they are continuing, and where it
/// stood when they last looked.
///
/// The two halves are inseparable by construction. A `queryState` is only
/// meaningful "when compared to future responses to a query with the same
/// type/sort/filter" (RFC 8620 §5.5), so a state on its own can be compared
/// against a completely different query's state and pass — which is worse than
/// no check at all, because it reports a coverage guarantee it never made.
struct Checkpoint {
    state: String,
    fingerprint: String,
}

impl ValidatedQuery {
    fn new(params: &QueryEmailIdsParams) -> Result<Self, ErrorData> {
        let checkpoint = match (
            params.expected_query_state.as_deref(),
            params.expected_query_fingerprint.as_deref(),
        ) {
            (None, None) => None,
            (Some(_), None) => {
                return Err(ErrorData::invalid_params(
                    "expected_query_state requires expected_query_fingerprint: a query state \
                     only means something for the same account, filter and sort, and the \
                     fingerprint is what says which query it came from"
                        .to_owned(),
                    None,
                ));
            }
            (None, Some(_)) => {
                return Err(ErrorData::invalid_params(
                    "expected_query_fingerprint requires expected_query_state: on its own it \
                     asks for a drift check that cannot be made"
                        .to_owned(),
                    None,
                ));
            }
            (Some(state), Some(fingerprint)) => {
                if state.is_empty() {
                    return Err(ErrorData::invalid_params(
                        "expected_query_state: must not be empty".to_owned(),
                        None,
                    ));
                }
                if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ErrorData::invalid_params(
                        "expected_query_fingerprint: must be the 64-character hex value a \
                         previous page returned"
                            .to_owned(),
                        None,
                    ));
                }
                Some(Checkpoint {
                    state: state.to_owned(),
                    fingerprint: fingerprint.to_owned(),
                })
            }
        };
        let limit = match params.limit {
            None => DEFAULT_ID_PAGE,
            // Zero is not an empty page, it is a page that can never advance:
            // the continuation would return the same position for ever.
            Some(0) => {
                return Err(ErrorData::invalid_params(
                    format!("limit: must be between 1 and {MAX_ID_PAGE}"),
                    None,
                ));
            }
            Some(l) if l > MAX_ID_PAGE => {
                return Err(ErrorData::invalid_params(
                    format!("limit: {l} exceeds the maximum page of {MAX_ID_PAGE}"),
                    None,
                ));
            }
            Some(l) => l,
        };
        Ok(Self {
            filter: build_filter(params)?,
            position: params.position.unwrap_or(0),
            limit,
            checkpoint,
        })
    }
}

/// A stable identifier for the query itself: the account, the exact filter and
/// the fixed sort.
///
/// Carries no credential and no session material — every input is an argument
/// the caller supplied or an account id it can read from `whoami` — so it is
/// safe to hand back and safe to log. What it buys is that a `query_state`
/// cannot be compared across two different questions.
///
/// The filter is canonicalised by sorting its rendered entries rather than by
/// naming the three keys we happen to build today: a condition added later is
/// then covered automatically, where an explicit list would silently give two
/// different queries the same fingerprint.
fn query_fingerprint(account_id: &str, filter: &Value) -> String {
    let mut entries: Vec<String> = filter
        .as_object()
        .map(|m| m.iter().map(|(k, v)| format!("{k}={v}")).collect())
        .unwrap_or_default();
    entries.sort();
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_DOMAIN.as_bytes());
    hasher.update(b"\naccount=");
    hasher.update(account_id.as_bytes());
    hasher.update(b"\nfilter=");
    hasher.update(entries.join("\u{1f}").as_bytes());
    hasher.update(b"\nsort=");
    hasher.update(SORT_CANONICAL.as_bytes());
    hasher.update(b"\ncollapseThreads=");
    hasher.update(if COLLAPSE_THREADS { "true" } else { "false" }.as_bytes());
    hex::encode(hasher.finalize())
}

/// A checkpoint that no longer holds.
///
/// Its own JSON-RPC code, because it is neither a bad argument nor a server
/// fault: the call was well formed and the backend answered, and what changed
/// is the mailbox. A caller that retries an `invalid_params` is confused; a
/// caller that sees this one knows to restart the walk.
fn checkpoint_error(message: String) -> ErrorData {
    ErrorData::new(
        rmcp::model::ErrorCode(audit::QUERY_CHECKPOINT_STALE_CODE),
        message,
        None,
    )
}

/// At most 64 characters of a backend- or caller-supplied token, for an error
/// message. Counted in `char`s, never bytes: `String::truncate` at a byte
/// offset inside a multi-byte character panics, and this process aborts on
/// panic.
fn short_token(value: &str) -> String {
    value.chars().take(64).collect()
}

/// The `Email/query` filter, built from the validated arguments.
///
/// Only these three conditions can ever appear: there is no passthrough for
/// arbitrary JMAP filter JSON, so nothing a caller writes can widen the query
/// beyond one mailbox and a date window.
fn build_filter(params: &QueryEmailIdsParams) -> Result<Value, ErrorData> {
    if params.mailbox_id.trim().is_empty() {
        return Err(ErrorData::invalid_params(
            "mailbox_id: must not be empty",
            None,
        ));
    }
    let mut filter = serde_json::Map::new();
    filter.insert("inMailbox".to_owned(), json!(params.mailbox_id));
    let after = params
        .received_after
        .as_deref()
        .map(|v| validated_utc_date("received_after", v))
        .transpose()?;
    let before = params
        .received_before
        .as_deref()
        .map(|v| validated_utc_date("received_before", v))
        .transpose()?;
    // Compared as instants, never as text: `…00:00:00Z` sorts *after*
    // `…00:00:00.5Z` as a string while coming before it in time, so a text
    // compare refuses ordinary windows and — the direction that costs mail —
    // accepts backwards ones, which reach the backend and come back empty in a
    // way no caller can tell from "no mail in that window".
    //
    // Equal edges are a legitimately empty window (`after` is inclusive,
    // `before` exclusive) and are allowed through; a window that runs
    // backwards cannot be anything but a mistake.
    if let (Some(a), Some(b)) = (after.as_ref(), before.as_ref())
        && a.instant > b.instant
    {
        return Err(ErrorData::invalid_params(
            format!(
                "received_after ({}) is later than received_before ({})",
                a.text, b.text
            ),
            None,
        ));
    }
    // The caller's own spelling goes to the backend, not a normalisation of it.
    if let Some(a) = after {
        filter.insert("after".to_owned(), json!(a.text));
    }
    if let Some(b) = before {
        filter.insert("before".to_owned(), json!(b.text));
    }
    Ok(Value::Object(filter))
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct QueryEmailIdsResult {
    /// Zero-based index the returned `ids` actually start at, as reported by
    /// the server.
    pub position: u32,
    /// The ids of this page, in the server's order.
    pub ids: Vec<String>,
    /// Total matching emails, or null when the backend declined to compute it
    /// (RFC 8620 §5.5 makes `calculateTotal` a request the server may ignore).
    pub total: Option<u64>,
    /// Whether another page may follow. With no `total` this stays true until
    /// a page comes back empty, because a short page is not evidence of the
    /// end: the server may have enforced a smaller limit than was asked for.
    pub has_more: bool,
    /// The `position` to pass to the next call, or null on a terminal page.
    pub next_position: Option<u32>,
    /// The backend's `queryState` for this query. Pass it back as
    /// `expected_query_state` (with `expected_query_fingerprint`) to have the
    /// next page refuse rather than continue if the ordering has moved.
    pub query_state: String,
    /// Identifies the query itself: sha256 of the account id, the canonical
    /// filter and the fixed sort. Two pages of the same walk carry the same
    /// value; a different mailbox, date window or account carries a different
    /// one. Not a secret and not a credential — it is derived entirely from
    /// arguments the caller already holds.
    pub query_fingerprint: String,
}

/// A backend response this tool refuses to build a page out of.
///
/// `internal_error`, not `invalid_params`: the caller's arguments were fine
/// and the mail server answered with something it should not have. The token
/// leads the message so a caller can recognise the class without parsing
/// prose, the way the checkpoint failures do.
fn malformed_response(why: &str) -> ErrorData {
    ErrorData::internal_error(
        format!("upstream_response_invalid: the mail backend's Email/query response {why}"),
        None,
    )
}

/// The page's ids, checked for everything that makes a list of ids unusable as
/// one: a non-string entry, an empty id, a repeat inside the page, or more of
/// them than either limit in play allows.
fn validated_ids(payload: &Value, query: &IssuedQuery<'_>) -> Result<Vec<String>, ErrorData> {
    let raw_ids = payload
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed_response("carries no ids array"))?;
    let mut ids: Vec<String> = Vec::with_capacity(raw_ids.len());
    for value in raw_ids {
        let id = value
            .as_str()
            .ok_or_else(|| malformed_response("carries an id that is not a string"))?;
        if id.is_empty() {
            return Err(malformed_response("carries an empty id"));
        }
        ids.push(id.to_owned());
    }
    // A repeat inside one page is not a paging artefact the caller can undo:
    // it means the ordered set the server is reading is not the one it is
    // reporting, so the page boundaries around it cannot be trusted either.
    let unique: std::collections::BTreeSet<&String> = ids.iter().collect();
    if unique.len() != ids.len() {
        return Err(malformed_response("carries duplicate ids within one page"));
    }

    let returned = u64::try_from(ids.len()).unwrap_or(u64::MAX);
    if returned > u64::from(query.limit) {
        return Err(malformed_response(&format!(
            "carries more ids ({returned}) than the limit of {} that was requested",
            query.limit
        )));
    }
    // RFC 8620 §5.5: a server that enforced its own limit reports it. It may
    // be *above* what this call asked for — the reported value is the server's
    // maximum, not a statement about this request — and that is fine, because
    // the requested limit above already bounds the page.
    if let Some(enforced) = payload.get("limit") {
        let enforced = enforced
            .as_u64()
            .ok_or_else(|| malformed_response("carries a limit that is not an unsigned integer"))?;
        // Zero is not a small page, it is a page that cannot hold anything.
        // An empty result under it is empty because of the cap, and says
        // nothing at all about the mailbox — but it arrives in exactly the
        // shape of a walk that has finished. Refuse it rather than let a
        // caller read "the server would return me nothing whatever I asked"
        // as "there is nothing left".
        if enforced == 0 {
            return Err(malformed_response(
                "reports an enforced limit of 0, under which no page can ever be returned, so \
                 an empty result proves nothing about the mailbox",
            ));
        }
        if returned > enforced {
            return Err(malformed_response(&format!(
                "carries more ids ({returned}) than the limit of {enforced} it says it enforced"
            )));
        }
    }
    Ok(ids)
}

/// Build a page only after validating the fields and relationships it relies on.
/// Missing ids, inconsistent totals and shifted positions can all masquerade
/// as a terminal page; refuse them rather than certify incomplete enumeration.
/// Continuation uses the validated server position plus the actual returned
/// count, never the requested limit: a smaller backend cap would skip ids.
fn page_from_payload(
    payload: &Value,
    query: &IssuedQuery<'_>,
    fingerprint: String,
) -> Result<QueryEmailIdsResult, ErrorData> {
    let account = payload
        .get("accountId")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed_response("carries no accountId"))?;
    if account != query.account_id {
        return Err(malformed_response(&format!(
            "carries accountId {} for a query issued against {}",
            short_token(account),
            short_token(query.account_id)
        )));
    }

    let query_state = payload
        .get("queryState")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| malformed_response("carries no queryState"))?
        .to_owned();

    let position = payload
        .get("position")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| {
            malformed_response("carries no position, or one outside the addressable range")
        })?;

    let ids = validated_ids(payload, query)?;
    let returned = u64::try_from(ids.len()).unwrap_or(u64::MAX);
    let total = match payload.get("total") {
        None => None,
        Some(value) => Some(value.as_u64().ok_or_else(|| {
            malformed_response("carries a total that is not an unsigned integer")
        })?),
    };
    let requested_position = u64::from(query.position);

    // The window must be the one that was asked for, and the one exception.
    //
    // An empty page is the shape a caller reads as "the mailbox ends here", so
    // an empty page that answers a *different* window than the one requested
    // is the most dangerous reply this tool can receive: it certifies the end
    // of an enumeration that never happened. Two shifted replies were proven
    // against this handler in review (2026-09-15) — `position: 0` asked for,
    // `position: 100, ids: []` answered, with and without a `total` — and each
    // one came back `has_more: false`.
    //
    // The single legitimate mismatch is a clamp at the end of a *known*
    // result set for a request that was itself at or past that end. Anything
    // else is refused, and an unknown `total` can never qualify: with no
    // total there is nothing that could make the shift consistent.
    if position != query.position {
        let is_end_clamp = ids.is_empty()
            && total.is_some_and(|t| requested_position >= t && u64::from(position) == t);
        if !is_end_clamp {
            return Err(malformed_response(&format!(
                "answers at position {position} for a query that asked for position {}, with \
                 {returned} ids and {}: that is not the window requested, and an empty page \
                 for a window nobody asked about cannot end an enumeration",
                query.position,
                total.map_or_else(|| "no total".to_owned(), |t| format!("a total of {t}"))
            )));
        }
    }

    let next = u64::from(position) + returned;
    if let Some(total) = total {
        // Only meaningful for a page that actually carries ids: an empty page
        // at or past the end is the ordinary terminal answer, and RFC 8620
        // §5.5 requires exactly that when `position >= total`.
        if !ids.is_empty() && next > total {
            return Err(malformed_response(&format!(
                "hands back ids {position}..{next} of a result set whose reported total is \
                 only {total}"
            )));
        }
        // The shape that ends a walk early while looking complete: results
        // remain at the position that was *asked for* and none came back.
        //
        // Anchored on the requested position, not the reported one. The
        // reported position is the half of the exchange under test, and a
        // reply of `position: 100, total: 100` to a request for position 0
        // satisfies `reported >= total` while having skipped all hundred.
        if ids.is_empty() && requested_position < total {
            return Err(malformed_response(&format!(
                "returned no ids for the requested position {}, while reporting a total of \
                 {total}, so the walk can neither continue nor be called complete",
                query.position
            )));
        }
    }

    // With a total the end is known exactly, so an exact multiple of the page
    // size terminates without a wasted empty call. Without one, only an empty
    // page is proof of the end.
    let has_more = total.map_or(!ids.is_empty(), |t| next < t);
    let next_position = if has_more {
        Some(u32::try_from(next).map_err(|_| {
            malformed_response(&format!(
                "continues at {next}, which is past the largest position that can be asked for"
            ))
        })?)
    } else {
        None
    };
    Ok(QueryEmailIdsResult {
        position,
        ids,
        total,
        has_more,
        next_position,
        query_state,
        query_fingerprint: fingerprint,
    })
}

/// The window this call actually asked the backend for. The response is
/// checked against it rather than against the raw arguments, so a default that
/// changes cannot quietly change what counts as a consistent answer.
struct IssuedQuery<'a> {
    account_id: &'a str,
    position: u32,
    limit: u32,
}

#[tool_router(router = query_ids_router, vis = "pub(crate)")]
impl JmapMcpService {
    /// Page through the ids of one mailbox, oldest first.
    #[tool(
        description = "List JMAP Email ids in one mailbox, oldest first, one bounded page at a \
                       time. Returns ids and pagination metadata only — never bodies, subjects, \
                       addresses or headers, and it never writes.",
        annotations(
            title = "Query email ids",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn query_email_ids(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<QueryEmailIdsParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let mbox = params.mailbox_id.clone();
        let span = make_tool_span("query_email_ids", &user, Some(&mbox));
        let (mut result, count) = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            // Validate before the backend is touched at all: a rejected
            // argument that still costs a session fetch and a query is an
            // argument a caller can use to make the mail server work.
            let query = ValidatedQuery::new(&params)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .resolve_account(
                    &token.header_value(),
                    params.account_id.as_deref(),
                    AccountAccess::Read,
                )
                .await?;
            let ValidatedQuery {
                filter,
                position,
                limit,
                checkpoint,
            } = query;
            let fingerprint = query_fingerprint(&account_id, &filter);
            // The fingerprint is checked *before* the query is issued: a
            // checkpoint from another account, mailbox or window is not a
            // question worth asking the backend, and refusing early means
            // there is no page to be tempted into returning.
            if let Some(cp) = &checkpoint
                && cp.fingerprint != fingerprint
            {
                return Err(checkpoint_error(format!(
                    "query_fingerprint_mismatch: expected_query_fingerprint {} belongs to a \
                     different account, mailbox, date window or sort order than this call \
                     ({fingerprint}). No ids were read. Restart the enumeration from position 0 \
                     and take a fresh query_state and query_fingerprint from its first page.",
                    short_token(&cp.fingerprint)
                )));
            }
            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_MAIL],
                    vec![(
                        "Email/query",
                        json!({
                            "accountId": account_id,
                            "filter": filter,
                            "sort": [ { "property": "receivedAt", "isAscending": true } ],
                            "collapseThreads": COLLAPSE_THREADS,
                            "position": position,
                            "limit": limit,
                            "calculateTotal": true,
                        }),
                        "q",
                    )],
                )
                .await
                .map_err(map_jmap_err)?;
            let payload = resps
                .into_iter()
                .find(|(n, _, _)| n == "Email/query")
                .map(|(_, p, _)| p)
                .ok_or_else(|| {
                    ErrorData::internal_error("no Email/query response from the mail backend", None)
                })?;
            let page = page_from_payload(
                &payload,
                &IssuedQuery {
                    account_id: &account_id,
                    position,
                    limit,
                },
                fingerprint,
            )?;
            // The state check comes after the query and before the page: the
            // ids are in hand, and returning them anyway is exactly the
            // failure this refuses. A page from a new ordering spliced onto
            // pages from the old one looks complete and is not.
            if let Some(cp) = &checkpoint
                && cp.state != page.query_state
            {
                return Err(checkpoint_error(format!(
                    "query_state_changed: the mailbox ordering moved from {} to {} since your \
                     checkpoint, so this page is not a continuation of the same ordered set and \
                     no ids are returned. Restart the enumeration from position 0 with the new \
                     state, or reconcile the difference yourself.",
                    short_token(&cp.state),
                    short_token(&page.query_state)
                )));
            }
            let n = page.ids.len();
            Ok::<_, ErrorData>((structured_result(&page), n))
        }
        .instrument(span.clone())
        .await
        .unwrap_or_else(|e| (Err(e), 0));
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "query_email_ids",
            &user,
            Some(&mbox),
            started,
            Some(count),
            &span,
            &result,
        );
        result
    }
}
