//! Draft content is immutable (RFC 8621 §4.1). Replacement therefore creates
//! a new Email, verifies it, then moves the old Email to Trash conditionally.
//! Never destroy either copy, submit mail, or retry an uncertain write.
//! Account state preconditions are deliberately conservative: unrelated mail
//! changes conflict too (RFC 8620 §5.3), rather than weakening the race guard.

use super::{
    Answered, CAP_CORE, CAP_MAIL, ChosenFrom, DraftVersionResult, ErrorData, JmapError,
    JmapMcpService, SaveDraftParams, SaveDraftResult, UpdateDraftParams, UpdateDraftResult, Value,
    json, map_jmap_err, no_reply_recipient, sanitize_external_list, str_field, structured_result,
};
use sha2::{Digest, Sha256};

const PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "mailboxIds",
    "keywords",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "sender",
    "subject",
    "inReplyTo",
    "references",
    "sentAt",
    "headers",
    "bodyStructure",
    "textBody",
    "htmlBody",
    "attachments",
    "bodyValues",
    "hasAttachment",
];

const PLAIN_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "reply-to",
    "sender",
    "subject",
    "in-reply-to",
    "references",
    "date",
    "message-id",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
];

struct Snapshot {
    state: String,
    email: Value,
}

const STATE_CHANGED: &str = "The mailbox changed since `expected_state`. \
    Nothing was written. Call `get_draft_version`: if the revision is still `expected_revision`, \
    retry with the new state, unless an earlier update of this draft ended with retry_safe:false";

fn invalid(message: &'static str) -> ErrorData {
    ErrorData::invalid_params(message, None)
}

fn attention(stage: &'static str, original: Option<&str>, replacement: Option<&str>) -> ErrorData {
    ErrorData::internal_error(
        "Draft operation incomplete or outcome unknown. This generation is consumed: record known draft IDs and reconcile manually; never refresh state to retry it. This operation never submits email or permanently deletes an original.",
        Some(
            json!({"stage": stage, "original_email_id": original, "replacement_email_id": replacement, "retry_safe": false}),
        ),
    )
}

// Preserve stable auth codes and log only classes/status, never backend text
// (which can contain content, addresses or credentials).
fn classified(error: JmapError) -> ErrorData {
    let (class, status) = match &error {
        JmapError::Unauthorized => ("auth", None),
        JmapError::Http(_) | JmapError::NoHttps => ("transport", None),
        JmapError::Upstream { status } => ("upstream", Some(*status)),
        JmapError::Method { .. } => ("method", None),
        JmapError::Parse(_) | JmapError::WebPage => ("parse", None),
        JmapError::TooLarge | JmapError::AnswerTooLarge => ("size", None),
    };
    tracing::warn!(
        error_class = class,
        upstream_status = status,
        "draft backend request failed"
    );
    let mut result = map_jmap_err(error);
    result.data = Some(json!({"cause_class": class, "upstream_status": status}));
    result
}

fn staged(
    error: &ErrorData,
    stage: &'static str,
    original: Option<&str>,
    replacement: Option<&str>,
) -> ErrorData {
    let mut result = attention(stage, original, replacement);
    if error.code.0 == super::super::audit::AUTH_EXPIRED_CODE {
        result.code = error.code;
    }
    if let Some(data) = &mut result.data {
        data["cause_class"] = error
            .data
            .as_ref()
            .and_then(|d| d.get("cause_class"))
            .cloned()
            .unwrap_or_else(|| json!("invalid_response"));
        data["upstream_status"] = error
            .data
            .as_ref()
            .and_then(|d| d.get("upstream_status"))
            .cloned()
            .unwrap_or(Value::Null);
    }
    result
}

fn normalize_body(text: &str) -> Result<String, ErrorData> {
    // RFC 8621 §4.1.4 requires EmailBodyValue to return LF, not CRLF.
    let text = text.replace("\r\n", "\n");
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid(
            "Draft body contains unsupported control characters",
        ));
    }
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > super::super::MAX_BODY_VALUE_BYTES {
        return Err(invalid(
            "Draft body exceeds the verified readback size limit",
        ));
    }
    Ok(text)
}

fn normalize_subject(subject: &str) -> Result<String, ErrorData> {
    if subject.chars().any(char::is_control) {
        return Err(invalid(
            "Draft subject must be a single line without control characters",
        ));
    }
    // RFC 8621 §4.1.2.2 parsed Text strips leading spaces.
    Ok(subject.trim_start_matches(' ').to_owned())
}

fn bare_address(address: &str) -> Result<(), ErrorData> {
    let Some((local, domain)) = address.split_once('@') else {
        return Err(invalid(
            "Draft addresses must be bare email addresses, such as bob@example.com without a name",
        ));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || address
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || ['<', '>', ';', ','].contains(&c))
    {
        return Err(invalid(
            "Draft addresses must be bare email addresses, such as bob@example.com without a name",
        ));
    }
    Ok(())
}

pub fn message_id(input: &str) -> Result<String, ErrorData> {
    let id = input.trim();
    let id = id
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(id);
    // Some programs write ids without an `@` or with odd characters.
    let is_list = id.contains(' ') && !id.contains('"') && id.matches('@').count() > 1;
    if id.is_empty() || is_list || id.contains(['<', '>']) || id.chars().any(char::is_control) {
        return Err(invalid(
            "in_reply_to must be the `id` of one email, or its `message_id` from get_email_headers. Nothing was sent or saved",
        ));
    }
    Ok(id.to_owned())
}

fn nonempty<'a>(v: &'a Value, key: &str) -> Result<&'a str, ErrorData> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("Malformed draft response: required identity/state missing"))
}

fn payload<'a>(
    responses: &'a [(String, Value, String)],
    method: &str,
    id: &str,
    account: &str,
) -> Result<&'a Value, ErrorData> {
    let mut matches = responses
        .iter()
        .filter(|(name, _, call)| name == method && call == id);
    let value = &matches
        .next()
        .ok_or_else(|| invalid("Missing draft method response"))?
        .1;
    if matches.next().is_some() || value.get("accountId").and_then(Value::as_str) != Some(account) {
        return Err(invalid(
            "Draft response account or method identity mismatch",
        ));
    }
    Ok(value)
}

async fn snapshots(
    service: &JmapMcpService,
    token: &str,
    account: &str,
    ids: &[&str],
) -> Result<Vec<Snapshot>, ErrorData> {
    let responses = service
        .jmap
        .call(
            token,
            &[CAP_CORE, CAP_MAIL],
            vec![(
                "Email/get",
                json!({"accountId":account,"ids":ids,"properties":PROPERTIES,
        "fetchTextBodyValues":true,"maxBodyValueBytes":super::super::MAX_BODY_VALUE_BYTES}),
                "draft-get",
            )],
        )
        .await
        .map_err(classified)?;
    let data = payload(&responses, "Email/get", "draft-get", account)?;
    let state = nonempty(data, "state")?;
    let list = data
        .get("list")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Missing draft list"))?;
    let not_found = data
        .get("notFound")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Missing draft notFound result"))?;
    if !not_found.is_empty() || list.len() != ids.len() {
        return Err(invalid(
            "Draft no longer exists or response is incomplete; do not retry an old generation",
        ));
    }
    ids.iter()
        .map(|id| {
            let mut items = list
                .iter()
                .filter(|e| e.get("id").and_then(Value::as_str) == Some(*id));
            let email = items
                .next()
                .ok_or_else(|| invalid("Draft response id mismatch"))?;
            if items.next().is_some() {
                return Err(invalid("Duplicate draft response id"));
            }
            nonempty(email, "blobId")?;
            Ok(Snapshot {
                state: state.to_owned(),
                email: email.clone(),
            })
        })
        .collect()
}

fn revision(account: &str, email: &Value) -> Result<String, ErrorData> {
    let value = json!({"account":account,"id":nonempty(email,"id")?,"blob":nonempty(email,"blobId")?,
        "mailboxes":email.get("mailboxIds").ok_or_else(|| invalid("Missing draft mailboxes"))?,
        "keywords":email.get("keywords").ok_or_else(|| invalid("Missing draft keywords"))?});
    let mut h = Sha256::new();
    h.update(b"jmap-mcp/draft-revision/v1\0");
    h.update(serde_json::to_vec(&value).map_err(|_| invalid("Cannot encode draft revision"))?);
    Ok(hex::encode(h.finalize()))
}

fn draft_membership(email: &Value, drafts: &str) -> Result<(), ErrorData> {
    let mailboxes = email
        .get("mailboxIds")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("Missing draft mailboxes"))?;
    let keywords = email
        .get("keywords")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("Missing draft keywords"))?;
    // A copy in another mailbox may already have been sent or deliberately filed.
    if mailboxes.len() != 1
        || mailboxes.get(drafts) != Some(&Value::Bool(true))
        || keywords.get("$draft") != Some(&Value::Bool(true))
    {
        return Err(invalid(
            "Refusing a sent, moved or non-draft email: expected only Drafts membership and $draft=true",
        ));
    }
    if keywords.values().any(|v| v != &Value::Bool(true)) {
        return Err(invalid("Invalid draft keywords"));
    }
    Ok(())
}

async fn owned(
    service: &JmapMcpService,
    token: &str,
    account: &str,
    email: &Value,
    session_email: Option<&str>,
) -> Result<(), ErrorData> {
    let from = email
        .get("from")
        .and_then(Value::as_array)
        .filter(|v| v.len() == 1)
        .and_then(|v| v[0].get("email"))
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Draft must have exactly one owned From address"))?;
    bare_address(from).map_err(|_| invalid("Draft must have exactly one owned From address"))?;
    let chosen = service
        .resolve_submission_identity(token, account, Some(from), &[], session_email)
        .await
        .map_err(|error| {
            if error.code.0 == -32602 {
                invalid("Draft From is not an owned personal address")
            } else {
                error
            }
        })?;
    // Defense in depth: the current resolver also matches nonblank explicit
    // addresses exactly. Keep the postcondition if its fallback rules evolve.
    if !chosen.email.eq_ignore_ascii_case(from) {
        return Err(invalid(
            "Draft From does not match its resolved owner identity",
        ));
    }
    Ok(())
}

async fn context(
    service: &JmapMcpService,
    token: &str,
) -> Result<(String, String, Option<String>), ErrorData> {
    let account = service.jmap.account_id(token).await.map_err(map_jmap_err)?;
    let mailboxes = service.all_mailboxes(token, &account).await?;
    let drafts = JmapMcpService::role_mailbox(&mailboxes, "drafts")
        .ok_or_else(|| invalid("No Drafts mailbox"))?;
    let trash = JmapMcpService::role_mailbox(&mailboxes, "trash");
    Ok((account, drafts, trash))
}

pub(super) async fn version(
    service: &JmapMcpService,
    token: &str,
    id: &str,
    session_email: Option<&str>,
) -> Result<rmcp::model::CallToolResult, ErrorData> {
    let (account, drafts, _) = context(service, token).await?;
    let snapshot = snapshots(service, token, &account, &[id]).await?.remove(0);
    draft_membership(&snapshot.email, &drafts)?;
    owned(service, token, &account, &snapshot.email, session_email).await?;
    structured_result(&DraftVersionResult {
        email_id: id.to_owned(),
        state: snapshot.state,
        revision: revision(&account, &snapshot.email)?,
    })
}

fn plain_content(email: &Value) -> Result<Value, ErrorData> {
    // Refuse rather than silently lose rich content, attachments or headers we
    // cannot round-trip. This supports the plain drafts save_draft creates.
    if !email
        .get("attachments")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        return Err(invalid(
            "Only complete plain-text drafts without attachments can be replaced",
        ));
    }
    if email.get("hasAttachment") != Some(&Value::Bool(false)) {
        return Err(invalid("Draft attachment status is not safely empty"));
    }
    let structure = email
        .get("bodyStructure")
        .ok_or_else(|| invalid("Draft MIME structure missing"))?;
    if structure.get("type").and_then(Value::as_str) != Some("text/plain")
        || structure
            .get("subParts")
            .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()))
        || ["name", "cid", "location", "language", "disposition"]
            .iter()
            .any(|key| structure.get(key).is_some_and(|v| !v.is_null()))
    {
        return Err(invalid(
            "Unsupported draft MIME structure or part metadata; original preserved",
        ));
    }
    let parts = email
        .get("textBody")
        .and_then(Value::as_array)
        .filter(|a| a.len() == 1)
        .ok_or_else(|| invalid("Draft must contain exactly one plain-text body part"))?;
    if parts[0].get("type").and_then(Value::as_str) != Some("text/plain") {
        return Err(invalid("Draft body is not plain text"));
    }
    let part = nonempty(&parts[0], "partId")?;
    // RFC 8621 §4.1.4 display lists can both contain the SAME plain part.
    // A nonempty htmlBody does not imply actual HTML; require exact identity.
    let html = email
        .get("htmlBody")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Draft HTML display list missing"))?;
    if !(html.is_empty()
        || (html.len() == 1
            && html[0].get("type").and_then(Value::as_str) == Some("text/plain")
            && html[0].get("partId").and_then(Value::as_str) == Some(part)))
    {
        return Err(invalid(
            "Draft contains HTML or a distinct display part; original preserved",
        ));
    }

    let body = email
        .get("bodyValues")
        .and_then(|v| v.get(part))
        .ok_or_else(|| invalid("Draft body is missing"))?;
    for flag in ["isTruncated", "isEncodingProblem"] {
        match body.get(flag) {
            None | Some(Value::Bool(false)) => {} // RFC 8621 default is false.
            _ => {
                return Err(invalid(
                    "Refusing truncated, incorrectly decoded or malformed draft body",
                ));
            }
        }
    }
    let text = body
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Draft body value missing"))?;
    validate_headers(email)?;
    let text = normalize_body(text)?;
    let mut result = json!({"bodyValues":{"b":{"value":text,"isTruncated":false}},"textBody":[{"partId":"b","type":"text/plain"}]});
    for name in [
        "from",
        "to",
        "cc",
        "bcc",
        "replyTo",
        "sender",
        "subject",
        "inReplyTo",
        "references",
        "sentAt",
    ] {
        let field = email
            .get(name)
            .ok_or_else(|| invalid("Draft is missing a requested content property"))?;
        if !field.is_null() {
            result[name] = field.clone();
        }
    }
    for name in ["from", "to", "cc", "bcc", "replyTo", "sender"] {
        address_list(result.get(name))?;
    }
    if let Some(subject) = result.get("subject") {
        normalize_subject(
            subject
                .as_str()
                .ok_or_else(|| invalid("Malformed draft subject"))?,
        )?;
    }
    Ok(result)
}

fn validate_headers(email: &Value) -> Result<(), ErrorData> {
    let headers = email
        .get("headers")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Draft headers missing"))?;
    let mut seen = std::collections::BTreeSet::new();
    for header in headers {
        let name = nonempty(header, "name")?.to_ascii_lowercase();
        let value = header
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Malformed draft header"))?;
        // Decoded UTF-8 can preserve a charset, but not format=flowed or
        // extension parameters. Refuse group syntax rather than flatten it.
        let unsupported_type = name == "content-type"
            && value
                .split(';')
                .skip(1)
                .any(|p| !p.trim().to_ascii_lowercase().starts_with("charset="));
        if matches!(name.as_str(), "in-reply-to" | "references") {
            let field = if name == "references" {
                "references"
            } else {
                "inReplyTo"
            };
            if email
                .get(field)
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
            {
                return Err(invalid(
                    "Unparsed draft threading header cannot be preserved",
                ));
            }
        }
        let grouped_address = ["from", "to", "cc", "bcc", "reply-to", "sender"]
            .contains(&name.as_str())
            && value.contains(';');
        if unsupported_type
            || grouped_address
            || !seen.insert(name.clone())
            || !PLAIN_HEADERS.contains(&name.as_str())
        {
            return Err(invalid(
                "Draft contains an unsupported header; original preserved",
            ));
        }
    }
    Ok(())
}

fn address_list(value: Option<&Value>) -> Result<Value, ErrorData> {
    match value {
        None | Some(Value::Null) => Ok(json!([])),
        Some(Value::Array(addresses)) => addresses
            .iter()
            .map(|a| {
                let email = nonempty(a, "email")?;
                bare_address(email)?;
                let name = match a.get("name") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(s)) => s,
                    _ => return Err(invalid("Malformed draft address name")),
                };
                Ok(json!({"email":email,"name":name}))
            })
            .collect::<Result<Vec<_>, ErrorData>>()
            .map(Value::Array),
        _ => Err(invalid("Malformed draft address list")),
    }
}

fn same_content(actual: &Value, expected: &Value) -> Result<bool, ErrorData> {
    if expected
        .get("keywords")
        .and_then(Value::as_object)
        .is_some_and(|keywords| {
            keywords
                .iter()
                .any(|(key, value)| actual.get("keywords").and_then(|k| k.get(key)) != Some(value))
        })
    {
        return Ok(false);
    }
    let actual = plain_content(actual)?;
    if expected
        .get("sentAt")
        .is_some_and(|sent_at| actual.get("sentAt") != Some(sent_at))
    {
        return Ok(false);
    }
    // RFC 8621 EmailAddress.name is nullable. A parser may emit null where
    // creation omitted it; these are the same address, not a changed draft.
    for name in ["from", "to", "cc", "bcc", "replyTo", "sender"] {
        if address_list(actual.get(name))? != address_list(expected.get(name))? {
            return Ok(false);
        }
    }
    // Missing/null Subject and empty Text both represent no subject text.
    if actual
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or_default()
        != expected
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or_default()
    {
        return Ok(false);
    }
    for name in ["inReplyTo", "references", "bodyValues"] {
        if actual.get(name) != expected.get(name) {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn create(
    service: &JmapMcpService,
    token: &str,
    account: &str,
    email: &Value,
    state: Option<&str>,
    original: Option<&str>,
) -> Result<String, ErrorData> {
    let responses = service
        .jmap
        .call(
            token,
            &[CAP_CORE, CAP_MAIL],
            vec![(
                "Email/set",
                json!({"accountId":account,"ifInState":state,"create":{"draft":email}}),
                "draft-create",
            )],
        )
        .await;
    let responses = match responses {
        Ok(r) => r,
        Err(JmapError::Method { error_type, .. }) if error_type == "stateMismatch" => {
            return Err(invalid(STATE_CHANGED));
        }
        Err(error) => {
            return Err(staged(
                &classified(error),
                "create_outcome_unknown",
                original,
                None,
            ));
        }
    };
    let data = payload(&responses, "Email/set", "draft-create", account)
        .map_err(|_| attention("create_response_invalid", original, None))?;
    let id = data
        .get("created")
        .and_then(|v| v.get("draft"))
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty());
    let Some(id) = id else {
        return Err(attention("create_not_confirmed", original, None));
    };
    if data
        .get("notCreated")
        .and_then(Value::as_object)
        .is_some_and(|v| !v.is_empty())
    {
        return Err(attention("create_response_conflicting", original, Some(id)));
    }
    Ok(id.to_owned())
}

/// Sender, recipients and subject of a new draft. What the call leaves out comes
/// from the email it answers.
async fn envelope(
    service: &JmapMcpService,
    token: &str,
    account: &str,
    params: &SaveDraftParams,
    answered: &Answered,
    session_email: Option<&str>,
) -> Result<(ChosenFrom, Vec<String>, String), ErrorData> {
    let from = params.from.as_deref();
    if let (Some(to), Some(subject)) = (&params.to, &params.subject)
        && (from.is_some() || answered.email_id.is_none())
    {
        let from = service
            .resolve_submission_identity(token, account, from, &[], session_email)
            .await?;
        return Ok((from, to.clone(), subject.clone()));
    }
    let Some(email_id) = &answered.email_id else {
        return Err(invalid(
            "Give `to` and `subject`, or the id of the email to answer in `in_reply_to`. Nothing was saved",
        ));
    };
    let reply = service
        .reply_envelope(token, account, email_id, false, from, session_email)
        .await?;
    let to = match &params.to {
        Some(to) => to.clone(),
        None => reply
            .to
            .iter()
            .filter_map(|to| str_field(to, "email"))
            .collect(),
    };
    if to.is_empty() && params.to.is_none() {
        return Err(no_reply_recipient());
    }
    for address in &to {
        bare_address(address)?;
    }
    let subject = params.subject.clone().unwrap_or(reply.subject);
    Ok((reply.from, to, subject))
}

pub(super) async fn save(
    service: &JmapMcpService,
    token: &str,
    params: SaveDraftParams,
    session_email: Option<&str>,
) -> Result<rmcp::model::CallToolResult, ErrorData> {
    if let Some(from) = &params.from {
        bare_address(from)?;
    }
    for address in params.to.iter().flatten() {
        bare_address(address)?;
    }
    let body = normalize_body(&params.body)?;
    if let Some(subject) = &params.subject {
        normalize_subject(subject)?;
    }
    let (account, drafts, _) = context(service, token).await?;
    let answered = service
        .answered(token, &account, params.in_reply_to.as_deref())
        .await?;
    let (from, to, subject) =
        envelope(service, token, &account, &params, &answered, session_email).await?;
    let subject = normalize_subject(&subject)?;
    let mut email = json!({"mailboxIds":{drafts.clone():true},"keywords":{"$draft":true,"$seen":true},"from":[from.header()],"to":to.iter().map(|e|json!({"email":e})).collect::<Vec<_>>(),"subject":subject,"bodyValues":{"b":{"value":body,"isTruncated":false}},"textBody":[{"partId":"b","type":"text/plain"}]});
    answered.join(&mut email);
    let id = create(service, token, &account, &email, None, None).await?;
    let snapshot = snapshots(service, token, &account, &[&id])
        .await
        .map_err(|error| staged(&error, "created_readback_failed", None, Some(&id)))?
        .remove(0);
    draft_membership(&snapshot.email, &drafts)
        .map_err(|_| attention("created_no_longer_draft", None, Some(&id)))?;
    if !same_content(&snapshot.email, &email)
        .map_err(|_| attention("created_readback_invalid", None, Some(&id)))?
    {
        return Err(attention("created_content_mismatch", None, Some(&id)));
    }
    structured_result(&SaveDraftResult {
        version: DraftVersionResult {
            email_id: id,
            state: snapshot.state,
            revision: revision(&account, &snapshot.email)?,
        },
        from: from.email,
        to: sanitize_external_list(to),
        subject: crate::content_sandbox::sanitize_external_text(&subject),
    })
}

pub(super) async fn replace(
    service: &JmapMcpService,
    token: &str,
    params: UpdateDraftParams,
    session_email: Option<&str>,
) -> Result<rmcp::model::CallToolResult, ErrorData> {
    if params.expected_state.is_empty() || params.expected_revision.is_empty() {
        return Err(invalid(
            "expected_state and expected_revision must be nonempty",
        ));
    }
    if params.from.is_none()
        && params.to.is_none()
        && params.subject.is_none()
        && params.body.is_none()
    {
        return Err(invalid("Provide a draft field to replace"));
    }
    let (account, drafts, trash) = context(service, token).await?;
    let trash = trash
        .filter(|t| t != &drafts)
        .ok_or_else(|| invalid("A distinct Trash mailbox is required to preserve the original"))?;
    let old = snapshots(service, token, &account, &[&params.email_id])
        .await?
        .remove(0);
    draft_membership(&old.email, &drafts)?;
    if revision(&account, &old.email)? != params.expected_revision {
        return Err(invalid(
            "The draft itself was changed, perhaps by a person. Nothing was written. Show the user \
             the draft (`read_email`) and ask before replacing it",
        ));
    }
    if old.state != params.expected_state {
        return Err(invalid(STATE_CHANGED));
    }
    owned(service, token, &account, &old.email, session_email).await?;
    let mut replacement = plain_content(&old.email)?;
    if let Some(from) = params.from {
        bare_address(&from)?;
        if replacement.get("sender").is_some_and(|s| !s.is_null()) {
            return Err(invalid(
                "Cannot change From while preserving an explicit Sender; original preserved",
            ));
        }
        replacement["from"] = json!([service
            .resolve_submission_identity(token, &account, Some(&from), &[], session_email)
            .await?
            .header()]);
    }
    if let Some(to) = params.to {
        for address in &to {
            bare_address(address)?;
        }
        replacement["to"] = json!(to.iter().map(|e| json!({"email":e})).collect::<Vec<_>>());
    }
    if let Some(subject) = params.subject {
        replacement["subject"] = json!(normalize_subject(&subject)?);
    }
    if let Some(body) = params.body {
        let body = normalize_body(&body)?;
        replacement["bodyValues"] = json!({"b":{"value":body,"isTruncated":false}});
    }
    replacement["mailboxIds"] = old.email["mailboxIds"].clone();
    replacement["keywords"] = old.email["keywords"].clone();
    let new_id = create(
        service,
        token,
        &account,
        &replacement,
        Some(&old.state),
        Some(&params.email_id),
    )
    .await?;
    if new_id == params.email_id {
        return Err(attention(
            "replacement_id_reused",
            Some(&params.email_id),
            Some(&new_id),
        ));
    }
    let mut readback = snapshots(service, token, &account, &[&params.email_id, &new_id])
        .await
        .map_err(|error| {
            staged(
                &error,
                "replacement_readback_failed",
                Some(&params.email_id),
                Some(&new_id),
            )
        })?;
    let new = readback.remove(1);
    let old_now = readback.remove(0);
    let unchanged = revision(&account, &old_now.email).is_ok_and(|r| r == params.expected_revision);
    let matched = draft_membership(&new.email, &drafts).is_ok()
        && new.email.get("keywords") == replacement.get("keywords")
        && same_content(&new.email, &replacement).unwrap_or(false);
    if !unchanged || !matched {
        return Err(attention(
            "replacement_readback_conflict",
            Some(&params.email_id),
            Some(&new_id),
        ));
    }
    retire_original(service, token, &account, &old, &new, &trash).await
}

async fn retire_original(
    service: &JmapMcpService,
    token: &str,
    account: &str,
    old: &Snapshot,
    new: &Snapshot,
    trash: &str,
) -> Result<rmcp::model::CallToolResult, ErrorData> {
    let old_id = nonempty(&old.email, "id")?;
    let new_id = nonempty(&new.email, "id")?;
    let responses=service.jmap.call(token,&[CAP_CORE,CAP_MAIL],vec![("Email/set",json!({"accountId":account,"ifInState":new.state,"update":{old_id:{"mailboxIds":{trash:true}}}}),"draft-retire")]).await.map_err(|error|staged(&classified(error), "retirement_conflict_or_unknown",Some(old_id),Some(new_id)))?;
    let data = payload(&responses, "Email/set", "draft-retire", account)
        .map_err(|_| attention("retirement_response_invalid", Some(old_id), Some(new_id)))?;
    if !data
        .get("updated")
        .and_then(Value::as_object)
        .is_some_and(|m| m.contains_key(old_id))
        || data
            .get("notUpdated")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(old_id))
    {
        return Err(attention(
            "retirement_not_confirmed",
            Some(old_id),
            Some(new_id),
        ));
    }
    nonempty(data, "newState")
        .map_err(|_| attention("retirement_state_missing", Some(old_id), Some(new_id)))?;
    // Confirm cleanup against stored state as well as its method response.
    // A concurrent edit after the conditional write is reported, not adopted
    // as a new automation generation. The original still exists in Trash.
    let mut final_readback = snapshots(service, token, account, &[old_id, new_id])
        .await
        .map_err(|error| {
            staged(
                &error,
                "retirement_readback_failed",
                Some(old_id),
                Some(new_id),
            )
        })?;
    let final_new = final_readback.remove(1);
    let final_old = final_readback.remove(0);
    let mut retired = old.email.clone();
    retired["mailboxIds"] = json!({trash: true});
    let old_matches = revision(account, &final_old.email).ok() == revision(account, &retired).ok();
    let new_matches =
        revision(account, &final_new.email).ok() == revision(account, &new.email).ok();
    // Unrelated Email changes after the write do not invalidate completed
    // retirement. Both exact per-email revisions must still match.
    if !old_matches || !new_matches {
        return Err(attention(
            "retirement_readback_conflict",
            Some(old_id),
            Some(new_id),
        ));
    }
    structured_result(&UpdateDraftResult {
        email_id: new_id.to_owned(),
        previous_email_id: old_id.to_owned(),
        state: final_new.state,
        revision: revision(account, &final_new.email)?,
    })
}
