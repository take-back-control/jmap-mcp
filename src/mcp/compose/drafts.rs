//! Draft content is immutable (RFC 8621 §4.1). Replacement therefore creates
//! a new Email, verifies it, then moves the old Email to Trash conditionally.
//! Never destroy either copy, submit mail, or retry an uncertain write.
//! Account state preconditions are deliberately conservative: unrelated mail
//! changes conflict too (RFC 8620 §5.3), rather than weakening the race guard.

use super::{
    CAP_CORE, CAP_MAIL, ErrorData, JmapError, JmapMcpService, SaveDraftParams, SaveDraftResult,
    UpdateDraftParams, UpdateDraftResult, Value, json, map_jmap_err, structured_result,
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

fn invalid(message: &'static str) -> ErrorData {
    ErrorData::invalid_params(message, None)
}

fn attention(stage: &'static str, original: Option<&str>, replacement: Option<&str>) -> ErrorData {
    ErrorData::internal_error(
        "Draft operation incomplete or outcome unknown; inspect the named drafts before any retry. No email was submitted and this operation never permanently deletes an original.",
        Some(
            json!({"stage": stage, "original_email_id": original, "replacement_email_id": replacement, "retry_safe": false}),
        ),
    )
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
        .map_err(map_jmap_err)?;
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
    service
        .resolve_submission_identity(token, account, Some(from), &[], session_email)
        .await?;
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
    structured_result(&SaveDraftResult {
        email_id: id.to_owned(),
        state: snapshot.state,
        revision: revision(&account, &snapshot.email)?,
    })
}

fn plain_content(email: &Value) -> Result<Value, ErrorData> {
    // Refuse rather than silently lose rich content, attachments or headers we
    // cannot round-trip. This supports the plain drafts save_draft creates.
    for name in ["htmlBody", "attachments"] {
        if !email
            .get(name)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            return Err(invalid(
                "Only complete plain-text drafts without HTML or attachments can be replaced",
            ));
        }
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
        || ["name", "cid", "location", "language"]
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
    let headers = email
        .get("headers")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Draft headers missing"))?;
    let mut seen = std::collections::BTreeSet::new();
    for header in headers {
        let name = nonempty(header, "name")?.to_ascii_lowercase();
        if header.get("value").and_then(Value::as_str).is_none()
            || !seen.insert(name.clone())
            || !PLAIN_HEADERS.contains(&name.as_str())
        {
            return Err(invalid(
                "Draft contains an unsupported header; original preserved",
            ));
        }
    }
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
    Ok(result)
}

fn address_list(value: Option<&Value>) -> Result<Value, ErrorData> {
    match value {
        None | Some(Value::Null) => Ok(json!([])),
        Some(Value::Array(addresses)) => addresses
            .iter()
            .map(|a| {
                let email = nonempty(a, "email")?;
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
    let actual = plain_content(actual)?;
    // RFC 8621 EmailAddress.name is nullable. A parser may emit null where
    // creation omitted it; these are the same address, not a changed draft.
    for name in ["from", "to", "cc", "bcc", "replyTo", "sender"] {
        if address_list(actual.get(name))? != address_list(expected.get(name))? {
            return Ok(false);
        }
    }
    for name in ["subject", "inReplyTo", "references", "bodyValues"] {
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
            return Err(invalid("Draft state conflict; no replacement created"));
        }
        Err(_) => return Err(attention("create_outcome_unknown", original, None)),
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

pub(super) async fn save(
    service: &JmapMcpService,
    token: &str,
    params: SaveDraftParams,
    session_email: Option<&str>,
) -> Result<rmcp::model::CallToolResult, ErrorData> {
    let (account, drafts, _) = context(service, token).await?;
    let from = service
        .resolve_submission_identity(token, &account, Some(&params.from), &[], session_email)
        .await?;
    let mut email = json!({"mailboxIds":{drafts.clone():true},"keywords":{"$draft":true,"$seen":true},"from":[from.header()],"to":params.to.iter().map(|e|json!({"email":e})).collect::<Vec<_>>(),"subject":params.subject,"bodyValues":{"b":{"value":params.body,"isTruncated":false}},"textBody":[{"partId":"b","type":"text/plain"}]});
    if let Some(reply) = params.in_reply_to {
        email["inReplyTo"] = json!([reply]);
    }
    let id = create(service, token, &account, &email, None, None).await?;
    let snapshot = snapshots(service, token, &account, &[&id])
        .await
        .map_err(|_| attention("created_readback_failed", None, Some(&id)))?
        .remove(0);
    draft_membership(&snapshot.email, &drafts)
        .map_err(|_| attention("created_no_longer_draft", None, Some(&id)))?;
    if !same_content(&snapshot.email, &email)
        .map_err(|_| attention("created_readback_invalid", None, Some(&id)))?
    {
        return Err(attention("created_content_mismatch", None, Some(&id)));
    }
    structured_result(&SaveDraftResult {
        email_id: id,
        state: snapshot.state,
        revision: revision(&account, &snapshot.email)?,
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
    if old.state != params.expected_state
        || revision(&account, &old.email)? != params.expected_revision
    {
        return Err(invalid(
            "Draft state/revision conflict; no writes performed",
        ));
    }
    owned(service, token, &account, &old.email, session_email).await?;
    let mut replacement = plain_content(&old.email)?;
    if let Some(from) = params.from {
        replacement["from"] = json!([service
            .resolve_submission_identity(token, &account, Some(&from), &[], session_email)
            .await?
            .header()]);
    }
    if let Some(to) = params.to {
        replacement["to"] = json!(to.iter().map(|e| json!({"email":e})).collect::<Vec<_>>());
    }
    if let Some(subject) = params.subject {
        replacement["subject"] = json!(subject);
    }
    if let Some(body) = params.body {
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
        .map_err(|_| {
            attention(
                "replacement_readback_failed",
                Some(&params.email_id),
                Some(&new_id),
            )
        })?;
    let new = readback.remove(1);
    let old_now = readback.remove(0);
    let unchanged = revision(&account, &old_now.email).is_ok_and(|r| r == params.expected_revision);
    let matched = draft_membership(&new.email, &drafts).is_ok()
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
    let responses=service.jmap.call(token,&[CAP_CORE,CAP_MAIL],vec![("Email/set",json!({"accountId":account,"ifInState":new.state,"update":{old_id:{"mailboxIds":{trash:true}}}}),"draft-retire")]).await.map_err(|_|attention("retirement_conflict_or_unknown",Some(old_id),Some(new_id)))?;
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
    let state = nonempty(data, "newState")
        .map_err(|_| attention("retirement_state_missing", Some(old_id), Some(new_id)))?;
    // Confirm cleanup against stored state as well as its method response.
    // A concurrent edit after the conditional write is reported, not adopted
    // as a new automation generation. The original still exists in Trash.
    let mut final_readback = snapshots(service, token, account, &[old_id, new_id])
        .await
        .map_err(|_| attention("retirement_readback_failed", Some(old_id), Some(new_id)))?;
    let final_new = final_readback.remove(1);
    let final_old = final_readback.remove(0);
    let mut retired = old.email.clone();
    retired["mailboxIds"] = json!({trash: true});
    let old_matches = revision(account, &final_old.email).ok() == revision(account, &retired).ok();
    let new_matches =
        revision(account, &final_new.email).ok() == revision(account, &new.email).ok();
    if final_new.state != state || !old_matches || !new_matches {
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
