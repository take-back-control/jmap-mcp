//! Email flag, keyword, and placement tools: mark read/unread, set/unset
//! keywords, and move/copy messages between mailboxes. Each is one `Email/set`
//! update applied to a batch of email ids.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

// ----- mark_read / mark_unread -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct MarkSeenParams {
    /// JMAP Email ids to update.
    pub email_ids: Vec<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct MarkSeenResult {
    pub email_ids: Vec<String>,
    pub updated: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

// ----- set_keyword / unset_keyword -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct KeywordParams {
    /// JMAP Email ids to update.
    pub email_ids: Vec<String>,
    /// Raw JMAP keyword to set or clear (e.g. `$flagged`, `$answered`, `custom`).
    pub keyword: String,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct KeywordResult {
    pub email_ids: Vec<String>,
    pub keyword: String,
    pub updated: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

// ----- move_to_mailbox -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct MoveParams {
    /// JMAP Email ids to relocate.
    pub email_ids: Vec<String>,
    /// Target JMAP Mailbox id.
    pub target_mailbox_id: String,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct MoveResult {
    pub email_ids: Vec<String>,
    pub target_mailbox_id: String,
    pub moved: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

// ----- copy_to_mailbox -----

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct CopyResult {
    pub email_ids: Vec<String>,
    pub target_mailbox_id: String,
    pub copied: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

#[tool_router(router = flags_router, vis = "pub(crate)")]
impl JmapMcpService {
    /// Mark emails as read (`$seen`).
    #[tool(
        description = "Mark emails as read by adding the $seen keyword. Idempotent.",
        annotations(
            title = "Mark read",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn mark_read(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MarkSeenParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("mark_read", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let (updated, failed) = self
                .email_set_update(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &json!({ "keywords/$seen": true }),
                )
                .await?;
            structured_result(&MarkSeenResult {
                email_ids: params.email_ids.clone(),
                updated,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "mark_read", None, &result);
        emit_tool_audit("mark_read", &user, None, started, None, &span, &result);
        result
    }

    /// Mark emails as unread (clear `$seen`).
    #[tool(
        description = "Mark emails as unread by clearing the $seen keyword. Idempotent.",
        annotations(
            title = "Mark unread",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn mark_unread(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MarkSeenParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("mark_unread", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let (updated, failed) = self
                .email_set_update(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &json!({ "keywords/$seen": Value::Null }),
                )
                .await?;
            structured_result(&MarkSeenResult {
                email_ids: params.email_ids.clone(),
                updated,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "mark_unread", None, &result);
        emit_tool_audit("mark_unread", &user, None, started, None, &span, &result);
        result
    }

    /// Set an arbitrary keyword on emails.
    #[tool(
        description = "Set a raw JMAP keyword (e.g. $flagged, $answered, or a custom label) \
                       on emails. Idempotent.",
        annotations(
            title = "Set keyword",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_keyword(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<KeywordParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("set_keyword", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let kw = &params.keyword;
            let patch = keyword_patch(kw, &json!(true))?;
            let (updated, failed) = self
                .email_set_update(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &patch,
                )
                .await?;
            structured_result(&KeywordResult {
                email_ids: params.email_ids.clone(),
                keyword: params.keyword.clone(),
                updated,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "set_keyword", None, &result);
        emit_tool_audit("set_keyword", &user, None, started, None, &span, &result);
        result
    }

    /// Clear an arbitrary keyword from emails.
    #[tool(
        description = "Clear a raw JMAP keyword (e.g. $flagged, $answered, or a custom label) \
                       from emails. Idempotent.",
        annotations(
            title = "Unset keyword",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn unset_keyword(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<KeywordParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("unset_keyword", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let kw = &params.keyword;
            let patch = keyword_patch(kw, &Value::Null)?;
            let (updated, failed) = self
                .email_set_update(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &patch,
                )
                .await?;
            structured_result(&KeywordResult {
                email_ids: params.email_ids.clone(),
                keyword: params.keyword.clone(),
                updated,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "unset_keyword", None, &result);
        emit_tool_audit("unset_keyword", &user, None, started, None, &span, &result);
        result
    }

    /// Move emails to a single target mailbox (replacing all memberships).
    #[tool(
        description = "Move emails into one mailbox, replacing all existing mailbox \
                       memberships with the target.",
        annotations(
            title = "Move to mailbox",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn move_to_mailbox(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MoveParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let target = params.target_mailbox_id.clone();
        let span = make_tool_span("move_to_mailbox", &user, Some(&target));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let patch = json!({ "mailboxIds": { params.target_mailbox_id.clone(): true } });
            let (moved, failed) = self
                .email_set_mailbox(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &patch,
                    Some(&params.target_mailbox_id),
                )
                .await?;
            structured_result(&MoveResult {
                email_ids: params.email_ids.clone(),
                target_mailbox_id: params.target_mailbox_id.clone(),
                moved,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "move_to_mailbox", Some(target.clone()), &result);
        emit_tool_audit(
            "move_to_mailbox",
            &user,
            Some(&target),
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Add emails to a target mailbox (keeping existing memberships).
    #[tool(
        description = "Copy emails into a mailbox by adding it to their mailbox \
                       memberships, leaving existing memberships intact. Idempotent.",
        annotations(
            title = "Copy to mailbox",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn copy_to_mailbox(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MoveParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let target = params.target_mailbox_id.clone();
        let span = make_tool_span("copy_to_mailbox", &user, Some(&target));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let tgt = &params.target_mailbox_id;
            let patch = json!({ format!("mailboxIds/{tgt}"): true });
            let (copied, failed) = self
                .email_set_mailbox(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &patch,
                    Some(&params.target_mailbox_id),
                )
                .await?;
            structured_result(&CopyResult {
                email_ids: params.email_ids.clone(),
                target_mailbox_id: params.target_mailbox_id.clone(),
                copied,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "copy_to_mailbox", Some(target.clone()), &result);
        emit_tool_audit(
            "copy_to_mailbox",
            &user,
            Some(&target),
            started,
            None,
            &span,
            &result,
        );
        result
    }
}

impl JmapMcpService {
    /// Apply the same `Email/set` update `patch` to every id in `email_ids` in
    /// a single round-trip. See [`set_outcome`] for the result.
    pub(super) async fn email_set_update(
        &self,
        token: &str,
        account_id: &str,
        email_ids: &[String],
        patch: &Value,
    ) -> Result<(u32, BTreeMap<String, String>), ErrorData> {
        self.email_set_mailbox(token, account_id, email_ids, patch, None)
            .await
    }

    /// The same for a `patch` that names a mailbox: says when `mailbox_id`
    /// does not exist, which the server reports as an invalid property.
    async fn email_set_mailbox(
        &self,
        token: &str,
        account_id: &str,
        email_ids: &[String],
        patch: &Value,
        mailbox_id: Option<&str>,
    ) -> Result<(u32, BTreeMap<String, String>), ErrorData> {
        if email_ids.is_empty() {
            return Err(ErrorData::invalid_params(
                "email_ids: must not be empty",
                None,
            ));
        }
        let mut update = serde_json::Map::new();
        for id in email_ids {
            update.insert(id.clone(), patch.clone());
        }
        let resps = self
            .jmap
            .call(
                token,
                &[CAP_CORE, CAP_MAIL],
                std::iter::once((
                    "Email/set",
                    json!({ "accountId": account_id, "update": Value::Object(update) }),
                    "e",
                ))
                .chain(mailbox_id.map(|id| super::mailbox_check(account_id, id)))
                .collect(),
            )
            .await
            .map_err(map_jmap_err)?;
        super::refuse_unknown_mailbox(&resps)?;
        set_outcome(&resps, "updated", "notUpdated")
    }
}

/// The patch for one keyword, checked as RFC 8621 (section 4.1.1) has it.
fn keyword_patch(keyword: &str, value: &Value) -> Result<Value, ErrorData> {
    let allowed = |c: char| c.is_ascii_graphic() && !"(){]%*\"\\".contains(c);
    // One that another program stored can be removed in any form.
    let valid = value.is_null() || (keyword.len() <= 255 && keyword.chars().all(allowed));
    if keyword.is_empty() || !valid {
        return Err(ErrorData::invalid_params(
            format!(
                "nothing was changed: keyword {keyword:?} must be ASCII without spaces and \
                 without ( ) {{ ] % * \" \\, such as $flagged or follow-up"
            ),
            None,
        ));
    }
    // The name is part of a JSON pointer.
    let name = keyword.replace('~', "~0").replace('/', "~1");
    Ok(json!({ format!("keywords/{name}"): value }))
}

/// How many records an `Email/set` changed, and why it refused the others.
/// An error when it refused all of them.
pub(super) fn set_outcome(
    resps: &[(String, Value, String)],
    done: &str,
    refused: &str,
) -> Result<(u32, BTreeMap<String, String>), ErrorData> {
    let payload = resps
        .iter()
        .find(|(n, _, _)| n == "Email/set")
        .map_or(&Value::Null, |(_, p, _)| p);
    crate::jmap_client::log_set_failures("Email/set", payload);
    let count = match &payload[done] {
        Value::Object(ids) => ids.len(),
        // Stalwart names an id twice that was asked for twice.
        Value::Array(ids) => ids
            .iter()
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>()
            .len(),
        _ => 0,
    };
    let failed: BTreeMap<String, String> = payload[refused]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(id, error)| {
            let kind = error["type"].as_str().unwrap_or("unknown");
            let reason = error["description"]
                .as_str()
                .map_or_else(|| kind.to_owned(), |text| format!("{kind}: {text}"));
            (id.clone(), reason)
        })
        .collect();
    if count == 0 && !failed.is_empty() {
        return Err(ErrorData::invalid_params(
            format!("no email was changed: {}", json!(failed)),
            None,
        ));
    }
    Ok((u32::try_from(count).unwrap_or(u32::MAX), failed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_keyword_is_checked_and_escaped() {
        let patch = keyword_patch("a/b~c", &json!(true)).unwrap();
        assert_eq!(patch, json!({ "keywords/a~1b~0c": true }));
        assert!(keyword_patch("follow up", &Value::Null).is_ok());
        for wrong in ["", "follow up", "größe", "a*"] {
            assert!(keyword_patch(wrong, &json!(true)).is_err(), "{wrong}");
        }
    }

    #[test]
    fn refused_ids_are_named_and_a_full_refusal_is_an_error() {
        let resps = |payload| vec![("Email/set".to_owned(), payload, "e".to_owned())];
        let refused = json!({ "E2": { "type": "notFound" } });

        let (count, failed) = set_outcome(
            &resps(json!({ "updated": { "E1": null }, "notUpdated": refused })),
            "updated",
            "notUpdated",
        )
        .unwrap();
        assert_eq!((count, failed["E2"].as_str()), (1, "notFound"));

        let (count, failed) = set_outcome(
            &resps(json!({ "destroyed": ["E1", "E1"], "notDestroyed": refused })),
            "destroyed",
            "notDestroyed",
        )
        .unwrap();
        assert_eq!((count, failed["E2"].as_str()), (1, "notFound"));

        let error = set_outcome(
            &resps(json!({ "notUpdated": {
                "E1": { "type": "invalidProperties", "description": "no such mailbox" }
            } })),
            "updated",
            "notUpdated",
        )
        .unwrap_err();
        assert!(
            error.message.contains("invalidProperties: no such mailbox"),
            "{}",
            error.message
        );
    }
}
