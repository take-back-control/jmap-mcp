//! Spam classification tools: move emails into the Junk mailbox or back out to
//! the Inbox. Both are non-destructive `Email/set` updates that replace the
//! `mailboxIds` membership of a batch of email ids in a single round-trip.

use std::collections::BTreeMap;

use super::*;

// ----- mark_as_spam -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct MarkAsSpamParams {
    /// JMAP Email ids to move into the Junk mailbox.
    pub email_ids: Vec<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct MarkAsSpamResult {
    pub email_ids: Vec<String>,
    pub moved_to_spam: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

// ----- mark_as_not_spam -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct MarkAsNotSpamParams {
    /// JMAP Email ids to move back into the Inbox.
    pub email_ids: Vec<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct MarkAsNotSpamResult {
    pub email_ids: Vec<String>,
    pub moved_from_spam: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

#[tool_router(router = spam_router, vis = "pub(crate)")]
impl JmapMcpService {
    /// Move emails into the Junk (spam) mailbox, replacing all memberships.
    #[tool(
        description = "Mark emails as spam by moving them into the Junk mailbox, \
                       replacing all existing mailbox memberships.",
        annotations(
            title = "Mark as spam",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn mark_as_spam(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MarkAsSpamParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("mark_as_spam", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let mailboxes = self
                .all_mailboxes(&token.header_value(), &account_id)
                .await?;
            let junk = Self::role_mailbox(&mailboxes, "junk")
                .ok_or_else(|| ErrorData::invalid_params("no Junk mailbox found", None))?;
            let patch = json!({ "mailboxIds": { junk: true } });
            let (moved_to_spam, failed) = self
                .email_set_update(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &patch,
                )
                .await?;
            structured_result(&MarkAsSpamResult {
                email_ids: params.email_ids.clone(),
                moved_to_spam,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "mark_as_spam", None, &result);
        emit_tool_audit("mark_as_spam", &user, None, started, None, &span, &result);
        result
    }

    /// Move emails out of Junk and back into the Inbox, replacing memberships.
    #[tool(
        description = "Mark emails as not spam by moving them back into the Inbox, \
                       replacing all existing mailbox memberships.",
        annotations(
            title = "Mark as not spam",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn mark_as_not_spam(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<MarkAsNotSpamParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("mark_as_not_spam", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let mailboxes = self
                .all_mailboxes(&token.header_value(), &account_id)
                .await?;
            let inbox = Self::role_mailbox(&mailboxes, "inbox")
                .ok_or_else(|| ErrorData::invalid_params("no Inbox mailbox found", None))?;
            let patch = json!({ "mailboxIds": { inbox: true } });
            let (moved_from_spam, failed) = self
                .email_set_update(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &patch,
                )
                .await?;
            structured_result(&MarkAsNotSpamResult {
                email_ids: params.email_ids.clone(),
                moved_from_spam,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "mark_as_not_spam", None, &result);
        emit_tool_audit(
            "mark_as_not_spam",
            &user,
            None,
            started,
            None,
            &span,
            &result,
        );
        result
    }
}
