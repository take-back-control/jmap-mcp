//! Compose-group tools: send with attachments, reply, forward, save/update
//! drafts. Writes are not idempotent; draft replacement moves the old copy to
//! Trash. Submission tools mirror the
//! `send_email` pattern from the parent module: resolve Drafts/Sent via
//! `all_mailboxes` + `role_mailbox`, resolve the sending identity, create a
//! draft with `Email/set`, then submit with `EmailSubmission/set` chaining the
//! `emailId` back-reference `#draft` and an `onSuccessUpdateEmail` patch that
//! moves the copy into Sent.

use super::*;

use base64::Engine as _;

mod drafts;

// ----- parameter + result types -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct AttachmentInput {
    /// File name to present to the recipient (e.g. `invoice.pdf`).
    pub filename: String,
    /// MIME type of the attachment (e.g. `application/pdf`).
    pub mime_type: String,
    /// Attachment bytes, standard base64-encoded.
    pub body_base64: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SendWithAttachmentsParams {
    /// From address (must be one of the caller's identities).
    pub from: String,
    /// Recipient email addresses.
    pub to: Vec<String>,
    /// Optional CC recipients.
    #[serde(default)]
    pub cc: Vec<String>,
    /// Email subject line.
    pub subject: String,
    /// Plain-text body.
    pub body_text: String,
    /// Files to attach. Each is base64-decoded and uploaded as a JMAP blob.
    pub attachments: Vec<AttachmentInput>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct SendWithAttachmentsResult {
    pub email_id: String,
    pub submission_id: String,
    pub attachment_ids: Vec<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReplyEmailParams {
    /// JMAP Email id of the message being replied to.
    pub email_id: String,
    /// Reply to all original recipients (To + CC), not just the sender.
    pub reply_to_all: bool,
    /// Plain-text reply body.
    pub body: String,
    /// From address to send as. Must be one of the caller's identities.
    /// Omit only when the correct identity is unambiguous: the address the
    /// original message was actually addressed to, otherwise the signed-in
    /// user's own address. If neither applies the call fails and asks for an
    /// explicit value rather than guessing.
    #[serde(default)]
    pub from: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct ReplyEmailResult {
    pub reply_email_id: String,
    pub submission_id: String,
    pub in_reply_to: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ForwardEmailParams {
    /// JMAP Email id of the message being forwarded.
    pub email_id: String,
    /// Recipient email addresses for the forward.
    pub to: Vec<String>,
    /// Optional note to prepend above the quoted original.
    #[serde(default)]
    pub message: Option<String>,
    /// From address to send as. Must be one of the caller's identities.
    /// Omit only to send as the signed-in user's own address; the call fails
    /// asking for an explicit value rather than guessing.
    #[serde(default)]
    pub from: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct ForwardEmailResult {
    pub forward_email_id: String,
    pub submission_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveDraftParams {
    /// Bare From email address owned by the caller; no whitespace or display-name form.
    pub from: String,
    /// Bare recipient email addresses; no display names or groups.
    pub to: Vec<String>,
    /// Single-line subject without controls; leading spaces are stripped.
    pub subject: String,
    /// Plain-text body up to 512 KiB after CRLF-to-LF normalization; LF/tab are the only controls accepted.
    pub body: String,
    /// Optional single reply Message-ID; surrounding angle brackets are removed.
    #[serde(default)]
    pub in_reply_to: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct SaveDraftResult {
    pub email_id: String,
    /// Account-wide Email state at verified readback.
    pub state: String,
    /// Revision of this draft, including its immutable content and mailbox/keyword state.
    pub revision: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDraftParams {
    /// JMAP Email id of the owned draft to replace.
    pub email_id: String,
    /// Exact account Email state returned by `save_draft` or `get_draft_version`.
    pub expected_state: String,
    /// Exact draft revision retained from its last accepted generation. Never adopt human edits automatically.
    pub expected_revision: String,
    /// New bare From email address owned by the caller; no whitespace or display-name form.
    #[serde(default)]
    pub from: Option<String>,
    /// New bare recipient email addresses (replaces the list); no display names or groups.
    #[serde(default)]
    pub to: Option<Vec<String>>,
    /// New single-line subject without controls; leading spaces are stripped.
    #[serde(default)]
    pub subject: Option<String>,
    /// New plain-text body up to 512 KiB after CRLF-to-LF normalization; LF/tab are the only controls accepted.
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct UpdateDraftResult {
    /// The replacement has a NEW Email id: JMAP content is immutable.
    pub email_id: String,
    /// Original retained in Trash; never permanently deleted by this tool.
    pub previous_email_id: String,
    pub state: String,
    pub revision: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DraftVersionParams {
    pub email_id: String,
}

#[tool_router(router = compose_router, vis = "pub(crate)")]
impl JmapMcpService {
    /// Send a plain-text email with one or more attachments.
    #[tool(
        description = "Send a plain-text email with attachments. Each attachment is base64-decoded, \
                       uploaded as a blob, attached to a draft, submitted, and the copy moved to Sent.",
        annotations(
            title = "Send email with attachments",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn send_email_with_attachments(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SendWithAttachmentsParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("send_email_with_attachments", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            if params.to.is_empty() {
                return Err(ErrorData::invalid_params("`to` must not be empty", None));
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self.jmap.account_id(&token.header_value()).await.map_err(map_jmap_err)?;
            let mailboxes = self.all_mailboxes(&token.header_value(), &account_id).await?;
            let drafts = Self::role_mailbox(&mailboxes, "drafts")
                .ok_or_else(|| ErrorData::internal_error("no Drafts mailbox found", None))?;
            let sent = Self::role_mailbox(&mailboxes, "sent");
            let session_email = identity_from_ctx(&ctx).and_then(|i| i.email);
            let from = self
                .resolve_submission_identity(
                    &token.header_value(),
                    &account_id,
                    Some(&params.from),
                    &[],
                    session_email.as_deref(),
                )
                .await?;

            // Decode + upload each attachment, collecting blob ids.
            let mut attachment_ids = Vec::with_capacity(params.attachments.len());
            let mut attachment_objs = Vec::with_capacity(params.attachments.len());
            for att in &params.attachments {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(att.body_base64.as_bytes())
                    .map_err(|e| {
                        ErrorData::invalid_params(
                            format!("attachment {}: invalid base64: {e}", att.filename),
                            None,
                        )
                    })?;
                let blob = self
                    .jmap
                    .upload_blob(&token.header_value(), bytes, &att.mime_type)
                    .await
                    .map_err(map_jmap_err)?;
                attachment_objs.push(json!({
                    "blobId": blob.blob_id,
                    "name": att.filename,
                    "type": att.mime_type,
                    "disposition": "attachment"
                }));
                attachment_ids.push(blob.blob_id);
            }

            let to_addrs: Vec<Value> = params.to.iter().map(|e| json!({ "email": e })).collect();
            let cc_addrs: Vec<Value> = params.cc.iter().map(|e| json!({ "email": e })).collect();

            let mut email_obj = json!({
                "mailboxIds": { drafts.clone(): true },
                "keywords": { "$draft": true, "$seen": true },
                "from": [ from.header() ],
                "to": to_addrs,
                "subject": params.subject,
                "bodyValues": { "b": { "value": params.body_text, "isTruncated": false } },
                "textBody": [ { "partId": "b", "type": "text/plain" } ],
                "attachments": attachment_objs
            });
            if !cc_addrs.is_empty() {
                email_obj["cc"] = Value::Array(cc_addrs);
            }

            let mut patch = json!({ "keywords/$draft": null, "keywords/$seen": true });
            if let Some(sent_id) = &sent {
                patch[format!("mailboxIds/{sent_id}")] = Value::Bool(true);
                patch[format!("mailboxIds/{drafts}")] = Value::Null;
            }

            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
                    vec![
                        (
                            "Email/set",
                            json!({ "accountId": account_id, "create": { "draft": email_obj } }),
                            "e",
                        ),
                        (
                            "EmailSubmission/set",
                            json!({
                                "accountId": account_id,
                                "create": { "sub": { "identityId": from.identity_id, "emailId": "#draft" } },
                                "onSuccessUpdateEmail": { "#sub": patch }
                            }),
                            "s",
                        ),
                    ],
                )
                .await
                .map_err(map_jmap_err)?;

            let email_id = created_id(&resps, "Email/set", "draft")
                .ok_or_else(|| email_set_failure(&resps))?;
            let submission_id = created_id(&resps, "EmailSubmission/set", "sub")
                .ok_or_else(|| submission_failure(&resps))?;

            structured_result(&SendWithAttachmentsResult {
                email_id,
                submission_id,
                attachment_ids,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "send_email_with_attachments", None, &result);
        emit_tool_audit(
            "send_email_with_attachments",
            &user,
            None,
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Reply to an email, auto-populating recipients, subject, and threading.
    #[tool(
        description = "Reply to an email by id. Auto-fills To (the original sender, plus all \
                       recipients when reply_to_all), subject (`Re: ...`), and threading headers, \
                       then sends and files the copy in Sent.",
        annotations(
            title = "Reply to email",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn reply_email(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ReplyEmailParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let session_email = identity_from_ctx(&ctx).and_then(|i| i.email);
        let user = session_email.clone().unwrap_or_default();
        let eid = params.email_id.clone();
        let span = make_tool_span("reply_email", &user, Some(&eid));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self.jmap.account_id(&token.header_value()).await.map_err(map_jmap_err)?;
            let mailboxes = self.all_mailboxes(&token.header_value(), &account_id).await?;
            let drafts = Self::role_mailbox(&mailboxes, "drafts")
                .ok_or_else(|| ErrorData::internal_error("no Drafts mailbox found", None))?;
            let sent = Self::role_mailbox(&mailboxes, "sent");

            // Fetch the parent's envelope + threading headers.
            let parent = self
                .get_email(
                    &token.header_value(),
                    &account_id,
                    &params.email_id,
                    &["from", "to", "cc", "subject", "messageId", "references"],
                )
                .await?;

            // Recipients: original sender, plus original to+cc when reply_to_all.
            let mut to_objs = raw_addr_objs(&parent, "from");
            if params.reply_to_all {
                to_objs.extend(raw_addr_objs(&parent, "to"));
                to_objs.extend(raw_addr_objs(&parent, "cc"));
            }
            if to_objs.is_empty() {
                return Err(ErrorData::invalid_params(
                    "parent email has no resolvable reply recipient",
                    None,
                ));
            }

            // From-address: explicit `from` wins; else the identity this
            // message was actually addressed to; else the signed-in user.
            // Never the account's first identity — that is the shared
            // `team@` role address here.
            // Prefer an explicit `from`; else the address this message was
            // actually delivered to; else the signed-in user. Aliases are
            // accepted; shared role addresses are refused.
            let addressed_to = parent_addressed_identities(&parent);
            let from = self
                .resolve_submission_identity(
                    &token.header_value(),
                    &account_id,
                    params.from.as_deref(),
                    &addressed_to,
                    session_email.as_deref(),
                )
                .await?;

            let parent_subject = str_field(&parent, "subject").unwrap_or_default();
            let subject = if parent_subject.to_ascii_lowercase().starts_with("re:") {
                parent_subject
            } else {
                format!("Re: {parent_subject}")
            };

            let parent_message_id = parent
                .get("messageId")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);

            let mut email_obj = json!({
                "mailboxIds": { drafts.clone(): true },
                "keywords": { "$draft": true, "$seen": true },
                "from": [ from.header() ],
                "to": to_objs,
                "subject": subject,
                "bodyValues": { "b": { "value": params.body, "isTruncated": false } },
                "textBody": [ { "partId": "b", "type": "text/plain" } ]
            });
            if let Some(mid) = &parent_message_id {
                email_obj["inReplyTo"] = json!([mid]);
                // references = parent references + parent messageId.
                let mut references: Vec<Value> = parent
                    .get("references")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                references.push(Value::String(mid.clone()));
                email_obj["references"] = Value::Array(references);
            }

            let mut patch = json!({ "keywords/$draft": null, "keywords/$seen": true });
            if let Some(sent_id) = &sent {
                patch[format!("mailboxIds/{sent_id}")] = Value::Bool(true);
                patch[format!("mailboxIds/{drafts}")] = Value::Null;
            }

            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
                    vec![
                        (
                            "Email/set",
                            json!({ "accountId": account_id, "create": { "draft": email_obj } }),
                            "e",
                        ),
                        (
                            "EmailSubmission/set",
                            json!({
                                "accountId": account_id,
                                "create": { "sub": { "identityId": from.identity_id, "emailId": "#draft" } },
                                "onSuccessUpdateEmail": { "#sub": patch }
                            }),
                            "s",
                        ),
                    ],
                )
                .await
                .map_err(map_jmap_err)?;

            let reply_email_id = created_id(&resps, "Email/set", "draft")
                .ok_or_else(|| email_set_failure(&resps))?;
            let submission_id = created_id(&resps, "EmailSubmission/set", "sub")
                .ok_or_else(|| submission_failure(&resps))?;

            structured_result(&ReplyEmailResult {
                reply_email_id,
                submission_id,
                in_reply_to: parent_message_id,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "reply_email", Some(eid.clone()), &result);
        emit_tool_audit(
            "reply_email",
            &user,
            Some(&eid),
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Forward an email, quoting the original plain-text body.
    #[tool(
        description = "Forward an email by id to new recipients. Prepends an optional note above \
                       the quoted original plain-text body, sends, and files the copy in Sent.",
        annotations(
            title = "Forward email",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn forward_email(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ForwardEmailParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let session_email = identity_from_ctx(&ctx).and_then(|i| i.email);
        let user = session_email.clone().unwrap_or_default();
        let eid = params.email_id.clone();
        let span = make_tool_span("forward_email", &user, Some(&eid));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            if params.to.is_empty() {
                return Err(ErrorData::invalid_params("`to` must not be empty", None));
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self.jmap.account_id(&token.header_value()).await.map_err(map_jmap_err)?;
            let mailboxes = self.all_mailboxes(&token.header_value(), &account_id).await?;
            let drafts = Self::role_mailbox(&mailboxes, "drafts")
                .ok_or_else(|| ErrorData::internal_error("no Drafts mailbox found", None))?;
            let sent = Self::role_mailbox(&mailboxes, "sent");

            // Fetch the parent (envelope + text body for the quote).
            let parent = self
                .get_email(
                    &token.header_value(),
                    &account_id,
                    &params.email_id,
                    &["from", "to", "subject", "textBody", "bodyValues"],
                )
                .await?;

            // From-address: explicit `from`, else the signed-in user. Never
            // the account's first identity (a shared `team@` role address).
            let from = self
                .resolve_submission_identity(
                    &token.header_value(),
                    &account_id,
                    params.from.as_deref(),
                    &[],
                    session_email.as_deref(),
                )
                .await?;

            let parent_subject = str_field(&parent, "subject").unwrap_or_default();
            let subject = if parent_subject.to_ascii_lowercase().starts_with("fwd:") {
                parent_subject.clone()
            } else {
                format!("Fwd: {parent_subject}")
            };

            let original_body = extract_text_body(&parent);
            let mut body = String::new();
            if let Some(note) = &params.message
                && !note.is_empty()
            {
                body.push_str(note);
                body.push_str("\n\n");
            }
            body.push_str("---------- Forwarded message ----------\n");
            let orig_from = addrs(&parent, "from").join(", ");
            let orig_to = addrs(&parent, "to").join(", ");
            {
                use std::fmt::Write as _;
                let _ = writeln!(body, "From: {orig_from}");
                let _ = writeln!(body, "To: {orig_to}");
                let _ = writeln!(body, "Subject: {parent_subject}\n");
            }
            body.push_str(&original_body);

            let to_addrs: Vec<Value> = params.to.iter().map(|e| json!({ "email": e })).collect();

            let email_obj = json!({
                "mailboxIds": { drafts.clone(): true },
                "keywords": { "$draft": true, "$seen": true },
                "from": [ from.header() ],
                "to": to_addrs,
                "subject": subject,
                "bodyValues": { "b": { "value": body, "isTruncated": false } },
                "textBody": [ { "partId": "b", "type": "text/plain" } ]
            });

            let mut patch = json!({ "keywords/$draft": null, "keywords/$seen": true });
            if let Some(sent_id) = &sent {
                patch[format!("mailboxIds/{sent_id}")] = Value::Bool(true);
                patch[format!("mailboxIds/{drafts}")] = Value::Null;
            }

            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_MAIL, CAP_SUBMISSION],
                    vec![
                        (
                            "Email/set",
                            json!({ "accountId": account_id, "create": { "draft": email_obj } }),
                            "e",
                        ),
                        (
                            "EmailSubmission/set",
                            json!({
                                "accountId": account_id,
                                "create": { "sub": { "identityId": from.identity_id, "emailId": "#draft" } },
                                "onSuccessUpdateEmail": { "#sub": patch }
                            }),
                            "s",
                        ),
                    ],
                )
                .await
                .map_err(map_jmap_err)?;

            let forward_email_id = created_id(&resps, "Email/set", "draft")
                .ok_or_else(|| email_set_failure(&resps))?;
            let submission_id = created_id(&resps, "EmailSubmission/set", "sub")
                .ok_or_else(|| submission_failure(&resps))?;

            structured_result(&ForwardEmailResult {
                forward_email_id,
                submission_id,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "forward_email", Some(eid.clone()), &result);
        emit_tool_audit(
            "forward_email",
            &user,
            Some(&eid),
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Save a plain-text email as a draft (no submission).
    #[tool(
        description = "Save a plain-text draft with bare addresses; never send. Returns verified email_id, state and revision. CRLF body lines normalize to LF. A partial/unknown outcome carries retry_safe:false: record any known draft ID and reconcile manually, never blindly create another.",
        annotations(
            title = "Save draft",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn save_draft(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SaveDraftParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("save_draft", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let session_email = identity_from_ctx(&ctx).and_then(|i| i.email);
            drafts::save(
                self,
                &token.header_value(),
                params,
                session_email.as_deref(),
            )
            .await
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "save_draft", None, &result);
        emit_tool_audit("save_draft", &user, None, started, None, &span, &result);
        result
    }

    /// Replace selected fields of an owned draft and retain the original in Trash.
    #[tool(
        description = "Replace an owned plain-text draft using required expected_state and expected_revision. \
                       Refuses stale, sent, moved, HTML, attachment or unsupported-header drafts. \
                       Returns a NEW email_id; after verified readback, retains the old draft in Trash. \
                       Never sends. retry_safe:false permanently consumes that generation: record any replacement_email_id, \
                       reconcile manually, and never refresh its state to retry. \
                       Ownership does not prove an agent authored the draft. Serialize all updates per draft generation.",
        annotations(
            title = "Update draft",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false
        )
    )]
    async fn update_draft(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<UpdateDraftParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let eid = params.email_id.clone();
        let span = make_tool_span("update_draft", &user, Some(&eid));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let session_email = identity_from_ctx(&ctx).and_then(|i| i.email);
            drafts::replace(
                self,
                &token.header_value(),
                params,
                session_email.as_deref(),
            )
            .await
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "update_draft", Some(eid.clone()), &result);
        emit_tool_audit(
            "update_draft",
            &user,
            Some(&eid),
            started,
            None,
            &span,
            &result,
        );
        result
    }
    #[tool(
        description = "Read an owned draft's account state and content/metadata revision without returning its body. \
                       This permits any owned draft, not only agent-authored drafts. Automation must retain \
                       its own created IDs and generation revision; a changed revision requires human review. \
                       Never use refreshed state to retry a generation consumed by retry_safe:false.",
        annotations(
            title = "Get draft version",
            read_only_hint = true,
            idempotent_hint = true
        )
    )]
    async fn get_draft_version(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<DraftVersionParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let eid = params.email_id.clone();
        let span = make_tool_span("get_draft_version", &user, Some(&eid));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let session_email = identity_from_ctx(&ctx).and_then(|i| i.email);
            drafts::version(
                self,
                &token.header_value(),
                &params.email_id,
                session_email.as_deref(),
            )
            .await
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "get_draft_version",
            &user,
            Some(&eid),
            started,
            None,
            &span,
            &result,
        );
        result
    }
}

impl JmapMcpService {
    /// Fetch a single email by id with the requested properties.
    async fn get_email(
        &self,
        token: &str,
        account_id: &str,
        email_id: &str,
        properties: &[&str],
    ) -> Result<Value, ErrorData> {
        let resps = self
            .jmap
            .call(
                token,
                &[CAP_CORE, CAP_MAIL],
                vec![(
                    "Email/get",
                    json!({
                        "accountId": account_id,
                        "ids": [email_id],
                        "properties": properties,
                        "fetchTextBodyValues": true,
                        "maxBodyValueBytes": super::MAX_BODY_VALUE_BYTES
                    }),
                    "g",
                )],
            )
            .await
            .map_err(map_jmap_err)?;
        resps
            .into_iter()
            .find(|(n, _, _)| n == "Email/get")
            .and_then(|(_, p, _)| {
                p.get("list")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first().cloned())
            })
            .ok_or_else(|| ErrorData::invalid_params("email_id: not found", None))
    }
}

// ----- module-level helpers -----

/// Pull the created object's id out of a `Foo/set` response by creation key.
fn created_id(resps: &[(String, Value, String)], method: &str, key: &str) -> Option<String> {
    resps
        .iter()
        .find(|(n, _, _)| n == method)
        .and_then(|(_, p, _)| {
            p.get("created")
                .and_then(|c| c.get(key))
                .and_then(|o| o.get("id"))
                .and_then(Value::as_str)
        })
        .map(ToOwned::to_owned)
}

/// Extract a JMAP address list (`[{name,email}]`) as raw `{name,email}`
/// objects suitable for re-use in an outgoing email.
fn raw_addr_objs(email: &Value, field: &str) -> Vec<Value> {
    email
        .get(field)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    let addr = p.get("email").and_then(Value::as_str)?;
                    let mut obj = json!({ "email": addr });
                    if let Some(name) = p
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        obj["name"] = Value::String(name.to_owned());
                    }
                    Some(obj)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Addresses the parent message was **delivered to** (To, then CC).
///
/// These are the candidates for "reply from the address they wrote to", so a
/// message sent to a personal address is answered from that address rather
/// than from some other identity on the same account. `from` is deliberately
/// excluded: that is the other party, and matching against it would only fire
/// on self-addressed mail.
///
/// Order matters — To before CC — because `resolve_send_identity` takes the
/// first match, and a direct addressee is a better From than a CC.
fn parent_addressed_identities(parent: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for f in ["to", "cc"] {
        if let Some(arr) = parent.get(f).and_then(Value::as_array) {
            for p in arr {
                if let Some(addr) = p.get("email").and_then(Value::as_str) {
                    out.push(addr.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn created_id_extracts() {
        let resps = vec![(
            "Email/set".to_owned(),
            json!({ "created": { "draft": { "id": "E99" } } }),
            "e".to_owned(),
        )];
        assert_eq!(
            created_id(&resps, "Email/set", "draft"),
            Some("E99".to_owned())
        );
        assert_eq!(created_id(&resps, "Email/set", "other"), None);
    }

    #[test]
    fn raw_addr_objs_keeps_name() {
        let e = json!({ "from": [ { "name": "Alice", "email": "a@x.test" }, { "email": "b@x.test" } ] });
        let objs = raw_addr_objs(&e, "from");
        assert_eq!(objs[0], json!({ "email": "a@x.test", "name": "Alice" }));
        assert_eq!(objs[1], json!({ "email": "b@x.test" }));
    }

    /// A To addressee beats a CC addressee.
    #[test]
    fn addressed_identities_put_to_before_cc() {
        let parent = json!({
            "to": [ { "email": "To@x.test" } ],
            "cc": [ { "email": "cc@x.test" } ],
            "from": [ { "email": "sender@x.test" } ]
        });
        // Lower-cased, To first, and the parent's `from` is excluded.
        assert_eq!(
            parent_addressed_identities(&parent),
            vec!["to@x.test".to_owned(), "cc@x.test".to_owned()]
        );
    }
}
