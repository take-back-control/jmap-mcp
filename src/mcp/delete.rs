//! Destructive email tools: move-to-trash, permanent destroy, and emptying
//! the Trash / Spam folders. Every tool is a write: it rate-limits on the
//! Write category, spawns a fire-and-forget audit note, and emits a tool
//! audit record.

use std::collections::BTreeMap;

use super::*;

// ----- delete_email -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DeleteEmailParams {
    /// JMAP Email ids to move to the Trash mailbox.
    pub email_ids: Vec<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct DeleteEmailResult {
    pub email_ids: Vec<String>,
    pub moved_to_trash: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

// ----- permanently_delete_email -----

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct PermanentlyDeleteEmailParams {
    /// JMAP Email ids to destroy permanently (cannot be undone).
    pub email_ids: Vec<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct PermanentlyDeleteEmailResult {
    pub email_ids: Vec<String>,
    pub destroyed: u32,
    /// Ids the server refused, with its reason.
    pub failed: BTreeMap<String, String>,
}

// ----- empty_trash / empty_spam -----

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct EmptyMailboxResult {
    pub destroyed_count: u32,
    /// Emails that only left this mailbox because they are also in another one.
    pub kept_in_other_mailboxes: u32,
}

#[tool_router(router = delete_router, vis = "pub(crate)")]
impl JmapMcpService {
    /// Move one or more emails to the Trash mailbox.
    #[tool(
        description = "Move emails to the Trash mailbox by id. Reversible until the trash is \
                       emptied. Errors if the account has no Trash mailbox.",
        annotations(
            title = "Delete email (move to trash)",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn delete_email(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<DeleteEmailParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("delete_email", &user, None);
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
            let trash = Self::role_mailbox(&mailboxes, "trash")
                .ok_or_else(|| ErrorData::internal_error("no Trash mailbox found", None))?;

            let (moved_to_trash, failed) = self
                .email_set_update(
                    &token.header_value(),
                    &account_id,
                    &params.email_ids,
                    &json!({ "mailboxIds": { trash: true } }),
                )
                .await?;
            structured_result(&DeleteEmailResult {
                email_ids: params.email_ids.clone(),
                moved_to_trash,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "delete_email", None, &result);
        emit_tool_audit("delete_email", &user, None, started, None, &span, &result);
        result
    }

    /// Permanently destroy one or more emails (irreversible).
    #[tool(
        description = "Permanently delete emails by id. This is irreversible — the messages are \
                       destroyed outright, not moved to Trash.",
        annotations(
            title = "Permanently delete email",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn permanently_delete_email(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<PermanentlyDeleteEmailParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("permanently_delete_email", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            if params.email_ids.is_empty() {
                return Err(ErrorData::invalid_params(
                    "`email_ids` must not be empty",
                    None,
                ));
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;

            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_MAIL],
                    vec![(
                        "Email/set",
                        json!({ "accountId": account_id, "destroy": params.email_ids }),
                        "e",
                    )],
                )
                .await
                .map_err(map_jmap_err)?;

            let (destroyed, failed) =
                super::flags::set_outcome(&resps, "destroyed", "notDestroyed")?;
            structured_result(&PermanentlyDeleteEmailResult {
                email_ids: params.email_ids.clone(),
                destroyed,
                failed,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "permanently_delete_email", None, &result);
        emit_tool_audit(
            "permanently_delete_email",
            &user,
            None,
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Empty the Trash mailbox.
    #[tool(
        description = "Empty the Trash mailbox: permanently destroy every message that is in no other \
                       mailbox; the others only leave Trash. Irreversible. Errors if the account has no Trash mailbox.",
        annotations(
            title = "Empty trash",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn empty_trash(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("empty_trash", &user, None);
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
            let trash = Self::role_mailbox(&mailboxes, "trash")
                .ok_or_else(|| ErrorData::internal_error("no Trash mailbox found", None))?;
            let emptied = self
                .empty_mailbox(&token.header_value(), &account_id, &trash)
                .await?;
            structured_result(&emptied)
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "empty_trash", None, &result);
        emit_tool_audit("empty_trash", &user, None, started, None, &span, &result);
        result
    }

    /// Empty the Spam (junk) mailbox.
    #[tool(
        description = "Empty the Spam mailbox: permanently destroy every message that is in no other \
                       mailbox; the others only leave Spam. Irreversible. Errors if the account has no Spam mailbox.",
        annotations(
            title = "Empty spam",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn empty_spam(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("empty_spam", &user, None);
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
                .ok_or_else(|| ErrorData::internal_error("no Spam mailbox found", None))?;
            let emptied = self
                .empty_mailbox(&token.header_value(), &account_id, &junk)
                .await?;
            structured_result(&emptied)
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "empty_spam", None, &result);
        emit_tool_audit("empty_spam", &user, None, started, None, &span, &result);
        result
    }
}

impl JmapMcpService {
    /// Take every email out of `mailbox_id` in bounded batches, destroying those
    /// that are in no other mailbox. Returns only after a follow-up query
    /// confirms the mailbox is empty.
    async fn empty_mailbox(
        &self,
        token: &str,
        account_id: &str,
        mailbox_id: &str,
    ) -> Result<EmptyMailboxResult, ErrorData> {
        let mut total = EmptyMailboxResult {
            destroyed_count: 0,
            kept_in_other_mailboxes: 0,
        };
        match self
            .empty_in_batches(token, account_id, mailbox_id, &mut total)
            .await
        {
            Ok(()) => Ok(total),
            Err(mut e) => {
                if total.destroyed_count + total.kept_in_other_mailboxes > 0 {
                    e.message = format!(
                        "{}. Before this error, {} emails were permanently destroyed and {} were \
                         only removed from this mailbox",
                        e.message, total.destroyed_count, total.kept_in_other_mailboxes
                    )
                    .into();
                    e.data = serde_json::to_value(&total).ok();
                }
                Err(e)
            }
        }
    }

    /// The batches of [`Self::empty_mailbox`]. `total` is right on an error too.
    async fn empty_in_batches(
        &self,
        token: &str,
        account_id: &str,
        mailbox_id: &str,
        total: &mut EmptyMailboxResult,
    ) -> Result<(), ErrorData> {
        loop {
            let resps = self
                .jmap
                .call(
                    token,
                    &[CAP_CORE, CAP_MAIL],
                    vec![
                        (
                            "Email/query",
                            json!({
                                "accountId": account_id,
                                "filter": { "inMailbox": mailbox_id },
                                // Above maxObjectsInSet (500 in Stalwart) the
                                // server refuses the whole Email/set.
                                "limit": 500
                            }),
                            "q",
                        ),
                        (
                            "Email/get",
                            json!({
                                "accountId": account_id,
                                "#ids": {
                                    "resultOf": "q",
                                    "name": "Email/query",
                                    "path": "/ids"
                                },
                                "properties": ["mailboxIds"]
                            }),
                            "g",
                        ),
                    ],
                )
                .await
                .map_err(map_jmap_err)?;
            let queried = payload(&resps, "Email/query")["ids"]
                .as_array()
                .map_or(0, Vec::len);
            if queried == 0 {
                return Ok(());
            }
            let mut destroy = Vec::new();
            let mut update = serde_json::Map::new();
            for email in payload(&resps, "Email/get")["list"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let (Some(id), Some(mailboxes)) =
                    (email["id"].as_str(), email["mailboxIds"].as_object())
                else {
                    continue;
                };
                if mailboxes.keys().any(|other| other != mailbox_id) {
                    let patch = json!({ format!("mailboxIds/{mailbox_id}"): null });
                    update.insert(id.to_owned(), patch);
                } else {
                    destroy.push(id);
                }
            }

            let resps = self
                .jmap
                .call(
                    token,
                    &[CAP_CORE, CAP_MAIL],
                    vec![(
                        "Email/set",
                        json!({ "accountId": account_id, "destroy": destroy, "update": update }),
                        "e",
                    )],
                )
                .await
                .map_err(map_jmap_err)?;
            let outcome = payload(&resps, "Email/set");
            let destroyed = outcome["destroyed"].as_array().map_or(0, Vec::len);
            let kept = outcome["updated"]
                .as_object()
                .map_or(0, serde_json::Map::len);
            total.destroyed_count += u32::try_from(destroyed).unwrap_or(u32::MAX);
            total.kept_in_other_mailboxes += u32::try_from(kept).unwrap_or(u32::MAX);
            if destroyed + kept != queried {
                return Err(ErrorData::internal_error(
                    format!(
                        "mailbox emptying stopped after a partial batch: queried {queried}, \
                         destroyed {destroyed}, kept in other mailboxes {kept}"
                    ),
                    None,
                ));
            }
        }
    }
}

fn payload<'a>(resps: &'a [(String, Value, String)], method: &str) -> &'a Value {
    resps
        .iter()
        .find(|(name, _, _)| name == method)
        .map_or(&Value::Null, |(_, payload, _)| payload)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tests::{answer, call_tool, harness_config, mock_jmap};
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::body_string_contains};

    /// A Trash that holds two emails for `batches` queries, one of them also
    /// in the Archive.
    async fn trash_server(batches: u64, set_result: Value) -> MockServer {
        let ok = |responses: Value| {
            ResponseTemplate::new(200).set_body_json(json!({ "methodResponses": responses }))
        };
        let server = mock_jmap(None).await;
        let trash = json!([["Mailbox/get", { "list": [ { "id": "t", "role": "trash" } ] }, "m"]]);
        answer(&server, "Mailbox/get", ok(trash)).await;
        Mock::given(body_string_contains("\"Email/query\""))
            .respond_with(ok(json!([
                ["Email/query", { "ids": ["E1", "E2"] }, "q"],
                ["Email/get", { "list": [
                    { "id": "E1", "mailboxIds": { "t": true } },
                    { "id": "E2", "mailboxIds": { "t": true, "archive": true } }
                ] }, "g"]
            ])))
            .up_to_n_times(batches)
            .with_priority(1)
            .mount(&server)
            .await;
        let empty =
            json!([["Email/query", { "ids": [] }, "q"], ["Email/get", { "list": [] }, "g"]]);
        Mock::given(body_string_contains("\"Email/query\""))
            .respond_with(ok(empty))
            .with_priority(2)
            .mount(&server)
            .await;
        answer(
            &server,
            "Email/set",
            ok(json!([["Email/set", set_result, "e"]])),
        )
        .await;
        server
    }

    #[tokio::test]
    async fn empty_trash_keeps_emails_that_are_also_in_another_mailbox() {
        let server =
            trash_server(2, json!({ "destroyed": ["E1"], "updated": { "E2": null } })).await;
        let out = call_tool(harness_config(&server.uri()), "empty_trash", json!({})).await;
        assert_eq!(
            out["result"]["structuredContent"],
            json!({ "destroyed_count": 2, "kept_in_other_mailboxes": 2 }),
            "{out}"
        );

        let requests = server.received_requests().await.unwrap();
        let sent =
            |from_end: usize| -> Value { requests[requests.len() - from_end].body_json().unwrap() };
        assert_eq!(sent(1)["methodCalls"][0][1]["limit"], 500);
        let batch = &sent(2)["methodCalls"][0][1];
        assert_eq!(batch["destroy"], json!(["E1"]));
        assert_eq!(batch["update"], json!({ "E2": { "mailboxIds/t": null } }));
    }

    #[tokio::test]
    async fn empty_trash_refuses_to_claim_success_after_a_partial_batch() {
        let server = trash_server(1, json!({ "destroyed": ["E1"] })).await;
        let out = call_tool(harness_config(&server.uri()), "empty_trash", json!({})).await;
        assert!(out.to_string().contains("partial batch"), "{out}");
        assert_eq!(out["error"]["data"]["destroyed_count"], 1, "{out}");
    }

    #[tokio::test]
    async fn empty_trash_reports_what_is_gone_when_a_later_batch_fails() {
        let server =
            trash_server(2, json!({ "destroyed": ["E1"], "updated": { "E2": null } })).await;
        // The third query, after two complete batches.
        Mock::given(body_string_contains("\"Email/query\""))
            .respond_with(ResponseTemplate::new(503))
            .with_priority(1)
            .mount(&server)
            .await;
        let out = call_tool(harness_config(&server.uri()), "empty_trash", json!({})).await;
        assert_eq!(
            out["error"]["data"],
            json!({ "destroyed_count": 2, "kept_in_other_mailboxes": 2 }),
            "{out}"
        );
        let message = out["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("503") && message.contains("2 emails were permanently"),
            "{out}"
        );
    }
}
