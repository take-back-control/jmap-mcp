//! Sending identities, vacation response, account info and the audit mailbox.

use super::*;

/// JMAP vacation-response capability URN (RFC 8621 §8).
const CAP_VACATION: &str = "urn:ietf:params:jmap:vacationresponse";

fn vacation_capability_unsupported(error: &JmapError) -> bool {
    matches!(
        error,
        JmapError::Method { error_type, .. }
            if error_type == "unknownMethod" || error_type == "unknownCapability"
    )
}

/// The update is a patch. Turned on, it names every field, so that nothing of an
/// earlier auto-reply stays; turned off, only what the call names.
fn vacation_patch(asked: &VacationSetting) -> Value {
    if asked.enabled {
        return json!({
            "isEnabled": true,
            "subject": null,
            "textBody": asked.message,
            "htmlBody": null,
            "fromDate": asked.from_date,
            "toDate": asked.to_date,
        });
    }
    let mut patch = json!({ "isEnabled": false });
    for (key, value) in [
        ("textBody", &asked.message),
        ("fromDate", &asked.from_date),
        ("toDate", &asked.to_date),
    ] {
        if let Some(value) = value {
            patch[key] = json!(value);
        }
    }
    if asked.message.is_some() {
        // The formatted text would still be the old one.
        patch["htmlBody"] = Value::Null;
    }
    patch
}

fn vacation_result(
    mut now: VacationSetting,
    before: Option<VacationSetting>,
) -> SetVacationResponseResult {
    if !now.enabled
        && let Some(before) = &before
    {
        if now.message.is_none() {
            now.message.clone_from(&before.message);
            now.html_body.clone_from(&before.html_body);
        }
        now.subject.clone_from(&before.subject);
        now.from_date = now.from_date.or_else(|| before.from_date.clone());
        now.to_date = now.to_date.or_else(|| before.to_date.clone());
    }
    let replaced = before.filter(|before| before.enabled && now.enabled && *before != now);
    SetVacationResponseResult { now, replaced }
}

fn map_vacation_set_error(error: JmapError) -> ErrorData {
    if vacation_capability_unsupported(&error) {
        ErrorData::invalid_params("vacation response not supported", None)
    } else {
        map_jmap_err(error)
    }
}

// ----- result + parameter types -----

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct VacationResponseResult {
    #[serde(flatten)]
    pub now: VacationSetting,
    /// Whether the server advertises the vacation-response capability.
    pub supported: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetVacationResponseParams {
    /// Whether the auto-reply is active.
    pub enabled: bool,
    /// Plain-text body of the auto-reply. Required to turn it on; when turning it off, whatever is
    /// left out stays stored.
    #[serde(default)]
    pub message: Option<String>,
    /// Start: a day (from 00:00 UTC) or a moment with its offset, such as
    /// `2027-01-04T09:00:00+08:00`.
    #[serde(default, alias = "start_date")]
    pub from_date: Option<String>,
    /// End, in the same forms. A day is the last day of the absence: the reply
    /// stops at 00:00 UTC after it.
    #[serde(default, alias = "end_date")]
    pub to_date: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct SetVacationResponseResult {
    #[serde(flatten)]
    pub now: VacationSetting,
    /// The auto-reply that was on until now, when this call put another in its place.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced: Option<VacationSetting>,
}

#[derive(Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct VacationSetting {
    pub enabled: bool,
    /// Subject of the reply, set in another program.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub message: Option<String>,
    /// Formatted text of the reply, set in another program.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_body: Option<String>,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
}

impl VacationSetting {
    fn stored(vacation: &Value) -> Self {
        Self {
            enabled: vacation["isEnabled"] == true,
            subject: str_field(vacation, "subject"),
            message: str_field(vacation, "textBody"),
            html_body: str_field(vacation, "htmlBody"),
            from_date: str_field(vacation, "fromDate"),
            to_date: str_field(vacation, "toDate"),
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CreateIdentityParams {
    /// The mail server accepts only an address the account owns.
    pub email: String,
    /// Display name to show alongside the address.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct CreateIdentityResult {
    pub identity_id: String,
    pub email: String,
    pub name: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct AccountInfoResult {
    pub email: Option<String>,
    pub account_id: String,
    pub server: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SetAuditMailboxParams {
    /// JMAP Mailbox id that should receive envelope-only audit notes.
    pub mailbox_id: String,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct SetAuditMailboxResult {
    pub mailbox_id: String,
}

#[tool_router(router = profile_router, vis = "pub(crate)")]
impl JmapMcpService {
    /// Register an additional sending identity (from-address).
    ///
    /// Creating an identity does **not** send anything. The server is the
    /// authority on which addresses the account may send as: `Identity/set`
    /// rejects an address the account does not own, so this cannot be used to
    /// register someone else's address.
    #[tool(
        description = "Register another address of this account as a from-address. Sends no mail. `get_identities` lists the present ones.",
        annotations(
            title = "Create sending identity",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_identity(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<CreateIdentityParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("create_identity", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let email = params.email.trim();
            if !is_plausible_address(email) {
                return Err(ErrorData::invalid_params(
                    format!("`email` is not a valid address: {email}"),
                    None,
                ));
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;

            let mut identity = json!({ "email": email });
            if let Some(name) = params
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                identity["name"] = Value::String(name.to_owned());
            }

            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_SUBMISSION],
                    vec![(
                        "Identity/set",
                        json!({ "accountId": account_id, "create": { "i": identity } }),
                        "i",
                    )],
                )
                .await
                .map_err(map_jmap_err)?;

            let created = resps
                .iter()
                .find(|(n, _, _)| n == "Identity/set")
                .and_then(|(_, p, _)| p.get("created").and_then(|c| c.get("i")).cloned());

            let Some(created) = created else {
                // `Identity/set` reports refusal in `notCreated`, not as a
                // method-level error, so a bare 200 is not success. The usual
                // reason is that the account does not own the address.
                let reason = resps
                    .iter()
                    .find(|(n, _, _)| n == "Identity/set")
                    .and_then(|(_, p, _)| {
                        let refused = &p["notCreated"]["i"];
                        refused["description"]
                            .as_str()
                            .or_else(|| refused["type"].as_str())
                    })
                    .unwrap_or("the server gave no reason")
                    .trim_end_matches('.');
                return Err(ErrorData::invalid_params(
                    format!(
                        "could not create identity {email}: {reason}. The address must be one \
                         this account owns — add it as an address/alias on the account first."
                    ),
                    None,
                ));
            };

            let identity_id = created
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ErrorData::internal_error("Identity/set returned no id", None))?
                .to_owned();

            structured_result(&CreateIdentityResult {
                identity_id,
                email: email.to_owned(),
                name: params.name.clone(),
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "create_identity", None, &result);
        emit_tool_audit(
            "create_identity",
            &user,
            None,
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Read the server-side vacation auto-reply, if supported.
    #[tool(
        description = "Get the current vacation auto-reply (out-of-office) setting. \
                       Returns supported=false when the server lacks the capability.",
        annotations(
            title = "Get vacation response",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_vacation_response(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("get_vacation_response", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let resps = match self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_VACATION],
                    vec![(
                        "VacationResponse/get",
                        json!({ "accountId": account_id, "ids": Value::Null }),
                        "v",
                    )],
                )
                .await
            {
                Ok(resps) => resps,
                Err(error) if vacation_capability_unsupported(&error) => {
                    return structured_result(&VacationResponseResult {
                        now: VacationSetting::stored(&Value::Null),
                        supported: false,
                    });
                }
                Err(error) => return Err(map_jmap_err(error)),
            };
            let vacation = resps
                .into_iter()
                .find(|(n, _, _)| n == "VacationResponse/get")
                .and_then(|(_, p, _)| list_of(p)?.into_iter().next());
            structured_result(&VacationResponseResult {
                now: VacationSetting::stored(&vacation.unwrap_or_default()),
                supported: true,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "get_vacation_response",
            &user,
            None,
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Set (or clear) the server-side vacation auto-reply.
    #[tool(
        description = "Set the vacation auto-reply (out-of-office). There is only one: turning it \
                       on replaces the whole setting, also a subject and formatted text from \
                       another program, and omitted dates are cleared. An auto-reply that was already on comes back in `replaced`; tell the user. \
                       `enabled: false` alone turns it off and keeps the rest. Errors with \
                       invalid_params when the server lacks the capability.",
        annotations(
            title = "Set vacation response",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_vacation_response(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SetVacationResponseParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("set_vacation_response", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let from_date = utc_date("from_date", params.from_date.as_deref(), false)?;
            let to_date = utc_date("to_date", params.to_date.as_deref(), true)?;
            if params.enabled {
                if params
                    .message
                    .as_deref()
                    .is_none_or(|text| text.trim().is_empty())
                {
                    return Err(ErrorData::invalid_params(
                        "message must not be empty while the auto-reply is on",
                        None,
                    ));
                }
                // Both are in the same form, so the text sorts like the time.
                if let (Some(from), Some(to)) = (&from_date, &to_date)
                    && to <= from
                {
                    return Err(ErrorData::invalid_params(
                        format!("to_date ({to}) must be after from_date ({from})"),
                        None,
                    ));
                }
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;

            let asked = VacationSetting {
                enabled: params.enabled,
                subject: None,
                message: params.message,
                html_body: None,
                from_date,
                to_date,
            };
            let singleton = vacation_patch(&asked);

            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_VACATION],
                    vec![
                        (
                            "VacationResponse/get",
                            json!({ "accountId": account_id, "ids": Value::Null }),
                            "before",
                        ),
                        (
                            "VacationResponse/set",
                            json!({
                                "accountId": account_id,
                                "update": { "singleton": singleton }
                            }),
                            "v",
                        ),
                    ],
                )
                .await
                .map_err(map_vacation_set_error)?;
            let response = resps
                .iter()
                .find(|(n, _, _)| n == "VacationResponse/set")
                .map(|(_, payload, _)| payload)
                .ok_or_else(|| {
                    ErrorData::internal_error("missing VacationResponse/set response", None)
                })?;
            let updated = response
                .get("updated")
                .and_then(Value::as_object)
                .is_some_and(|o| o.contains_key("singleton"));
            if !updated {
                if let Some(failure) = response.get("notUpdated").and_then(|v| v.get("singleton")) {
                    let reason = failure
                        .get("description")
                        .and_then(Value::as_str)
                        .or_else(|| failure.get("type").and_then(Value::as_str))
                        .unwrap_or("vacation response update was rejected")
                        .to_owned();
                    return Err(ErrorData::invalid_params(reason, None));
                }
                return Err(ErrorData::internal_error(
                    "vacation response was neither updated nor rejected",
                    None,
                ));
            }
            let before = resps
                .iter()
                .find(|(name, _, _)| name == "VacationResponse/get")
                .map(|(_, answer, _)| VacationSetting::stored(&answer["list"][0]));
            structured_result(&vacation_result(asked, before))
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "set_vacation_response", None, &result);
        emit_tool_audit(
            "set_vacation_response",
            &user,
            None,
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Account summary derived from the cached JMAP session.
    #[tool(
        description = "Return account info from the JMAP session: login email, account id, and server host.",
        annotations(
            title = "Get account info",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_account_info(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let user = identity_from_ctx(&ctx)
            .and_then(|i| i.email)
            .unwrap_or_default();
        let span = make_tool_span("get_account_info", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let session = self
                .jmap
                .session_for(&token.header_value())
                .await
                .map_err(map_jmap_err)?;
            let account_id = session
                .mail_account_id()
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    ErrorData::internal_error("session has no primary mail account", None)
                })?;
            // Derive the server host from the session apiUrl, when parseable.
            let server = host_of(&session.api_url);
            structured_result(&AccountInfoResult {
                email: session.username,
                account_id,
                server,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "get_account_info",
            &user,
            None,
            started,
            None,
            &span,
            &result,
        );
        result
    }

    /// Designate the mailbox that receives envelope-only audit notes.
    #[tool(
        description = "Designate a mailbox to receive envelope-only audit notes for every write this server makes. \
                       Kept in memory; set it again after a server restart.",
        annotations(
            title = "Set audit mailbox",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_audit_mailbox(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SetAuditMailboxParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = identity
            .as_ref()
            .and_then(|i| i.email.clone())
            .unwrap_or_default();
        let mbox = params.mailbox_id.clone();
        let span = make_tool_span("set_audit_mailbox", &user, Some(&mbox));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let identity = identity.clone().ok_or_else(missing_identity_err)?;
            // Without an address `spawn_audit` has no From and writes nothing.
            if user.is_empty() {
                return Err(ErrorData::invalid_params(
                    "audit notes need your email address, but neither the access token nor the \
                     mail server names one",
                    None,
                ));
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let account_id = self
                .jmap
                .account_id(&token.header_value())
                .await
                .map_err(map_jmap_err)?;

            // Validate the mailbox exists before registering it.
            let resps = self
                .jmap
                .call(
                    &token.header_value(),
                    &[CAP_CORE, CAP_MAIL],
                    vec![(
                        "Mailbox/get",
                        json!({
                            "accountId": account_id,
                            "ids": [params.mailbox_id],
                            "properties": ["id"]
                        }),
                        "m",
                    )],
                )
                .await
                .map_err(map_jmap_err)?;
            let found = resps
                .iter()
                .find(|(n, _, _)| n == "Mailbox/get")
                .and_then(|(_, p, _)| p.get("list").and_then(Value::as_array))
                .is_some_and(|a| !a.is_empty());
            if !found {
                return Err(ErrorData::invalid_params("mailbox_id: not found", None));
            }

            self.audit_registry
                .set(&identity.user_id, &params.mailbox_id);
            structured_result(&SetAuditMailboxResult {
                mailbox_id: params.mailbox_id.clone(),
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        self.spawn_audit(&ctx, "set_audit_mailbox", Some(mbox.clone()), &result);
        emit_tool_audit(
            "set_audit_mailbox",
            &user,
            Some(&mbox),
            started,
            None,
            &span,
            &result,
        );
        result
    }
}

/// A day or a moment with its offset, as the `UTCDate` that JMAP stores.
/// Without an offset Stalwart would take a local time for UTC.
/// With `whole_day` a day means its end.
fn utc_date(
    field: &str,
    value: Option<&str>,
    whole_day: bool,
) -> Result<Option<String>, ErrorData> {
    let Some(value) = value else { return Ok(None) };
    let moment = match value.len() {
        10 => format!("{value}T00:00:00Z"),
        _ => value.to_owned(),
    };
    let moment: jiff::Timestamp = moment.parse().map_err(|_| {
        ErrorData::invalid_params(
            format!(
                "{field} must be a day such as 2027-01-04 or a moment with its offset such as \
                 2027-01-04T09:00:00+08:00"
            ),
            None,
        )
    })?;
    let moment = if whole_day && value.len() == 10 {
        moment
            .checked_add(jiff::SignedDuration::from_hours(24))
            .unwrap_or(moment)
    } else {
        moment
    };
    Ok(Some(moment.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()))
}

/// Extract the `scheme://host[:port]` origin from an absolute URL, dropping the
/// path/query. Returns `None` if the input isn't shaped like an absolute URL.
fn host_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

/// Cheap sanity check on an address before handing it to the server.
///
/// Deliberately permissive — the mail server is the authority on both syntax
/// and, crucially, on whether the account may send as this address. This only
/// catches obvious junk (empty, no `@`, whitespace, no dot in the domain) so
/// the caller gets a clear message instead of an opaque server rejection.
fn is_plausible_address(email: &str) -> bool {
    if email.is_empty() || email.len() > 320 || email.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !email.contains("@@")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn vacation_transport_and_auth_errors_are_not_reported_as_unsupported() {
        assert!(vacation_capability_unsupported(&JmapError::Method {
            error_type: "unknownMethod".to_owned(),
            description: None,
        }));
        assert!(!vacation_capability_unsupported(&JmapError::Unauthorized));
        let mapped = map_vacation_set_error(JmapError::Unauthorized);
        assert_eq!(mapped.code.0, audit::AUTH_EXPIRED_CODE);
    }

    #[test]
    fn plausible_addresses_accepted() {
        assert!(is_plausible_address("alice@example.com"));
        assert!(is_plausible_address("alice@example.org"));
    }

    #[test]
    fn implausible_addresses_rejected() {
        for bad in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "alice@localdomain",
            "alice@.earth",
            "alice@example.",
            "alice doe@example.com",
            "a@@b.test",
        ] {
            assert!(!is_plausible_address(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn host_of_strips_path() {
        assert_eq!(
            host_of("https://mail.example.com/jmap/api"),
            Some("https://mail.example.com".to_owned())
        );
        assert_eq!(
            host_of("https://mail.example.com:8443/jmap?x=1"),
            Some("https://mail.example.com:8443".to_owned())
        );
    }

    #[test]
    fn host_of_rejects_non_url() {
        assert_eq!(host_of("not-a-url"), None);
        assert_eq!(host_of("https://"), None);
    }
}
