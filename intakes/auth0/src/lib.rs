// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Auth0 intake: for the two ways an Auth0 tenant calls a URL, which one
//! registration may both use.
//!
//! - An **event stream** sends one `CloudEvent` per request when a user,
//!   organization, group, role or connection changes. The intake writes it
//!   under Auth0's own type ([`EVENTS`]: `user.created`); its payload is the
//!   request's body, its dedup key the event's `id`.
//! - A **custom webhook log stream** sends the tenant's logs (sign-ins, failed
//!   passwords, blocked accounts, issued tokens), several per request, each
//!   `{"log_id", "data": {"type", …}}`. Auth0 has over 170 log types, named by
//!   short codes, so the intake writes each log under what it is about
//!   ([`LOGS`]: `log.login_failed`), and [`LOG_OTHER`] for the rest; its dedup
//!   key is the `log_id`. A registration may take some codes only.
//!
//! A log stream's **Content Format** is chosen in Auth0, and the intake reads
//! each. In JSON Lines a log's payload is its line. In a JSON array, or an
//! object listing them under `logs`, it is the whole body with that list cut
//! down to the one log.
//!
//! Auth0 signs neither: it sends the token of the stream's settings in
//! `Authorization`, as `Bearer <token>` from an event stream and exactly as it
//! was typed from a log stream. The intake takes both.
//!
//! Auth0's documentation:
//! - <https://auth0.com/docs/customize/events/create-an-event-stream> and
//!   <https://auth0.com/docs/events>: event streams, the `CloudEvent`, its types.
//! - <https://auth0.com/docs/customize/log-streams/custom-log-streams>: the log
//!   stream, its token and content formats.
//! - <https://auth0.com/docs/customize/log-streams/event-filters> and
//!   <https://auth0.com/docs/deploy-monitor/logs/log-event-type-codes>: the log
//!   types and their categories.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon,
};
use serde_json::{Value, json};

/// The most events a host takes from one request.
const MAX_EVENTS: usize = 32;

/// What the overview of Auth0's event catalog puts before a type, which its
/// examples do not.
const TYPE_PREFIX: &str = "com.auth0.";

/// The types of an event stream's events, and what each means.
pub const EVENTS: [(&str, &str); 30] = [
    ("user.created", "A user was created"),
    ("user.updated", "A user was updated"),
    ("user.deleted", "A user was deleted"),
    ("organization.created", "An organization was created"),
    ("organization.updated", "An organization was updated"),
    ("organization.deleted", "An organization was deleted"),
    ("group.created", "A group was created"),
    ("group.updated", "A group was updated"),
    ("group.deleted", "A group was deleted"),
    ("role.created", "A role was created"),
    ("role.updated", "A role was updated"),
    ("role.deleted", "A role was deleted"),
    ("connection.created", "A connection was created"),
    ("connection.updated", "A connection was updated"),
    ("connection.deleted", "A connection was deleted"),
    ("user.role.assigned", "A role was assigned to a user"),
    ("user.role.deleted", "A role was taken from a user"),
    (
        "organization.member.added",
        "A user was added to an organization",
    ),
    (
        "organization.member.deleted",
        "A user was removed from an organization",
    ),
    (
        "organization.member.role.assigned",
        "A role was assigned to an organization's member",
    ),
    (
        "organization.member.role.deleted",
        "A role was taken from an organization's member",
    ),
    (
        "organization.group.role.assigned",
        "A role was assigned to a group in an organization",
    ),
    (
        "organization.group.role.deleted",
        "A role was taken from a group in an organization",
    ),
    (
        "organization.connection.added",
        "A connection was enabled for an organization",
    ),
    (
        "organization.connection.updated",
        "An organization's connection was updated",
    ),
    (
        "organization.connection.removed",
        "A connection was disabled for an organization",
    ),
    ("group.member.added", "A member was added to a group"),
    ("group.member.deleted", "A member was removed from a group"),
    ("group.role.assigned", "A role was assigned to a group"),
    ("group.role.deleted", "A role was taken from a group"),
];

/// The events a tenant log is written as, what each means, and the codes of
/// the log types it stands for.
pub const LOGS: [(&str, &str, &[&str]); 20] = [
    (
        "log.login_succeeded",
        "Someone signed in",
        &["s", "scoa", "sdel", "sens"],
    ),
    (
        "log.login_failed",
        "Someone failed to sign in: wrong password, unknown user, connector or origin",
        &["f", "fc", "fcoa", "fens", "fp", "fu"],
    ),
    (
        "log.login_notice",
        "A warning during a sign-in, or credentials checked",
        &["scv", "w"],
    ),
    (
        "log.attack_protection",
        "Attack protection acted: too many attempts, or a leaked password",
        &[
            "limit_mu",
            "limit_phone",
            "limit_signup_otp",
            "limit_sul",
            "limit_wc",
            "pwd_leak",
            "reset_pwd_leak",
            "signup_pwd_leak",
        ],
    ),
    (
        "log.mfa",
        "Multi-factor authentication: enrollment, a challenge sent, passed, failed or refused, its settings",
        &[
            "gd_auth_email_verification",
            "gd_auth_failed",
            "gd_auth_rejected",
            "gd_auth_succeed",
            "gd_email_settings_update",
            "gd_enrollment_complete",
            "gd_otp_rate_limit_exceed",
            "gd_phone_settings_update",
            "gd_recovery_failed",
            "gd_recovery_succeed",
            "gd_send_email",
            "gd_send_email_verification",
            "gd_send_pn",
            "gd_send_pn_failure",
            "gd_send_sms",
            "gd_send_sms_failure",
            "gd_send_voice",
            "gd_send_voice_failure",
            "gd_start_auth",
            "gd_start_enroll",
            "gd_start_enroll_failed",
            "gd_tenant_update",
            "gd_unenroll",
            "gd_update_device_account",
            "gd_webauthn_challenge_failed",
            "gd_webauthn_enrollment_failed",
            "mfar",
        ],
    ),
    ("log.signup_succeeded", "Someone signed up", &["ss"]),
    ("log.signup_failed", "Someone failed to sign up", &["fs"]),
    (
        "log.logout_succeeded",
        "Someone signed out",
        &[
            "oidc_backchannel_logout_succeeded",
            "slo",
            "universal_logout_succeeded",
        ],
    ),
    (
        "log.logout_failed",
        "A sign-out failed",
        &[
            "federated_logout_failed",
            "flo",
            "oidc_backchannel_logout_failed",
            "universal_logout_failed",
        ],
    ),
    (
        "log.silent_auth_succeeded",
        "A silent authentication succeeded",
        &["sdelsa", "ssa"],
    ),
    (
        "log.silent_auth_failed",
        "A silent authentication failed",
        &["fdelsa", "fsa"],
    ),
    (
        "log.token_exchange_succeeded",
        "A token was issued: for a code, a refresh token, client credentials or another grant",
        &[
            "ciba_exchange_succeeded",
            "idjag_exchange_succeeded",
            "sdeleacft",
            "seacft",
            "seccft",
            "secte",
            "sede",
            "seoobft",
            "seotpft",
            "sepft",
            "sepkoobft",
            "sepkotpft",
            "sepkrcft",
            "sercft",
            "sertft",
            "seta",
            "success_on_behalf_of_token_exchange",
        ],
    ),
    (
        "log.token_exchange_failed",
        "A token could not be issued",
        &[
            "ciba_exchange_failed",
            "failed_on_behalf_of_token_exchange",
            "fdeleacft",
            "feacft",
            "feccft",
            "fecte",
            "fede",
            "feoobft",
            "feotpft",
            "fepft",
            "fepotpft",
            "fercft",
            "ferrt",
            "fertft",
            "feta",
            "idjag_exchange_failed",
            "jwt_bearer_exchange_failed",
        ],
    ),
    (
        "log.user_change_succeeded",
        "A user's email, password, phone, username or account was changed, or a verification email sent",
        &[
            "connected_accounts_connection_succeeded",
            "connected_accounts_delete_succeeded",
            "my_account_authentication_method_succeeded",
            "sce",
            "scp",
            "scpn",
            "scpr",
            "scu",
            "sd",
            "sdu",
            "srrt",
            "ss_sso_success",
            "sui",
            "sv",
            "svr",
        ],
    ),
    (
        "log.user_change_failed",
        "A change to a user, or an email to them, failed",
        &[
            "blocked_country_code",
            "connected_accounts_connection_failed",
            "connected_accounts_delete_failed",
            "fce",
            "fcp",
            "fcph",
            "fcpn",
            "fcpr",
            "fcu",
            "fd",
            "fdeaz",
            "fdecc",
            "fdu",
            "fn",
            "fv",
            "fvr",
            "my_account_authentication_method_failed",
            "ss_sso_failure",
        ],
    ),
    (
        "log.user_notice",
        "A passwordless code was sent, or a user unblocked",
        &["cs", "ss_sso_info", "ublkdu"],
    ),
    (
        "log.management_api",
        "The Management API changed something, or read a secret",
        &["mgmt_api_read", "sapi"],
    ),
    (
        "log.system_notice",
        "A rate limit, deprecation, connector, custom domain or directory sync notice",
        &[
            "acul_sdk_notice",
            "admin_update_launch",
            "api_limit",
            "api_limit_warning",
            "appi",
            "coff",
            "con",
            "custom_domain_verification_failed",
            "depnote",
            "directory_sync_completed",
            "directory_sync_failed",
            "directory_sync_started",
            "fcpro",
            "fui",
            "limit_delegation",
            "sys_os_update_end",
            "sys_os_update_start",
            "sys_update_end",
            "sys_update_start",
        ],
    ),
    (
        "log.action_failed",
        "An Action failed to run",
        &["actions_execution_failed"],
    ),
    (
        "log.scim",
        "A SCIM operation succeeded or failed",
        &["fscim", "sscim"],
    ),
];

/// The event a tenant log of any other type is written as.
pub const LOG_OTHER: (&str, &str) = (
    "log.other",
    "Any other log: an invitation accepted, a form or flow, a hook's failure, a code this intake does not know",
);

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("auth0", env!("CARGO_PKG_VERSION"))
        .description(
            "Users, organizations, groups, roles and connections of an Auth0 tenant changed \
             (event streams), and its logs: sign-ins, attack protection, MFA, tokens (log \
             streams). Checks the Authorization token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Authorization Token of the Auth0 event stream (Bearer Token) or log stream (Custom Webhook)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "logTypes",
                "Log type codes of a log stream (empty is every log; events of an event stream always pass)",
                InputType::String,
            )
            .placeholder("fp, limit_wc, pwd_leak"),
        );
    EVENTS
        .into_iter()
        .chain(
            LOGS.into_iter()
                .map(|(name, description, _)| (name, description)),
        )
        .chain([LOG_OTHER])
        .fold(manifest, |manifest, (name, description)| {
            manifest.event(name, description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header("authorization").unwrap_or_default();
    let bare = sent.strip_prefix("Bearer ").unwrap_or(sent);
    if token.is_empty()
        || !(equal(token.as_bytes(), sent.as_bytes()) || equal(token.as_bytes(), bare.as_bytes()))
    {
        return Output::reject("Authorization does not hold the token");
    }
    let Some(bodies) = documents(&input.request.body) else {
        return Output::reject("the body is neither JSON nor JSON lines");
    };
    if let [event] = &bodies[..]
        && event.get("specversion").is_some()
    {
        return stream_event(event);
    }
    logs(bodies, &input.input_strs("logTypes"))
}

/// The JSON documents of `body`: one, or one per line. None when it holds
/// anything else, or nothing.
fn documents(body: &[u8]) -> Option<Vec<Value>> {
    let documents: Vec<Value> = serde_json::Deserializer::from_slice(body)
        .into_iter()
        .collect::<Result<_, _>>()
        .ok()?;
    (!documents.is_empty()).then_some(documents)
}

/// What becomes of an event stream's `event`.
fn stream_event(event: &Value) -> Output {
    let kind = event["type"].as_str().unwrap_or_default();
    let kind = kind.strip_prefix(TYPE_PREFIX).unwrap_or(kind);
    let Some((name, _)) = EVENTS.into_iter().find(|(known, _)| *known == kind) else {
        return Output::ignore("the event's type is not an Auth0 event the intake writes");
    };
    Output::accept(vec![keyed(name, event.clone(), &event["id"])])
}

/// What becomes of the logs in `bodies`, of which `codes` are taken; every
/// one when it is empty.
fn logs(bodies: Vec<Value>, codes: &[&str]) -> Output {
    let mut events: Vec<EventOut> = bodies
        .into_iter()
        .flat_map(entries)
        .filter_map(|(log, payload)| {
            let code = log["data"]["type"].as_str()?;
            if !codes.is_empty() && !codes.iter().any(|want| want.trim() == code) {
                return None;
            }
            Some(keyed(log_event(code), payload, &log["log_id"]))
        })
        .collect();
    let found = events.len();
    if found == 0 {
        return Output::ignore("the body holds no log the registration takes");
    }
    events.truncate(MAX_EVENTS);
    let mut output = Output::accept(events);
    if found > MAX_EVENTS {
        output.reason =
            format!("the request holds {found} logs: only the first {MAX_EVENTS} are written");
    }
    output
}

/// The logs of one JSON document, each with its event's payload: the document
/// itself, its list of logs cut down to the one.
fn entries(document: Value) -> Vec<(Value, Value)> {
    match document {
        Value::Array(logs) => logs
            .into_iter()
            .map(|log| (log.clone(), json!([log])))
            .collect(),
        Value::Object(mut object) => {
            let Some(Value::Array(logs)) = object.remove("logs") else {
                return vec![(Value::Object(object.clone()), Value::Object(object))];
            };
            logs.into_iter()
                .map(|log| {
                    let mut payload = object.clone();
                    payload.insert("logs".into(), json!([log]));
                    (log, Value::Object(payload))
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The event a log of the type `code` is written as.
fn log_event(code: &str) -> &'static str {
    LOGS.into_iter()
        .find(|(_, _, codes)| codes.contains(&code))
        .map_or(LOG_OTHER.0, |(name, ..)| name)
}

/// The event `name` with `payload`, and `id` as its dedup key when it is one.
fn keyed(name: &str, payload: Value, id: &Value) -> EventOut {
    let event = EventOut::new(name, payload);
    match id.as_str() {
        Some(id) if !id.is_empty() => event.dedup_key(id),
        _ => event,
    }
}

#[cfg(test)]
mod tests;
