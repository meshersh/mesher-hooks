// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The WorkOS intake: for a webhook endpoint of a WorkOS environment. WorkOS
//! signs each delivery in `WorkOS-Signature` ([`auth`]); the intake takes every
//! event type WorkOS documents ([`TYPES`]) and writes one event for each,
//! whose payload is the delivery exactly as WorkOS sent it.
//!
//! WorkOS has 127 types and a manifest takes at most 64 events ([`EVENTS`]).
//! So the types a route is likely to pick keep WorkOS's own names, and the
//! others share one per family (`role.changed`, `vault.activity`); the
//! payload's `event` always names the type. A type the intake does not know is
//! accepted and writes nothing.
//!
//! The event's `id` keeps a delivery sent twice from firing twice.
//!
//! WorkOS's documentation:
//! - <https://workos.com/docs/events/data-syncing/webhooks>: the endpoint, the
//!   signature, retries, duplicates.
//! - <https://workos.com/docs/events>: every event type, with an example.

mod auth;

use mesher_intake_sdk::{EventOut, HandleInput, Input, Manifest, Output, svg_icon};
use serde_json::Value;

/// The events the intake writes, and what each means.
pub const EVENTS: [(&str, &str); 62] = [
    (
        "authentication.succeeded",
        "Someone signed in, by any method: the payload's event says which",
    ),
    (
        "authentication.failed",
        "Someone failed to sign in, by any method: the payload's event says which",
    ),
    (
        "authentication.sso_started",
        "Someone started to sign in with SSO",
    ),
    (
        "authentication.radar_risk_detected",
        "Radar found a sign-in risky",
    ),
    ("radar.challenge_created", "Radar challenged a sign-in"),
    (
        "authentication_factor.created",
        "An authentication factor was enrolled",
    ),
    (
        "authentication_factor.verified",
        "An authentication factor was verified",
    ),
    (
        "authentication_factor.deleted",
        "An authentication factor was deleted",
    ),
    (
        "email_verification.created",
        "A user was asked to verify their email address",
    ),
    ("magic_auth.created", "A user asked for a Magic Auth code"),
    (
        "password_reset.created",
        "A user asked to reset their password",
    ),
    ("password_reset.succeeded", "A user reset their password"),
    ("session.created", "A session started"),
    ("session.revoked", "A session was revoked"),
    ("user.created", "A user was created"),
    ("user.updated", "A user was updated"),
    ("user.deleted", "A user was deleted"),
    ("invitation.created", "A user was invited"),
    ("invitation.accepted", "A user accepted an invitation"),
    ("invitation.resent", "An invitation was sent again"),
    ("invitation.revoked", "An invitation was revoked"),
    ("organization.created", "An organization was created"),
    ("organization.updated", "An organization was updated"),
    ("organization.deleted", "An organization was deleted"),
    (
        "organization_domain.created",
        "An organization's domain was added",
    ),
    (
        "organization_domain.updated",
        "An organization's domain was updated",
    ),
    (
        "organization_domain.deleted",
        "An organization's domain was deleted",
    ),
    (
        "organization_domain.verified",
        "An organization's domain was verified",
    ),
    (
        "organization_domain.verification_failed",
        "An organization's domain could not be verified",
    ),
    (
        "organization_membership.created",
        "A user joined an organization, or was invited to it",
    ),
    (
        "organization_membership.updated",
        "A user's organization membership changed, such as its role",
    ),
    (
        "organization_membership.deleted",
        "A user's organization membership was deleted",
    ),
    ("connection.activated", "An SSO connection was activated"),
    (
        "connection.deactivated",
        "An SSO connection was deactivated",
    ),
    ("connection.deleted", "An SSO connection was deleted"),
    (
        "connection.saml_certificate_renewal_required",
        "An SSO connection's SAML certificate is about to expire, or has",
    ),
    (
        "connection.saml_certificate_changed",
        "An SSO connection's SAML certificate was renewed, replaced or retired",
    ),
    ("dsync.activated", "A directory was connected"),
    ("dsync.deleted", "A directory was deleted"),
    ("dsync.user.created", "A directory user was created"),
    ("dsync.user.updated", "A directory user was updated"),
    ("dsync.user.deleted", "A directory user was deleted"),
    ("dsync.group.created", "A directory group was created"),
    ("dsync.group.updated", "A directory group was updated"),
    ("dsync.group.deleted", "A directory group was deleted"),
    (
        "dsync.group.user_added",
        "A directory user was added to a group",
    ),
    (
        "dsync.group.user_removed",
        "A directory user was removed from a group",
    ),
    (
        "dsync.token_changed",
        "A directory's token was created or revoked",
    ),
    ("api_key.created", "An API key was created"),
    ("api_key.updated", "An API key was updated"),
    ("api_key.revoked", "An API key was revoked"),
    (
        "pipes.reauthorization_needed",
        "A connected account of Pipes must be authorized again",
    ),
    (
        "pipes.activity",
        "An account was connected to Pipes, disconnected, or failed to connect",
    ),
    (
        "agent.activity",
        "An agent's registration or identity was created, claimed, refreshed, moved, merged or deleted",
    ),
    (
        "application.activity",
        "An application's token exchange succeeded or failed",
    ),
    (
        "feature_flag.changed",
        "A feature flag, its rules or its targets changed",
    ),
    (
        "group.changed",
        "A group was created, updated or deleted, or its members changed",
    ),
    (
        "issuer_trust.changed",
        "A trusted issuer was created, updated or deleted",
    ),
    ("role.changed", "A role was created, updated or deleted"),
    (
        "organization_role.changed",
        "An organization's own role was created, updated or deleted",
    ),
    (
        "permission.changed",
        "A permission was created, updated or deleted",
    ),
    (
        "vault.activity",
        "Something happened in Vault: data, a key or names were read, written or deleted",
    ),
];

/// WorkOS's event types, as its deliveries' `event` names them, and the event
/// of [`EVENTS`] each is written as.
pub const TYPES: [(&str, &str); 127] = [
    (
        "authentication.email_verification_succeeded",
        "authentication.succeeded",
    ),
    (
        "authentication.magic_auth_succeeded",
        "authentication.succeeded",
    ),
    ("authentication.mfa_succeeded", "authentication.succeeded"),
    ("authentication.oauth_succeeded", "authentication.succeeded"),
    (
        "authentication.passkey_succeeded",
        "authentication.succeeded",
    ),
    (
        "authentication.password_succeeded",
        "authentication.succeeded",
    ),
    ("authentication.sso_succeeded", "authentication.succeeded"),
    (
        "authentication.email_verification_failed",
        "authentication.failed",
    ),
    ("authentication.magic_auth_failed", "authentication.failed"),
    ("authentication.mfa_failed", "authentication.failed"),
    ("authentication.oauth_failed", "authentication.failed"),
    ("authentication.passkey_failed", "authentication.failed"),
    ("authentication.password_failed", "authentication.failed"),
    ("authentication.sso_failed", "authentication.failed"),
    ("authentication.sso_started", "authentication.sso_started"),
    (
        "authentication.radar_risk_detected",
        "authentication.radar_risk_detected",
    ),
    ("radar.challenge_created", "radar.challenge_created"),
    (
        "authentication_factor.created",
        "authentication_factor.created",
    ),
    (
        "authentication_factor.verified",
        "authentication_factor.verified",
    ),
    (
        "authentication_factor.deleted",
        "authentication_factor.deleted",
    ),
    ("email_verification.created", "email_verification.created"),
    ("magic_auth.created", "magic_auth.created"),
    ("password_reset.created", "password_reset.created"),
    ("password_reset.succeeded", "password_reset.succeeded"),
    ("session.created", "session.created"),
    ("session.revoked", "session.revoked"),
    ("user.created", "user.created"),
    ("user.updated", "user.updated"),
    ("user.deleted", "user.deleted"),
    ("invitation.created", "invitation.created"),
    ("invitation.accepted", "invitation.accepted"),
    ("invitation.resent", "invitation.resent"),
    ("invitation.revoked", "invitation.revoked"),
    ("organization.created", "organization.created"),
    ("organization.updated", "organization.updated"),
    ("organization.deleted", "organization.deleted"),
    ("organization_domain.created", "organization_domain.created"),
    ("organization_domain.updated", "organization_domain.updated"),
    ("organization_domain.deleted", "organization_domain.deleted"),
    (
        "organization_domain.verified",
        "organization_domain.verified",
    ),
    (
        "organization_domain.verification_failed",
        "organization_domain.verification_failed",
    ),
    (
        "organization_membership.created",
        "organization_membership.created",
    ),
    (
        "organization_membership.updated",
        "organization_membership.updated",
    ),
    (
        "organization_membership.deleted",
        "organization_membership.deleted",
    ),
    ("connection.activated", "connection.activated"),
    ("connection.deactivated", "connection.deactivated"),
    ("connection.deleted", "connection.deleted"),
    (
        "connection.saml_certificate_renewal_required",
        "connection.saml_certificate_renewal_required",
    ),
    (
        "connection.saml_certificate_renewed",
        "connection.saml_certificate_changed",
    ),
    (
        "connection.saml_certificate_replaced",
        "connection.saml_certificate_changed",
    ),
    (
        "connection.saml_certificate_retired",
        "connection.saml_certificate_changed",
    ),
    ("dsync.activated", "dsync.activated"),
    ("dsync.deleted", "dsync.deleted"),
    ("dsync.user.created", "dsync.user.created"),
    ("dsync.user.updated", "dsync.user.updated"),
    ("dsync.user.deleted", "dsync.user.deleted"),
    ("dsync.group.created", "dsync.group.created"),
    ("dsync.group.updated", "dsync.group.updated"),
    ("dsync.group.deleted", "dsync.group.deleted"),
    ("dsync.group.user_added", "dsync.group.user_added"),
    ("dsync.group.user_removed", "dsync.group.user_removed"),
    ("dsync.token.created", "dsync.token_changed"),
    ("dsync.token.revoked", "dsync.token_changed"),
    ("api_key.created", "api_key.created"),
    ("api_key.updated", "api_key.updated"),
    ("api_key.revoked", "api_key.revoked"),
    (
        "pipes.account_connection.reauthorization_needed",
        "pipes.reauthorization_needed",
    ),
    (
        "pipes.connected_account.reauthorization_needed",
        "pipes.reauthorization_needed",
    ),
    ("pipes.account_connection.connected", "pipes.activity"),
    ("pipes.account_connection.add_failed", "pipes.activity"),
    (
        "pipes.account_connection.connection_failed",
        "pipes.activity",
    ),
    ("pipes.account_connection.disconnected", "pipes.activity"),
    ("pipes.connected_account.connected", "pipes.activity"),
    (
        "pipes.connected_account.connection_failed",
        "pipes.activity",
    ),
    ("pipes.connected_account.disconnected", "pipes.activity"),
    ("agent.identity.deleted", "agent.activity"),
    ("agent.identity.merged", "agent.activity"),
    ("agent.registration.claim.attempt.created", "agent.activity"),
    ("agent.registration.claim.completed", "agent.activity"),
    ("agent.registration.created", "agent.activity"),
    ("agent.registration.credential.issued", "agent.activity"),
    ("agent.registration.deleted", "agent.activity"),
    ("agent.registration.organization.switched", "agent.activity"),
    ("agent.registration.refreshed", "agent.activity"),
    (
        "application.token_exchange_succeeded",
        "application.activity",
    ),
    ("application.token_exchange_failed", "application.activity"),
    ("feature_flags.flag.created", "feature_flag.changed"),
    ("feature_flags.flag.updated", "feature_flag.changed"),
    ("feature_flags.flag.deleted", "feature_flag.changed"),
    ("feature_flags.flag_rule.created", "feature_flag.changed"),
    ("feature_flags.flag_rule.updated", "feature_flag.changed"),
    ("feature_flags.flag_rule.deleted", "feature_flag.changed"),
    ("feature_flags.flag_target.created", "feature_flag.changed"),
    ("feature_flags.flag_target.deleted", "feature_flag.changed"),
    ("flag.created", "feature_flag.changed"),
    ("flag.updated", "feature_flag.changed"),
    ("flag.deleted", "feature_flag.changed"),
    ("flag.rule_updated", "feature_flag.changed"),
    ("group.created", "group.changed"),
    ("group.updated", "group.changed"),
    ("group.deleted", "group.changed"),
    ("group.member_added", "group.changed"),
    ("group.member_removed", "group.changed"),
    ("issuer_trust.created", "issuer_trust.changed"),
    ("issuer_trust.updated", "issuer_trust.changed"),
    ("issuer_trust.deleted", "issuer_trust.changed"),
    ("role.created", "role.changed"),
    ("role.updated", "role.changed"),
    ("role.deleted", "role.changed"),
    ("organization_role.created", "organization_role.changed"),
    ("organization_role.updated", "organization_role.changed"),
    ("organization_role.deleted", "organization_role.changed"),
    ("permission.created", "permission.changed"),
    ("permission.updated", "permission.changed"),
    ("permission.deleted", "permission.changed"),
    ("vault.byok_key.deleted", "vault.activity"),
    ("vault.byok_key.verification_completed", "vault.activity"),
    ("vault.data.created", "vault.activity"),
    ("vault.data.deleted", "vault.activity"),
    ("vault.data.read", "vault.activity"),
    ("vault.data.updated", "vault.activity"),
    ("vault.dek.decrypted", "vault.activity"),
    ("vault.dek.read", "vault.activity"),
    ("vault.dek.rekeyed", "vault.activity"),
    ("vault.kek.created", "vault.activity"),
    ("vault.metadata.read", "vault.activity"),
    ("vault.names.listed", "vault.activity"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("workos", env!("CARGO_PKG_VERSION"))
        .description(
            "Sign-ins, users, sessions, invitations, organizations, SSO connections, directory \
             sync, API keys and roles of a WorkOS environment. Checks WorkOS-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret of the WorkOS webhook endpoint")
                .secret()
                .from_provider()
                .required(),
        );
    EVENTS
        .into_iter()
        .fold(manifest, |manifest, (name, description)| {
            manifest.event(name, description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(why) = auth::check(secret, &input.request, &input.now) {
        return Output::reject(why);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Some((_, name)) = TYPES.into_iter().find(|(kind, _)| body["event"] == *kind) else {
        return Output::ignore("the body's event is not a WorkOS event the intake writes");
    };
    let id = body["id"].as_str().unwrap_or_default().to_owned();
    let event = EventOut::new(name, body);
    Output::accept(vec![if id.is_empty() {
        event
    } else {
        event.dedup_key(id)
    }])
}

#[cfg(test)]
mod tests;
