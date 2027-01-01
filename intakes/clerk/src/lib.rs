// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Clerk intake: for a webhook endpoint of a Clerk application. Clerk sends
//! its webhooks through Svix, which signs each one ([`auth`]).
//!
//! The delivery is `{"type", "object": "event", "data", "timestamp",
//! "instance_id", "event_attributes"}`. The intake writes one event, named after
//! the type ([`TYPES`]) in snake case ([`event_name`]:
//! `organizationMembership.created` becomes
//! `organization_membership.created`, as a mesher host takes only lowercase
//! names), whose payload is the delivery exactly as Clerk sent it, its `type`
//! unchanged. Its dedup key is `svix-id`, the same on every attempt of a
//! message. A type the intake does not know is accepted and writes nothing.
//!
//! Clerk's documentation:
//! - <https://clerk.com/docs/guides/development/webhooks/overview>: the
//!   payload, the signature, retries with the same `svix-id`.
//! - <https://github.com/clerk/javascript/blob/main/packages/backend/src/api/resources/Webhooks.ts>:
//!   every event type, as Clerk's own library declares it (the dashboard's
//!   **Event Catalog** lists them only once signed in).

mod auth;

use mesher_intake_sdk::{EventOut, HandleInput, Input, Manifest, Output, svg_icon};
use serde_json::Value;

/// Clerk's event types, as its deliveries' `type` names them, and what each
/// means. The intake writes each under its [`event_name`].
pub const TYPES: [(&str, &str); 58] = [
    ("user.created", "A user was created"),
    ("user.updated", "A user was updated"),
    ("user.deleted", "A user was deleted"),
    ("user.merged", "Two users were merged into one"),
    ("session.created", "A session started"),
    ("session.ended", "A session ended"),
    (
        "session.removed",
        "A session was removed: its user signed out",
    ),
    ("session.revoked", "A session was revoked"),
    ("organization.created", "An organization was created"),
    ("organization.updated", "An organization was updated"),
    ("organization.deleted", "An organization was deleted"),
    (
        "organizationDomain.created",
        "An organization's domain was added",
    ),
    (
        "organizationDomain.updated",
        "An organization's domain was updated",
    ),
    (
        "organizationDomain.deleted",
        "An organization's domain was deleted",
    ),
    (
        "organizationMembership.created",
        "A user joined an organization",
    ),
    (
        "organizationMembership.updated",
        "A user's organization membership changed, such as its role",
    ),
    (
        "organizationMembership.deleted",
        "A user left an organization, or was removed from it",
    ),
    (
        "organizationInvitation.created",
        "Someone was invited to an organization",
    ),
    (
        "organizationInvitation.accepted",
        "Someone accepted an organization's invitation",
    ),
    (
        "organizationInvitation.revoked",
        "An organization's invitation was revoked",
    ),
    ("role.created", "A role was created"),
    ("role.updated", "A role was updated"),
    ("role.deleted", "A role was deleted"),
    ("permission.created", "A permission was created"),
    ("permission.updated", "A permission was updated"),
    ("permission.deleted", "A permission was deleted"),
    ("directoryGroup.created", "A directory group was created"),
    ("directoryGroup.updated", "A directory group was updated"),
    ("directoryGroup.synced", "A directory group was synced"),
    ("directoryGroup.deleted", "A directory group was deleted"),
    (
        "directoryGroupMembership.created",
        "A user was added to a directory group",
    ),
    (
        "directoryGroupMembership.deleted",
        "A user was removed from a directory group",
    ),
    ("waitlistEntry.created", "Someone joined the waitlist"),
    (
        "waitlistEntry.updated",
        "A waitlist entry changed, such as its status",
    ),
    (
        "email.created",
        "An email was created (its payload may hold a sign-in code or link)",
    ),
    ("email.delivered", "An email was delivered"),
    ("email.delivery_delayed", "An email's delivery was delayed"),
    ("email.bounced", "An email bounced"),
    ("email.complained", "An email was marked as spam"),
    ("email.failed", "An email could not be sent"),
    (
        "email.suppressed",
        "An email was not sent, as its address or policy forbids it",
    ),
    (
        "sms.created",
        "A text message was created (its payload may hold a sign-in code)",
    ),
    ("subscription.created", "A billing subscription was created"),
    ("subscription.updated", "A billing subscription was updated"),
    (
        "subscription.active",
        "A billing subscription became active",
    ),
    ("subscription.pastDue", "A billing subscription is past due"),
    (
        "subscriptionItem.created",
        "A subscription item was created",
    ),
    (
        "subscriptionItem.updated",
        "A subscription item was updated",
    ),
    (
        "subscriptionItem.active",
        "A subscription item became active",
    ),
    (
        "subscriptionItem.canceled",
        "A subscription item was canceled",
    ),
    (
        "subscriptionItem.upcoming",
        "A subscription item is set to start after the current period",
    ),
    ("subscriptionItem.ended", "A subscription item ended"),
    (
        "subscriptionItem.abandoned",
        "A subscription item was abandoned",
    ),
    (
        "subscriptionItem.incomplete",
        "A subscription item is incomplete",
    ),
    (
        "subscriptionItem.pastDue",
        "A subscription item is past due",
    ),
    (
        "subscriptionItem.freeTrialEnding",
        "A subscription item's free trial is about to end",
    ),
    ("paymentAttempt.created", "A payment was attempted"),
    (
        "paymentAttempt.updated",
        "A payment attempt changed: it was paid or failed",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("clerk", env!("CARGO_PKG_VERSION"))
        .description(
            "Users, sessions, organizations, invitations, roles, waitlist, emails, text messages \
             and billing of a Clerk application. Checks svix-signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Signing secret (whsec_…) of the Clerk webhook endpoint",
            )
            .secret()
            .from_provider()
            .required(),
        );
    TYPES
        .into_iter()
        .fold(manifest, |manifest, (kind, description)| {
            manifest.event(event_name(kind), description)
        })
}

/// The name the intake writes Clerk's event type `kind` under: in snake
/// case, each capital letter lowered after a `_`, so `subscription.pastDue`
/// becomes `subscription.past_due` and `user.created` stays as it is.
#[must_use]
pub fn event_name(kind: &str) -> String {
    let mut name = String::with_capacity(kind.len() + 4);
    for c in kind.chars() {
        if c.is_ascii_uppercase() {
            name.push('_');
            name.push(c.to_ascii_lowercase());
        } else {
            name.push(c);
        }
    }
    name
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
    let Some((kind, _)) = TYPES.into_iter().find(|(kind, _)| body["type"] == *kind) else {
        return Output::ignore("the body's type is not a Clerk event the intake writes");
    };
    // `auth::check` took the request only with it.
    let id = auth::header(&input.request, "id").unwrap_or_default();
    Output::accept(vec![EventOut::new(event_name(kind), body).dedup_key(id)])
}

#[cfg(test)]
mod tests;
