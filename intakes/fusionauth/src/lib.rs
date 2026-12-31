// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The FusionAuth intake: for a webhook of a FusionAuth instance that signs its
//! events with an HMAC key ([`auth`]).
//!
//! The delivery is `{"event": {"type", "id", "createInstant", …}}`. The intake
//! takes every event type FusionAuth documents ([`TYPES`]) and writes one
//! event for each under FusionAuth's own name, but for three pairs that share
//! one, as a manifest takes at most 64 events ([`EVENTS`]). Its payload is the
//! delivery exactly as FusionAuth sent it, whose `event.type` names the type.
//! Its dedup key is the event's `id`. Any other type (such as `test`) is
//! accepted and writes nothing.
//!
//! FusionAuth's documentation:
//! - <https://fusionauth.io/docs/events>: the webhook and the tenant's event
//!   settings.
//! - <https://fusionauth.io/docs/events/webhooks/signing>: the signature.
//! - <https://fusionauth.io/docs/events/reference>: every event type, with an
//!   example; and `EventType` of FusionAuth's Java client, which also names
//!   the two-factor ones:
//!   <https://github.com/FusionAuth/fusionauth-java-client/blob/main/src/main/java/io/fusionauth/domain/event/EventType.java>.

mod auth;

use mesher_intake_sdk::{EventOut, HandleInput, Input, Manifest, Output, svg_icon};
use serde_json::Value;

/// The events the intake writes, and what each means.
pub const EVENTS: [(&str, &str); 64] = [
    (
        "user.create",
        "A user is being created: FusionAuth has not saved it yet",
    ),
    ("user.create.complete", "A user was created"),
    (
        "user.update",
        "A user is being updated: FusionAuth has not saved it yet",
    ),
    ("user.update.complete", "A user was updated"),
    (
        "user.delete",
        "A user is being deleted: FusionAuth has not saved it yet",
    ),
    ("user.delete.complete", "A user was deleted"),
    ("user.bulk.create", "Users were imported in bulk"),
    ("user.deactivate", "A user was deactivated"),
    ("user.reactivate", "A user was reactivated"),
    (
        "user.action",
        "A moderator took an action on a user, or it changed or ended",
    ),
    ("user.login.success", "A user signed in"),
    (
        "user.login.failed",
        "A user failed to sign in: wrong credentials",
    ),
    (
        "user.login.new-device",
        "A user signed in from a new device",
    ),
    (
        "user.login.suspicious",
        "A user signed in, and FusionAuth finds it suspicious",
    ),
    (
        "user.login_id.duplicate",
        "A user was given an email address, phone number or username already in use",
    ),
    (
        "user.two-factor.challenge",
        "A user was asked for a two-factor code",
    ),
    (
        "user.two-factor.success",
        "A user gave a right two-factor code",
    ),
    (
        "user.two-factor.failed-attempt",
        "A user gave a wrong two-factor code",
    ),
    (
        "user.two-factor.method.add",
        "A user added a two-factor method",
    ),
    (
        "user.two-factor.method.remove",
        "A user removed a two-factor method",
    ),
    (
        "user.password.breach",
        "A user's password was found in a breach",
    ),
    (
        "user.password.reset.send",
        "A user was sent a password reset",
    ),
    (
        "user.password.reset.start",
        "A user started to reset their password",
    ),
    ("user.password.reset.success", "A user reset their password"),
    ("user.password.update", "A user's password was changed"),
    ("user.email.update", "A user's email address was changed"),
    ("user.email.verified", "A user verified their email address"),
    (
        "user.identity.update",
        "A user's phone number was added, changed or removed",
    ),
    (
        "user.identity.verified",
        "A user's email address or phone number was verified",
    ),
    (
        "user.identity-provider.changed",
        "A user was linked to an identity provider, or unlinked from it",
    ),
    (
        "user.registration.create",
        "A user's registration for an application is being created: FusionAuth has not saved it yet",
    ),
    (
        "user.registration.create.complete",
        "A user's registration for an application was created",
    ),
    (
        "user.registration.update",
        "A user's registration for an application is being updated: FusionAuth has not saved it yet",
    ),
    (
        "user.registration.update.complete",
        "A user's registration for an application was updated",
    ),
    (
        "user.registration.delete",
        "A user's registration for an application is being deleted: FusionAuth has not saved it yet",
    ),
    (
        "user.registration.delete.complete",
        "A user's registration for an application was deleted",
    ),
    (
        "user.registration.verified",
        "A user verified their registration",
    ),
    (
        "group.create",
        "A group is being created: FusionAuth has not saved it yet",
    ),
    ("group.create.complete", "A group was created"),
    (
        "group.update",
        "A group is being updated: FusionAuth has not saved it yet",
    ),
    ("group.update.complete", "A group was updated"),
    (
        "group.delete",
        "A group is being deleted: FusionAuth has not saved it yet",
    ),
    ("group.delete.complete", "A group was deleted"),
    (
        "group.member.add",
        "Users are being added to a group: FusionAuth has not saved it yet",
    ),
    ("group.member.add.complete", "Users were added to a group"),
    (
        "group.member.update",
        "A group's members are being changed: FusionAuth has not saved it yet",
    ),
    (
        "group.member.update.complete",
        "A group's members were changed",
    ),
    (
        "group.member.remove",
        "Users are being removed from a group: FusionAuth has not saved it yet",
    ),
    (
        "group.member.remove.complete",
        "Users were removed from a group",
    ),
    (
        "entity.create",
        "An entity is being created: FusionAuth has not saved it yet",
    ),
    ("entity.create.complete", "An entity was created"),
    (
        "entity.update",
        "An entity is being updated: FusionAuth has not saved it yet",
    ),
    ("entity.update.complete", "An entity was updated"),
    (
        "entity.delete",
        "An entity is being deleted: FusionAuth has not saved it yet",
    ),
    ("entity.delete.complete", "An entity was deleted"),
    (
        "jwt.refresh",
        "A refresh token was exchanged for an access token (the payload holds both)",
    ),
    (
        "jwt.refresh-token.revoke",
        "One or more refresh tokens were revoked",
    ),
    (
        "jwt.public-key.update",
        "The public keys that check tokens may have changed",
    ),
    (
        "token.exchange",
        "A token exchange was attempted: FusionAuth has not answered it yet",
    ),
    (
        "token.exchange.complete",
        "A token exchange attempt was recorded, successful or not",
    ),
    (
        "cimd.registration",
        "A client was registered from its metadata document (CIMD), or could not be",
    ),
    ("audit-log.create", "An audit log entry was written"),
    (
        "event-log.create",
        "An event log entry was written, such as an error",
    ),
    ("kickstart.success", "Kickstart completed"),
];

/// FusionAuth's event types, as its deliveries' `event.type` names them, and
/// the event of [`EVENTS`] each is written as.
pub const TYPES: [(&str, &str); 67] = [
    ("user.create", "user.create"),
    ("user.create.complete", "user.create.complete"),
    ("user.update", "user.update"),
    ("user.update.complete", "user.update.complete"),
    ("user.delete", "user.delete"),
    ("user.delete.complete", "user.delete.complete"),
    ("user.bulk.create", "user.bulk.create"),
    ("user.deactivate", "user.deactivate"),
    ("user.reactivate", "user.reactivate"),
    ("user.action", "user.action"),
    ("user.login.success", "user.login.success"),
    ("user.login.failed", "user.login.failed"),
    ("user.login.new-device", "user.login.new-device"),
    ("user.login.suspicious", "user.login.suspicious"),
    ("user.loginId.duplicate.create", "user.login_id.duplicate"),
    ("user.loginId.duplicate.update", "user.login_id.duplicate"),
    ("user.two-factor.challenge", "user.two-factor.challenge"),
    ("user.two-factor.success", "user.two-factor.success"),
    (
        "user.two-factor.failed-attempt",
        "user.two-factor.failed-attempt",
    ),
    ("user.two-factor.method.add", "user.two-factor.method.add"),
    (
        "user.two-factor.method.remove",
        "user.two-factor.method.remove",
    ),
    ("user.password.breach", "user.password.breach"),
    ("user.password.reset.send", "user.password.reset.send"),
    ("user.password.reset.start", "user.password.reset.start"),
    ("user.password.reset.success", "user.password.reset.success"),
    ("user.password.update", "user.password.update"),
    ("user.email.update", "user.email.update"),
    ("user.email.verified", "user.email.verified"),
    ("user.identity.update", "user.identity.update"),
    ("user.identity.verified", "user.identity.verified"),
    (
        "user.identity-provider.link",
        "user.identity-provider.changed",
    ),
    (
        "user.identity-provider.unlink",
        "user.identity-provider.changed",
    ),
    ("user.registration.create", "user.registration.create"),
    (
        "user.registration.create.complete",
        "user.registration.create.complete",
    ),
    ("user.registration.update", "user.registration.update"),
    (
        "user.registration.update.complete",
        "user.registration.update.complete",
    ),
    ("user.registration.delete", "user.registration.delete"),
    (
        "user.registration.delete.complete",
        "user.registration.delete.complete",
    ),
    ("user.registration.verified", "user.registration.verified"),
    ("group.create", "group.create"),
    ("group.create.complete", "group.create.complete"),
    ("group.update", "group.update"),
    ("group.update.complete", "group.update.complete"),
    ("group.delete", "group.delete"),
    ("group.delete.complete", "group.delete.complete"),
    ("group.member.add", "group.member.add"),
    ("group.member.add.complete", "group.member.add.complete"),
    ("group.member.update", "group.member.update"),
    (
        "group.member.update.complete",
        "group.member.update.complete",
    ),
    ("group.member.remove", "group.member.remove"),
    (
        "group.member.remove.complete",
        "group.member.remove.complete",
    ),
    ("entity.create", "entity.create"),
    ("entity.create.complete", "entity.create.complete"),
    ("entity.update", "entity.update"),
    ("entity.update.complete", "entity.update.complete"),
    ("entity.delete", "entity.delete"),
    ("entity.delete.complete", "entity.delete.complete"),
    ("jwt.refresh", "jwt.refresh"),
    ("jwt.refresh-token.revoke", "jwt.refresh-token.revoke"),
    ("jwt.public-key.update", "jwt.public-key.update"),
    ("token.exchange", "token.exchange"),
    ("token.exchange.complete", "token.exchange.complete"),
    ("cimd.registration.success", "cimd.registration"),
    ("cimd.registration.failed", "cimd.registration"),
    ("audit-log.create", "audit-log.create"),
    ("event-log.create", "event-log.create"),
    ("kickstart.success", "kickstart.success"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("fusionauth", env!("CARGO_PKG_VERSION"))
        .description(
            "Users, logins, two-factor, passwords, registrations, groups, entities and tokens of \
             a FusionAuth instance. Checks X-FusionAuth-Signature-JWT.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret of the HMAC key (Key Master) the FusionAuth webhook signs its events with",
            )
            .secret()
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
    if let Err(why) = auth::check(secret, &input.request) {
        return Output::reject(why);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let sent = &body["event"];
    let Some((_, name)) = TYPES.into_iter().find(|(kind, _)| sent["type"] == *kind) else {
        return Output::ignore("the body's event.type is not a FusionAuth event the intake writes");
    };
    let id = sent["id"].as_str().unwrap_or_default().to_owned();
    let event = EventOut::new(name, body);
    Output::accept(vec![if id.is_empty() {
        event
    } else {
        event.dedup_key(id)
    }])
}

#[cfg(test)]
mod tests;
