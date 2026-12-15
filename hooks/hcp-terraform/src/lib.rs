// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The HCP Terraform hook, for a workspace or project notification
//! configuration with the generic (webhook) destination
//! (<https://developer.hashicorp.com/terraform/cloud-docs/workspaces/settings/notifications>,
//! <https://developer.hashicorp.com/terraform/cloud-docs/api-docs/notification-configurations/workspace>).
//! It checks `X-TFE-Notification-Signature`, the hex HMAC-SHA512 of the body
//! under the configuration's token
//! (<https://developer.hashicorp.com/terraform/cloud-docs/api-docs/notification-configurations#notification-authenticity>),
//! and writes events for a run that errored, was canceled, needs attention
//! or completed, and a health assessment that found drift, failed checks or
//! failed. The event's payload is the notification exactly as HCP Terraform
//! sent it, for the routes' tools and workflows to read; the hook only names
//! the event and gives it a subject. A run notification's body carries a
//! list, `notifications`, and the hook writes one event per item of
//! interest: its payload is the whole body with `notifications` cut down to
//! that one item, every other field as sent. The
//! verification request (`trigger` `verification`) and other notifications
//! are accepted and write nothing. Optional inputs narrow them by
//! organization and workspace. The same `.wasm` runs on mesher.sh and
//! `AgentRQ`; Terraform Enterprise sends the same notifications.

mod glob;
mod payload;

use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha512;

use payload::{Body, Details, RunNotification};

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("hcp-terraform", env!("CARGO_PKG_VERSION"))
        .description(
            "HCP Terraform and Terraform Enterprise runs that errored, were canceled, need attention or completed, and health assessments that found drift or failed checks. Checks X-TFE-Notification-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token (the notification configuration's Token, which signs X-TFE-Notification-Signature)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "organizations",
                "Organizations, as name globs (empty is every organization)",
                InputType::String,
            )
            .placeholder("acme-org"),
        )
        .input(
            Input::array(
                "workspaces",
                "Workspaces, as name globs such as prod-* (empty is every workspace)",
                InputType::String,
            )
            .placeholder("prod-*"),
        )
        .event("run.errored", "A run errored")
        .event("run.canceled", "A run was canceled")
        .event(
            "run.needs_attention",
            "A run needs attention: plan or apply approval, or a policy override",
        )
        .event("run.completed", "A run completed")
        .event("assessment.drifted", "A health assessment found drift")
        .event(
            "assessment.check_failed",
            "Continuous validation checks failed",
        )
        .event("assessment.failed", "A health assessment failed")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let token = input.input_str("token").unwrap_or_default();
    let Some(signature) = request.header("x-tfe-notification-signature") else {
        return Output::reject("X-TFE-Notification-Signature is missing");
    };
    if !signed(token.as_bytes(), &request.body, signature) {
        return Output::reject(
            "X-TFE-Notification-Signature is not the body's HMAC-SHA512 under the token",
        );
    }
    let Ok(mut delivery) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(body) = Body::deserialize(&delivery) else {
        return Output::ignore("the body is not an HCP Terraform notification");
    };
    let filters = Filters {
        organizations: input.input_strs("organizations"),
        workspaces: input.input_strs("workspaces"),
    };
    let events = if body.trigger_scope == "assessment" {
        assessment(&body.trigger, &body.details, &filters)
            .map(|(name, subject, key)| {
                EventOut::new(name, delivery)
                    .subject(&subject)
                    .dedup_key(key)
            })
            .into_iter()
            .collect()
    } else if filters.watch(&body.organization_name, &body.workspace_name) {
        // The body without its notifications, given back one item at a time.
        let items = match delivery
            .as_object_mut()
            .and_then(|object| object.remove("notifications"))
        {
            Some(Value::Array(items)) => items,
            _ => Vec::new(),
        };
        body.notifications
            .iter()
            .zip(items)
            .filter_map(|(notification, item)| {
                let (name, subject, key) = run(&body, notification)?;
                let mut payload = delivery.clone();
                payload["notifications"] = Value::Array(vec![item]);
                Some(
                    EventOut::new(name, payload)
                        .subject(&subject)
                        .dedup_key(key),
                )
            })
            .take(MAX_EVENTS)
            .collect()
    } else {
        Vec::new()
    };
    Output::accept(events)
}

/// The most events one delivery writes.
const MAX_EVENTS: usize = 32;

/// Whether `header` is the hex HMAC-SHA512 of `body` under `token`, as the
/// docs' Ruby example computes it, compared in constant time. An empty token
/// never matches.
fn signed(token: &[u8], body: &[u8], header: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let mut mac = Hmac::<Sha512>::new_from_slice(token).expect("HMAC takes a key of any length");
    mac.update(body);
    let expected = hex(&mac.finalize().into_bytes());
    equal(
        expected.as_bytes(),
        header.trim().to_ascii_lowercase().as_bytes(),
    )
}

/// `bytes` as lower-case hex.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    text
}

/// The registration's organization and workspace globs.
struct Filters<'a> {
    organizations: Vec<&'a str>,
    workspaces: Vec<&'a str>,
}

impl Filters<'_> {
    fn watch(&self, organization: &str, workspace: &str) -> bool {
        watched(organization, &self.organizations) && watched(workspace, &self.workspaces)
    }
}

/// The name, subject and key against duplicates of one run notification's
/// event, chosen by the configured trigger that fired (`trigger_type`), else
/// by the run's state (`trigger`).
fn run(body: &Body, notification: &RunNotification) -> Option<(&'static str, String, String)> {
    let key = if notification.trigger_type.is_empty() {
        &notification.trigger
    } else {
        &notification.trigger_type
    };
    let (name, verb) = match key.as_str() {
        "run:errored" if notification.run_status == "canceled" => ("run.canceled", "was canceled"),
        "run:errored" | "run:run_errored" => ("run.errored", "errored"),
        "run:run_canceled" => ("run.canceled", "was canceled"),
        "run:needs_attention" | "run:pending_apply_approval" | "run:policy_override_required" => {
            ("run.needs_attention", "needs attention")
        }
        "run:completed" => ("run.completed", "completed"),
        _ => return None,
    };
    Some((
        name,
        format!("HCP Terraform {}: run {verb}", body.workspace_name),
        format!("run/{}/{key}/{}", body.run_id, notification.run_updated_at),
    ))
}

/// The name, subject and key against duplicates of a health assessment
/// notification's event.
fn assessment(
    trigger: &str,
    details: &Details,
    filters: &Filters,
) -> Option<(&'static str, String, String)> {
    if !filters.watch(&details.organization_name, &details.workspace_name) {
        return None;
    }
    let (name, verb) = match trigger {
        "assessment:drifted" => ("assessment.drifted", "drift detected"),
        "assessment:check_failure" => ("assessment.check_failed", "checks failed"),
        "assessment:failed" => ("assessment.failed", "health assessment failed"),
        _ => return None,
    };
    Some((
        name,
        format!("HCP Terraform {}: {verb}", details.workspace_name),
        format!("assessment/{}/{trigger}", details.new_assessment_result.id),
    ))
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched(name: &str, globs: &[&str]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob, name))
}

#[cfg(test)]
mod tests;
