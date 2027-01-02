// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The AgentRQ intake: for an AgentRQ webhook, which a workspace calls when
//! something happens in it: a task is created, completed or rejected, a
//! message arrives, a Pano doc changes, an agent session starts or ends.
//! Webhooks are per workspace, so a registration watches the workspaces
//! whose Webhooks tab holds its URL.
//!
//! Every delivery is signed as the Standard Webhooks specification says
//! ([`auth`]): the webhook has a signing secret (`whsec_` and base64), the
//! registration's `secret`, and the intake takes a request only when its
//! `webhook-signature` is right and its `webhook-timestamp` recent.
//!
//! The delivery is `{"type", "timestamp", "data"}`. `data` says where the
//! event happened and who did it (`workspaceId`, `actor`, `origin`,
//! `resourceId`) and holds what it is about, as AgentRQ's API returns it,
//! under its kind: a completed task is `data.task`. The intake writes one event,
//! named after the type ([`TYPES`]) in snake case ([`event_name`]:
//! `task.titleUpdated` becomes `task.title_updated`, as a mesher host takes
//! only lowercase names), whose payload is the delivery exactly as AgentRQ
//! sent it, its `type` unchanged; its dedup key is `webhook-id`, which AgentRQ
//! keeps across retries. A type the intake does not know is accepted and writes
//! nothing.
//!
//! Before AgentRQ saves a webhook it sends a [`VERIFICATION`] event, which
//! the endpoint must answer 2xx with its `data.challenge`. The manifest
//! declares that as a `handshake`, which the host answers itself with
//! `{"challenge": …}`, without running the intake. Should one reach the intake
//! anyway, it writes nothing.
//!
//! AgentRQ's documentation:
//! - <https://agentrq.com/features/webhooks>: the delivery (`type`,
//!   `timestamp`, `data`), the Standard Webhooks headers, retries with the
//!   same `webhook-id`, secrets rotated with the old one kept for a day.
//! - The `webhook` tool of AgentRQ's MCP server: `eventTypes`, `create` (the
//!   `webhook.verification` check, answered with `data.challenge` as the
//!   body or as `{"challenge": "…"}`), `test`.
//! - <https://github.com/agentrq/agentrq-pro/tree/main/webhook>: the add-on
//!   that sends the deliveries, its event types and what `data` holds.

mod auth;

use mesher_intake_sdk::{EventOut, HandleInput, Handshake, Input, Manifest, Output, svg_icon};
use serde_json::Value;

/// The `type` of the request AgentRQ checks an endpoint with before it saves
/// a webhook.
pub const VERIFICATION: &str = "webhook.verification";

/// AgentRQ's event types, as its deliveries' `type` names them, and what
/// each means. The intake writes each under its [`event_name`].
pub const TYPES: [(&str, &str); 42] = [
    ("task.created", "A task was created"),
    (
        "task.updated",
        "A task changed: its status, body, assignee, order, or a reply to it",
    ),
    ("task.completed", "A task was completed"),
    ("task.approved", "A task's request was approved"),
    ("task.rejected", "A task's request was rejected"),
    ("task.titleUpdated", "A task was renamed"),
    (
        "task.allowAllCommandsToggled",
        "A task's allow-all-commands switch was flipped",
    ),
    ("task.blockersUpdated", "What a task waits for changed"),
    ("task.forked", "A task was forked into a new one"),
    ("task.scheduledRunCreated", "A scheduled task started a run"),
    ("task.deleted", "A task was deleted"),
    ("message.created", "A message was added to a task"),
    ("message.updated", "A task's message changed"),
    ("workspace.updated", "The workspace's settings changed"),
    ("workspace.idReset", "The workspace's id was reset"),
    ("workspace.forked", "The workspace was forked"),
    ("workspace.merged", "A fork was merged into the workspace"),
    ("workspace.shared", "The workspace was shared with a team"),
    ("workspace.deleted", "The workspace was deleted"),
    (
        "workspace.siteShared",
        "A website's tools were shared with the workspace",
    ),
    ("workspace.siteUnshared", "A website's tools were unshared"),
    (
        "workspace.gitSyncUpdated",
        "The workspace's Git Sync settings changed",
    ),
    (
        "workspace.gitSyncPushed",
        "The workspace's skills and memory were pushed by Git Sync",
    ),
    ("pano.created", "A Pano doc was created"),
    ("pano.updated", "A Pano doc was edited"),
    ("pano.commented", "A Pano doc was commented on"),
    ("pano.fileAttached", "A file was attached to a Pano doc"),
    ("pano.linked", "A Pano doc was linked to a task"),
    ("pano.deleted", "A Pano doc was deleted"),
    ("skill.enabled", "A skill was turned on for the workspace"),
    ("skill.disabled", "A skill was turned off for the workspace"),
    ("preset.created", "A preset was added"),
    ("preset.updated", "A preset was changed"),
    ("preset.deleted", "A preset was removed"),
    ("session.created", "An agent was launched on a machine"),
    ("session.started", "A launched agent started running"),
    ("session.resumed", "An agent's session was resumed"),
    ("session.refused", "A machine refused to start an agent"),
    (
        "session.inputRequested",
        "An agent is waiting for input in its terminal",
    ),
    ("session.killed", "An agent was stopped by hand"),
    ("session.ended", "An agent's session ended"),
    (
        "webhook.tested",
        "A test event, sent from the Webhooks tab or the webhook tool",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("agentrq", env!("CARGO_PKG_VERSION"))
        .description(
            "Tasks, messages, workspaces, Pano docs, skills, presets and agent sessions of AgentRQ \
             workspaces. Checks webhook-signature (Standard Webhooks); answers \
             webhook.verification.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Signing secret (whsec_…) of the AgentRQ webhook; the same in every workspace only if pasted so",
            )
            .secret()
            .required(),
        )
        .handshake(Handshake::json(
            "/type",
            VERIFICATION,
            200,
            [("challenge", "/data/challenge")],
        ));
    TYPES
        .iter()
        .fold(manifest, |manifest, (kind, description)| {
            manifest.event(event_name(kind), *description)
        })
}

/// The name the intake writes AgentRQ's event type `kind` under: in snake
/// case, each capital letter lowered after a `_`, so `task.titleUpdated`
/// becomes `task.title_updated` and `task.created` stays as it is.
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
    let kind = body.get("type").and_then(Value::as_str).unwrap_or_default();
    if kind == VERIFICATION {
        return Output::ignore("webhook.verification is the host's handshake");
    }
    if !TYPES.iter().any(|(known, _)| *known == kind) {
        return Output::ignore("the body's type is not an AgentRQ event the intake writes");
    }
    let name = event_name(kind);
    // `auth::check` took the request only with it.
    let id = input.request.header("webhook-id").unwrap_or_default();
    Output::accept(vec![EventOut::new(name, body).dedup_key(id)])
}

#[cfg(test)]
mod tests;
