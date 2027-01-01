// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Zoho Projects intake: for the webhooks a workflow rule or a business
//! rule of Zoho Projects calls, with their **Security Settings** on. It
//! takes a request whose [`SIGNATURE_HEADER`] is the base64 HMAC-SHA256 of
//! the body under the webhook's HMAC key.
//!
//! A webhook sends the parameters a person chose for it, and none says what
//! triggered it. So each webhook is for one event, which its URL ends with
//! (`&event=task.created`, say). The signature covers the body, not the URL:
//! who holds the intake's secret URL and a signed request could send it again
//! under another event's name.
//!
//! It writes that one event. Its payload is the body as Zoho Projects sent
//! it, for the routes' tools and workflows to read; the intake reads nothing
//! in it, for its fields are the person's. Zoho's own picture of a delivery
//! is form-encoded (`task_status=Open&tasklist_name=General`), and the form
//! gives even a JSON parameter a name, so a body that is not JSON is taken
//! too: its payload is that text, as a JSON string.
//!
//! No dedup key: Zoho documents no delivery id, and says that the webhook
//! of an issue is not sent again when it fails. A request sent twice would
//! write its event twice.
//!
//! Zoho's documentation, under
//! <https://help.zoho.com/portal/en/kb/projects/settings-in-zoho-projects/>:
//! - `automation/project-automation/articles/webhook-security-hmac-signature`:
//!   the signature, with a sample, and a picture of a delivery.
//! - `automation/task-automation/articles/webhooks-for-tasks`,
//!   `automation/project-automation/articles/webhooks-for-projects`,
//!   `automation/phase-automation/articles/webhooks-for-phases` and
//!   `issue-tracker/automation/articles/issue-webhooks`: a webhook's form
//!   and limits.
//! - `automation/issue-automation/articles/workflow-rule-for-issues` and
//!   `automation/phase-automation/articles/phases-automation-concept`: the
//!   triggers of an issue's and a phase's rules.
//!
//! And of a task's and a project's:
//! - <https://help.zoho.com/portal/en/kb/projects/tasks/tasks/task-operations/articles/task-automation>
//! - <https://help.zoho.com/portal/en/kb/projects/projects/project-operations/articles/project-automation>

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::{EventOut, HandleInput, Input, Manifest, Output, svg_icon};
use sha2::Sha256;

/// The header that carries the signature.
pub const SIGNATURE_HEADER: &str = "X-ZP-WEBHOOK-SIGNATURE";

/// Why a request without the right signature is refused.
const NOT_SIGNED: &str = "X-ZP-WEBHOOK-SIGNATURE does not match: turn on the webhook's Security Settings with this HMAC key";

/// Why a request is refused when its URL does not say which event it is.
const NO_EVENT: &str = "the intake URL needs &event= and one of the intake's events, such as &event=task.created: one webhook per event";

/// Why an empty body is refused.
const NO_BODY: &str = "the body is empty: append parameters to the webhook, with the method POST";

/// The events, by the `event` query parameter that names them, with what
/// each is.
const EVENTS: [(&str, &str); 14] = [
    ("task.created", "A task was created"),
    ("task.updated", "A task was updated"),
    ("task.completed", "A task's status became a closed one"),
    ("task.deleted", "A task was deleted"),
    ("issue.created", "An issue was created"),
    ("issue.updated", "A field of an issue was updated"),
    ("issue.closed", "An issue's status became a closed one"),
    ("phase.created", "A phase (milestone) was created"),
    ("phase.updated", "A phase (milestone) was updated"),
    ("phase.deleted", "A phase (milestone) was trashed"),
    ("project.created", "A project was created"),
    ("project.updated", "A project was updated"),
    ("project.deleted", "A project was deleted"),
    (
        "comment.created",
        "A comment was added to a task, a phase or a project",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("zoho-projects", env!("CARGO_PKG_VERSION"))
        .description(
            "Tasks, issues, phases and projects created, updated, closed or deleted, and comments, from the webhooks of Zoho Projects rules. Checks X-ZP-WEBHOOK-SIGNATURE.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "hmacKey",
                "HMAC key: 16 to 128 characters, the same in the Security Settings of each webhook, whose URL ends with &event= and its event",
            )
            .secret()
            .required(),
        );
    for (name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let key = input.input_str("hmacKey").unwrap_or_default();
    let signature = request.header(SIGNATURE_HEADER).unwrap_or_default();
    if !signed(key.as_bytes(), &request.body, signature) {
        return Output::reject(NOT_SIGNED);
    }
    let event = request.query("event").unwrap_or_default();
    if !EVENTS.iter().any(|(name, _)| *name == event) {
        return Output::reject(NO_EVENT);
    }
    if request.body.is_empty() {
        return Output::reject(NO_BODY);
    }
    Output::accept(vec![EventOut::new(event, request.body_json())])
}

/// Whether `signature` is the base64 HMAC-SHA256 of `body` under `key`,
/// compared in constant time. An empty key never matches.
fn signed(key: &[u8], body: &[u8], signature: &str) -> bool {
    !key.is_empty()
        && STANDARD.decode(signature).is_ok_and(|sent| {
            Hmac::<Sha256>::new_from_slice(key)
                .is_ok_and(|mac| mac.chain_update(body).verify_slice(&sent).is_ok())
        })
}

#[cfg(test)]
mod tests;
