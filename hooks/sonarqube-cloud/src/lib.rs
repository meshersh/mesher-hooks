// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The SonarQube Cloud hook: for a webhook of a SonarQube Cloud project or
//! organization, which SonarQube Cloud calls when a project analysis is
//! complete, and when an issue update changes a quality gate status. With a
//! secret, SonarQube Cloud signs each call: [`SIGNATURE_HEADER`] holds the
//! lower-case hex HMAC-SHA256 of the body, keyed with the secret. The hook
//! takes a request only when that signature matches, compared in constant
//! time.
//!
//! It writes one event for the quality gate result: a quality gate that
//! failed (`qualityGate.status` `ERROR`) or passed (`OK`), and an analysis
//! whose background task failed (`status` `FAILED`). Any other status (a
//! canceled task; a quality gate `WARN`, or `NONE` for a project without
//! one) is accepted and writes nothing. The event's payload is the webhook
//! call's body exactly as SonarQube Cloud sent it, for the routes' tools and
//! workflows to read; the hook only names the event and gives it a subject
//! (the project's name, else its key). The background task's `taskId` keeps a
//! retried call from firing twice, as the docs say; a call for an issue
//! update has none, so it has no key. A registration may watch some
//! projects only, by key.
//!
//! The `X-SonarQube-Project` header (the project's key, also in the body) is
//! not read.
//!
//! SonarQube Cloud's documentation:
//! - <https://docs.sonarsource.com/sonarqube-cloud/discovering-sonarcloud/integrations/webhooks/>:
//!   when a webhook is called, the HTTP call, the payload and its example,
//!   HMAC protection, retries, and `taskId` as the key of a duplicate.
//! - <https://docs.sonarsource.com/sonarqube-cloud/managing-your-projects/administering-your-projects/integrations/webhooks/>:
//!   a project's webhooks, the `X-Sonar-Webhook-HMAC-SHA256` header and how
//!   to check it, and the `sonar.analysis.*` properties of the payload.
//! - <https://docs.sonarsource.com/sonarqube-cloud/administering-sonarcloud/integrations/webhooks/>:
//!   the same for an organization's webhooks.
//! - <https://sonarcloud.io/web_api/api/qualitygates/project_status> and
//!   <https://sonarcloud.io/web_api/api/ce/activity>: the quality gate
//!   statuses (`OK`, `WARN`, `ERROR`, `NONE`) and the background task
//!   statuses (`SUCCESS`, `FAILED`, `CANCELED`, …).

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

/// The header that carries the signature of the body.
pub const SIGNATURE_HEADER: &str = "x-sonar-webhook-hmac-sha256";

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("sonarqube-cloud", env!("CARGO_PKG_VERSION"))
        .description(
            "Quality gates: failed, passed; analyses that failed. \
             Checks the X-Sonar-Webhook-HMAC-SHA256 of a SonarQube Cloud webhook.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret: the same value as the webhook's Secret")
                .secret()
                .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project keys (empty is every project)",
                InputType::String,
            )
            .placeholder("my-org_my-project"),
        )
        .event(
            "quality_gate.failed",
            "A project's quality gate failed, after an analysis or an issue update",
        )
        .event(
            "quality_gate.passed",
            "A project's quality gate passed, after an analysis or an issue update",
        )
        .event(
            "analysis.failed",
            "A project analysis failed in SonarQube Cloud (its background task)",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = input.request.header(SIGNATURE_HEADER).unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &input.request.body, signature.trim()) {
        return Output::reject("x-sonar-webhook-hmac-sha256 does not match the webhook secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let call = Call::read(&body);
    let Some(kind) = call.kind() else {
        return Output::accept(Vec::new());
    };
    let projects = input.input_strs("projects");
    if !projects.is_empty() && !projects.iter().any(|key| key.trim() == call.key) {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![call.event(kind, body)])
}

/// What a call is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    GateFailed,
    GatePassed,
    AnalysisFailed,
}

/// `value` as text: a string trimmed, a number or a boolean as written.
fn text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

/// What the hook reads of a webhook call. A field missing, or neither a
/// string, a number nor a boolean, is empty.
#[derive(Debug)]
struct Call {
    task_id: String,
    /// The background task's status.
    status: String,
    key: String,
    name: String,
    gate_status: String,
}

impl Call {
    fn read(body: &Value) -> Self {
        let project = body.get("project");
        Self {
            task_id: text(body.get("taskId")),
            status: text(body.get("status")),
            key: text(project.and_then(|p| p.get("key"))),
            name: text(project.and_then(|p| p.get("name"))),
            gate_status: text(body.get("qualityGate").and_then(|g| g.get("status"))),
        }
    }

    /// What the call is about: the background task when it failed, else the
    /// quality gate.
    fn kind(&self) -> Option<Kind> {
        match self.status.as_str() {
            "FAILED" => Some(Kind::AnalysisFailed),
            "" | "SUCCESS" => match self.gate_status.as_str() {
                "ERROR" => Some(Kind::GateFailed),
                "OK" => Some(Kind::GatePassed),
                _ => None,
            },
            _ => None,
        }
    }

    /// The event of the call, of `kind`, with `body` as its payload.
    fn event(self, kind: Kind, body: Value) -> EventOut {
        let project = match (self.name.is_empty(), self.key.is_empty()) {
            (false, _) => self.name,
            (true, false) => self.key,
            (true, true) => "a project".to_owned(),
        };
        let (name, what) = match kind {
            Kind::GateFailed => ("quality_gate.failed", "quality gate failed"),
            Kind::GatePassed => ("quality_gate.passed", "quality gate passed"),
            Kind::AnalysisFailed => ("analysis.failed", "analysis failed"),
        };
        let event =
            EventOut::new(name, body).subject(&format!("SonarQube Cloud {what}: {project}"));
        if self.task_id.is_empty() {
            event
        } else {
            // The docs' key of a duplicate: the same in every delivery for
            // the task.
            event.dedup_key(self.task_id)
        }
    }
}

#[cfg(test)]
mod tests;
