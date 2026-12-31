// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The CircleCI intake, for a CircleCI outbound webhook
//! (<https://circleci.com/docs/guides/integration/outbound-webhooks/>). It
//! checks `circleci-signature` (its `v1`, the HMAC-SHA256 of the body under
//! the webhook's secret token) and writes `workflow.failed`,
//! `workflow.succeeded`, `workflow.errored` and `workflow.canceled` from
//! `workflow-completed`, and `job.failed` from `job-completed`
//! (<https://circleci.com/docs/reference/outbound-webhooks-reference/>).
//! The event's payload is the webhook exactly as CircleCI sent it, for the
//! routes' tools and workflows to read; the intake only names the event.
//! Optional inputs narrow them by project and branch.

mod auth;
mod glob;
mod payload;

use mesher_intake_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::Deserialize;
use serde_json::Value;

use payload::{Body, Job};

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("circleci", env!("CARGO_PKG_VERSION"))
        .description(
            "CircleCI workflows that failed, succeeded, errored or were canceled, and failed jobs. Checks circleci-signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret token (the webhook's Secret token in CircleCI, which signs circleci-signature)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as globs on the slug such as github/my-org/* or on the name (empty is every project)",
                InputType::String,
            )
            .placeholder("github/my-org/my-project"),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/* (empty is every branch; a tag's pipeline has none)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .event("workflow.failed", "A workflow completed failed")
        .event("workflow.succeeded", "A workflow completed successfully")
        .event("workflow.errored", "A workflow completed with an error")
        .event("workflow.canceled", "A workflow was canceled")
        .event("job.failed", "A job completed failed")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request) {
        return Output::reject(reason);
    }
    let Ok(delivery) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(body) = Body::deserialize(&delivery) else {
        return Output::ignore("the body is not a CircleCI outbound webhook");
    };
    let project = &body.project;
    let projects = input.input_strs("projects");
    if !(watched(&project.slug, &projects) || watched(&project.name, &projects))
        || !watched(body.pipeline.branch(), &input.input_strs("branches"))
    {
        return Output::accept(Vec::new());
    }
    // A ping, a status that needs nothing or another event fires nothing.
    let event = match body.kind.as_str() {
        "workflow-completed" => workflow_completed(&body),
        "job-completed" => body.job.as_ref().and_then(|job| job_failed(job, &body)),
        _ => None,
    };
    let Some((name, key)) = event else {
        return Output::accept(Vec::new());
    };
    Output::accept(vec![EventOut::new(name, delivery).dedup_key(key)])
}

/// The name and key against duplicates of the event of a workflow that
/// completed failed, successfully, with an error or canceled.
fn workflow_completed(body: &Body) -> Option<(&'static str, String)> {
    let workflow = &body.workflow;
    let name = match workflow.status.as_str() {
        "failed" => "workflow.failed",
        "success" => "workflow.succeeded",
        "error" => "workflow.errored",
        "canceled" => "workflow.canceled",
        _ => return None,
    };
    Some((
        name,
        dedup_key(body, "workflow", &workflow.id, &workflow.status),
    ))
}

/// The name and key against duplicates of the event of a job that
/// completed failed.
fn job_failed(job: &Job, body: &Body) -> Option<(&'static str, String)> {
    if job.status != "failed" {
        return None;
    }
    Some(("job.failed", dedup_key(body, "job", &job.id, &job.status)))
}

/// The event's id, which the docs give to deduplicate requests, else what
/// it is about and its status.
fn dedup_key(body: &Body, what: &str, id: &str, status: &str) -> String {
    if body.id.is_empty() {
        format!("{what} {id} {status}")
    } else {
        body.id.clone()
    }
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched(name: &str, globs: &[&str]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob, name))
}

#[cfg(test)]
mod tests;
