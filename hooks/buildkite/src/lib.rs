// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Buildkite hook, for a Buildkite Pipelines webhook
//! (<https://buildkite.com/docs/apis/webhooks/pipelines.md>). It checks
//! `X-Buildkite-Signature` (an HMAC-SHA256 of a timestamp and the body,
//! within five minutes) or `X-Buildkite-Token`, whichever the webhook
//! sends, and writes `build.failed`, `build.passed` and `build.canceled`
//! from `build.finished`
//! (<https://buildkite.com/docs/apis/webhooks/pipelines/build-events.md>),
//! and `job.failed` from `job.finished`
//! (<https://buildkite.com/docs/apis/webhooks/pipelines/job-events.md>).
//! The event's payload is the webhook exactly as Buildkite sent it, for the
//! routes' tools and workflows to read; the hook only names the event and
//! gives it a subject.
//! Optional inputs narrow them by pipeline and branch. The same `.wasm` runs
//! on mesher.sh and `AgentRQ`.

mod auth;
mod glob;
mod payload;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::Deserialize;
use serde_json::Value;

use payload::{Build, Job, Pipeline, Webhook};

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("buildkite", env!("CARGO_PKG_VERSION"))
        .description(
            "Buildkite builds that failed, passed or were canceled, and failed jobs. Checks X-Buildkite-Signature or X-Buildkite-Token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Webhook token (the webhook's Token in Buildkite, sent as X-Buildkite-Signature or X-Buildkite-Token)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "pipelines",
                "Pipelines, as slug globs such as deploy-* (empty is every pipeline)",
                InputType::String,
            )
            .placeholder("my-pipeline"),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/* (empty is every branch)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .event("build.failed", "A build finished failed")
        .event("build.passed", "A build finished passed")
        .event("build.canceled", "A build finished canceled")
        .event("job.failed", "A job finished failed or timed out")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let token = input.input_str("token").unwrap_or_default();
    if let Err(reason) = auth::check(token, request, &input.now) {
        return Output::reject(reason);
    }
    let Ok(delivery) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&delivery) else {
        return Output::ignore("the body is not a Buildkite pipelines webhook");
    };
    let (build, pipeline) = (&webhook.build, &webhook.pipeline);
    if !watched(&pipeline.slug, &input.input_strs("pipelines"))
        || !watched(&build.branch, &input.input_strs("branches"))
    {
        return Output::accept(Vec::new());
    }
    // A ping, a build or job not finished, or one that needs nothing,
    // fires nothing.
    let event = match webhook.event.as_str() {
        "build.finished" => finished(build, pipeline),
        "job.finished" => webhook
            .job
            .as_ref()
            .and_then(|job| job_failed(job, build, pipeline)),
        _ => None,
    };
    let Some((name, subject, key)) = event else {
        return Output::accept(Vec::new());
    };
    Output::accept(vec![
        EventOut::new(name, delivery)
            .subject(&subject)
            .dedup_key(key),
    ])
}

/// The name, subject and key against duplicates of the event of a build
/// that finished passed, failed or canceled. A build waiting on a block
/// step also finishes, `blocked`, keeping its last state: it fires nothing.
fn finished(build: &Build, pipeline: &Pipeline) -> Option<(&'static str, String, String)> {
    if build.blocked {
        return None;
    }
    let (name, verb) = match build.state.as_str() {
        "failed" => ("build.failed", "failed"),
        "passed" => ("build.passed", "passed"),
        "canceled" => ("build.canceled", "was canceled"),
        _ => return None,
    };
    Some((
        name,
        format!(
            "Buildkite {} #{} {verb} on {}",
            pipeline.name, build.number, build.branch
        ),
        format!("build {} {}", build.id, build.state),
    ))
}

/// The name, subject and key against duplicates of the event of a job that
/// finished failed or timed out, unless its step lets it fail
/// (`soft_failed`).
fn job_failed(
    job: &Job,
    build: &Build,
    pipeline: &Pipeline,
) -> Option<(&'static str, String, String)> {
    let verb = match job.state.as_str() {
        "failed" => "failed",
        "timed_out" => "timed out",
        _ => return None,
    };
    if job.soft_failed {
        return None;
    }
    Some((
        "job.failed",
        format!(
            "Buildkite {} #{}: {} {verb}",
            pipeline.name,
            build.number,
            job.label()
        ),
        format!("job {} {}", job.id, job.state),
    ))
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched(name: &str, globs: &[&str]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob, name))
}

#[cfg(test)]
mod tests;
