// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Snyk intake, for an organization's webhook (Snyk's Webhooks API, in
//! beta: <https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/webhooks-apis/about-webhooks>,
//! created with <https://docs.snyk.io/developer-tools/snyk-api/reference/webhooks-v1>).
//! It checks `X-Hub-Signature` (`sha256=` and the hex HMAC-SHA256 of the
//! body under the webhook's secret,
//! <https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/webhooks-apis/validation-and-versioning-of-payloads>)
//! and reads the event in `X-Snyk-Event` and the payloads
//! <https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/webhooks-apis/webhooks>
//! documents: a `project_snapshot/v0` (a test of a project) writes
//! `issues.found` for its new issues and `issues.removed` for those it no
//! longer found, at or above a severity; `ping/v0` is taken and writes
//! nothing. Each event's payload is the whole body exactly as Snyk sent it
//! (both events of one test carry the same body), for the routes' tools and
//! workflows to read; the intake only names the event and gives it a dedup
//! key (the project, the snapshot's time and the event's name). Optional
//! inputs narrow them by organization and project.

mod glob;
mod payload;

use mesher_intake_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::Deserialize;
use serde_json::Value;

use payload::{Issue, Snapshot};

/// Snyk's severities, lowest first.
const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("snyk", env!("CARGO_PKG_VERSION"))
        .description("Snyk issues found or removed by a project's test. Checks X-Hub-Signature.")
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Webhook secret (the secret given when the Snyk webhook was created)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::string(
                "minSeverity",
                "Lowest severity to report: low, medium, high or critical (empty is low)",
            )
            .placeholder("high"),
        )
        .input(
            Input::array(
                "organizations",
                "Organizations, as slugs, names or ids, globs such as team-* (empty is all)",
                InputType::String,
            )
            .placeholder("my-org"),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as names or ids, globs such as my-org/* (empty is all)",
                InputType::String,
            )
            .placeholder("snyk/goof"),
        )
        .event(
            "issues.found",
            "A test of a project found new issues at or above the severity",
        )
        .event(
            "issues.removed",
            "A test of a project no longer found issues at or above the severity",
        )
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signed = request
        .header("x-hub-signature")
        .and_then(|header| header.strip_prefix("sha256="))
        .is_some_and(|signature| {
            mesher_intake_sdk::valid_hmac_sha256(secret.as_bytes(), &request.body, signature)
        });
    if !signed {
        return Output::reject("X-Hub-Signature is not sha256= the body's HMAC under the secret");
    }
    let minimum = input.input_str("minSeverity").unwrap_or_default().trim();
    let Some(minimum) = severity_rank(minimum).or(minimum.is_empty().then_some(0)) else {
        return Output::reject("minSeverity is not low, medium, high or critical");
    };
    let event = request.header("x-snyk-event").unwrap_or_default();
    // `ping/v0` and any other event write nothing.
    match event.split_once('/') {
        Some(("project_snapshot", "v0")) => {}
        Some(("project_snapshot", _)) => {
            return Output::ignore(format!(
                "{event} is not a payload version this intake reads"
            ));
        }
        _ => return Output::accept(Vec::new()),
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(snapshot) = Snapshot::deserialize(&body) else {
        return Output::ignore("the body is not a Snyk project_snapshot payload");
    };
    let (project, org) = (&snapshot.project, &snapshot.org);
    if !watched(
        &[&org.slug, &org.name, &org.id],
        &input.input_strs("organizations"),
    ) || !watched(&[&project.name, &project.id], &input.input_strs("projects"))
    {
        return Output::accept(Vec::new());
    }
    // The snapshot's time names it; a delivery header stands in when the
    // body has none.
    let tested = [
        project.last_tested_date.as_str(),
        request.header("x-snyk-timestamp").unwrap_or_default(),
        request.header("x-snyk-transport-id").unwrap_or_default(),
    ]
    .into_iter()
    .find(|value| !value.is_empty())
    .unwrap_or_default();
    let found = kept(
        snapshot.new_issues.iter().filter(|issue| !issue.is_ignored),
        minimum,
    );
    let removed = kept(snapshot.removed_issues.iter(), minimum);
    let fired: Vec<&str> = [("issues.found", found), ("issues.removed", removed)]
        .into_iter()
        .filter_map(|(name, fires)| fires.then_some(name))
        .collect();
    // Each event carries the whole body: a copy for all but the last.
    let Some((name, rest)) = fired.split_last() else {
        return Output::accept(Vec::new());
    };
    let event = |name: &str, payload: Value| {
        EventOut::new(name, payload).dedup_key(format!("{} {tested} {name}", project.id))
    };
    let mut events: Vec<EventOut> = rest.iter().map(|name| event(name, body.clone())).collect();
    events.push(event(name, body));
    Output::accept(events)
}

/// Whether one of `issues` is at or above `minimum`. A severity Snyk does
/// not document counts as `low`.
fn kept<'a>(mut issues: impl Iterator<Item = &'a Issue>, minimum: usize) -> bool {
    issues.any(|issue| rank(issue) >= minimum)
}

/// Where `severity` is in [`SEVERITIES`], ignoring case.
fn severity_rank(severity: &str) -> Option<usize> {
    SEVERITIES
        .iter()
        .position(|known| known.eq_ignore_ascii_case(severity))
}

/// The issue's severity rank, `low`'s when Snyk sent another.
fn rank(issue: &Issue) -> usize {
    severity_rank(&issue.data.severity).unwrap_or_default()
}

/// Whether one of `names` matches one of `globs`, ignoring case; none
/// watches everything.
fn watched(names: &[&str], globs: &[&str]) -> bool {
    globs.is_empty()
        || globs.iter().any(|glob| {
            let glob = glob.to_lowercase();
            names
                .iter()
                .any(|name| !name.is_empty() && glob::matches(&glob, &name.to_lowercase()))
        })
}

#[cfg(test)]
mod tests;
