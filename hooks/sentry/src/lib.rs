// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Sentry hook: for a Sentry integration's webhooks. It takes a request
//! whose `Sentry-Hook-Signature` is the HMAC-SHA256 of its body under the
//! integration's client secret, and writes an event for an issue created,
//! unresolved (and then also regressed or escalating, when its substatus
//! says so), assigned, resolved or archived; an error; an issue alert or an
//! activity alert fired; a metric alert gone critical, to warning or
//! resolved; a comment on an issue added or edited; or a Seer run that found
//! a root cause, proposed a fix, opened pull requests, stopped or failed.
//! The event's payload is the delivery exactly as Sentry sent it, for the
//! routes' tools and workflows to read; the hook only names the event and
//! gives it a subject. An issue regressed or escalating writes two events,
//! `issue.unresolved` and `issue.regressed` or `issue.escalating`, each with
//! the whole delivery. `Request-ID` keeps a delivery sent twice from firing
//! twice. A registration may watch some projects only; anything else is
//! accepted and writes nothing.
//!
//! It began as a port of `AgentRQ`'s Go hook and reads the fields it checks
//! exactly as Go's `encoding/json` did; the events past the Go hook's
//! (regressed, escalating, comment edited, activity alerts and Seer) are
//! this hook's own. Everything they read is in Sentry's docs,
//! <https://docs.sentry.io/organization/integrations/integration-platform/webhooks/>:
//! `issues` (`substatus`), `comments` (`updated`), `activity-alerts`
//! (`data.issue`, `data.activity.type`) and `seer` (`group_id`,
//! `root_cause`, `solution`, `stop`).

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

use payload::{Data, Issue, Payload};

mod payload;

/// An event to write: its name and subject.
type Chosen = (String, String);

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("sentry", env!("CARGO_PKG_VERSION"))
        .description(
            "Issues, errors, issue, metric and activity alerts, comments and Seer runs. Checks \
             Sentry-Hook-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("clientSecret", "Client secret of the Sentry integration")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project slugs (empty is every project; Seer runs name none, so a registration \
                 with projects takes none)",
                InputType::String,
            )
            .placeholder("backend, web"),
        )
        .event("issue.created", "A new issue was created")
        .event("issue.unresolved", "A resolved or archived issue came back")
        .event(
            "issue.regressed",
            "A resolved issue came back (also sent as issue.unresolved)",
        )
        .event(
            "issue.escalating",
            "An archived issue is escalating (also sent as issue.unresolved)",
        )
        .event("issue.assigned", "An issue was assigned")
        .event("issue.resolved", "An issue was resolved")
        .event("issue.archived", "An issue was archived")
        .event("error.created", "An error event was received")
        .event("alert.triggered", "An issue alert rule fired")
        .event("metric_alert.critical", "A metric alert went critical")
        .event("metric_alert.warning", "A metric alert went to warning")
        .event("metric_alert.resolved", "A metric alert was resolved")
        .event("comment.created", "A comment was added to an issue")
        .event("comment.updated", "A comment on an issue was edited")
        .event(
            "activity_alert.triggered",
            "An alert on issue activity fired, such as Seer finding a root cause",
        )
        .event(
            "seer.root_cause_completed",
            "Seer found the root cause of an issue",
        )
        .event(
            "seer.solution_completed",
            "Seer proposed a fix for an issue",
        )
        .event("seer.pr_created", "Seer opened pull requests with a fix")
        .event(
            "seer.stopped",
            "A Seer run stopped early, saying what to do about it",
        )
        .event("seer.errored", "A Seer run failed")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("clientSecret").unwrap_or_default();
    let signature = request.header("sentry-hook-signature").unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature) {
        return Output::reject("Sentry-Hook-Signature does not match the client secret");
    }
    let (payload, ok) = gojson::unmarshal::<Payload>(&gojson::lossy(&request.body));
    if !ok {
        return Output::reject("the body is not JSON");
    }
    let resource = request.header("sentry-hook-resource").unwrap_or_default();
    let id = request.header("request-id").unwrap_or_default();
    let projects = projects(input);
    // None for an installation, an action of no interest, or a project not
    // watched.
    let Some((name, subject)) = to_event(resource, &payload, &projects) else {
        return Output::accept(Vec::new());
    };
    let body = request.body_json();
    let first = |body| EventOut::new(name, body).subject(&subject).dedup_key(id);
    let Some((name, subject)) = came_back(resource, &payload, &projects) else {
        return Output::accept(vec![first(body)]);
    };
    // Without a Request-ID, `/issue.regressed` would be every such event's
    // key, and the host would keep only the first.
    let key = if id.is_empty() {
        String::new()
    } else {
        format!("{id}/{name}")
    };
    // Each carries the whole delivery.
    let events = vec![
        first(body.clone()),
        EventOut::new(name, body).subject(&subject).dedup_key(key),
    ];
    Output::accept(events)
}

/// The projects a registration watches, as Go reads a `[]string`: an item
/// that is not a string is empty.
fn projects(input: &HandleInput) -> Vec<&str> {
    match input.inputs.get("projects") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().unwrap_or_default())
            .collect(),
        _ => Vec::new(),
    }
}

/// The event the delivery of `resource` stands for, if any.
fn to_event(resource: &str, p: &Payload, projects: &[&str]) -> Option<Chosen> {
    let d = &p.data;
    if resource == "issue"
        && let Some(issue) = &d.issue
    {
        return issue_event(&p.action, issue, projects);
    }
    if resource == "error"
        && p.action == "created"
        && let Some(e) = &d.error
    {
        if !watched(projects, &[e.project()]) {
            return None;
        }
        return Some(("error.created".into(), format!("Sentry error: {}", e.title)));
    }
    if resource == "event_alert"
        && p.action == "triggered"
        && let Some(e) = &d.event
    {
        if !watched(projects, &[e.project()]) {
            return None;
        }
        let rule = &d.triggered_rule;
        return Some((
            "alert.triggered".into(),
            format!("Sentry alert {rule}: {}", e.title),
        ));
    }
    if resource == "metric_alert"
        && let Some(alert) = &d.metric_alert
        && matches!(p.action.as_str(), "critical" | "warning" | "resolved")
    {
        let rule = &alert.alert_rule;
        if !watched(projects, rule.projects.as_slice()) {
            return None;
        }
        return Some((
            format!("metric_alert.{}", p.action),
            format!("Sentry metric alert {}: {}", p.action, rule.name),
        ));
    }
    if resource == "comment"
        && matches!(p.action.as_str(), "created" | "updated")
        && d.comment.is_some()
    {
        let slug = &d.project_slug;
        if !watched(projects, &[slug.as_str()]) {
            return None;
        }
        let edited = if p.action == "created" { "" } else { " edited" };
        return Some((
            format!("comment.{}", p.action),
            format!("Sentry comment{edited} on {slug} issue {}", d.issue_id),
        ));
    }
    if resource == "activity_alert" && p.action == "triggered" {
        return activity_event(d, projects);
    }
    // A Seer run names no project: a registration narrowed to some cannot
    // tell it is one of theirs.
    if resource == "seer" && projects.is_empty() {
        return seer_event(&p.action, d);
    }
    None
}

/// The second event of an issue unresolved because it regressed or is
/// escalating, which the docs tell apart by its `substatus`.
fn came_back(resource: &str, p: &Payload, projects: &[&str]) -> Option<Chosen> {
    let issue = p.data.issue.as_ref()?;
    let substatus = issue.substatus.as_str();
    if resource != "issue"
        || p.action != "unresolved"
        || !matches!(substatus, "regressed" | "escalating")
        || !watched(projects, &[issue.project.slug.as_str()])
    {
        return None;
    }
    Some((
        format!("issue.{substatus}"),
        format!("Sentry {} {substatus}: {}", issue.short_id, issue.title),
    ))
}

/// The event of an alert on issue activity, such as a Seer step done.
fn activity_event(d: &Data, projects: &[&str]) -> Option<Chosen> {
    let (issue, activity) = (d.issue.as_ref()?, d.activity.as_ref()?);
    if !watched(projects, &[issue.project.slug.as_str()]) {
        return None;
    }
    Some((
        "activity_alert.triggered".into(),
        format!(
            "Sentry {} {}: {}",
            issue.short_id, activity.kind, issue.title
        ),
    ))
}

/// The event of a Seer run's `action`, if it is one of interest. Its
/// payload names the issue by id only, and no project.
fn seer_event(action: &str, d: &Data) -> Option<Chosen> {
    let head = match action {
        "root_cause_completed" if d.root_cause.is_some() => "found the root cause of",
        "solution_completed" if d.solution.is_some() => "proposed a fix for",
        "pr_created" => "opened pull requests for",
        "stopped" if d.stop.is_some() => "stopped early on",
        "errored" => "failed on",
        // Started, coding done (whole diffs), ready for review, iterations,
        // or a step without what it found.
        _ => return None,
    };
    Some((
        format!("seer.{action}"),
        format!("Sentry Seer {head} issue {}", d.group_id),
    ))
}

/// The event of an issue's `action`, if it is one of interest.
fn issue_event(action: &str, issue: &Issue, projects: &[&str]) -> Option<Chosen> {
    if !watched(projects, &[issue.project.slug.as_str()]) {
        return None;
    }
    // What an older Sentry calls archiving an issue.
    let action = if action == "ignored" {
        "archived"
    } else {
        action
    };
    if !matches!(
        action,
        "created" | "resolved" | "archived" | "unresolved" | "assigned"
    ) {
        return None;
    }
    Some((
        format!("issue.{action}"),
        format!("Sentry {}: {}", issue.short_id, issue.title),
    ))
}

/// Whether one of `projects` is in `list`; an empty list watches every
/// project.
fn watched<S: AsRef<str>>(list: &[&str], projects: &[S]) -> bool {
    list.is_empty()
        || projects
            .iter()
            .any(|project| list.contains(&project.as_ref()))
}

#[cfg(test)]
mod tests;
