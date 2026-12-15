// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The GitLab hook, for a project's or a group's webhook. It checks the
//! webhook's signing token (`webhook-signature`, recommended) or its secret
//! token (`X-Gitlab-Token`) and writes `pipeline.failed`, `pipeline.succeeded`,
//! `job.failed`, `mr.opened`, `mr.review_requested`, `mr.labeled`,
//! `issue.opened`, `release.created` and `push`, and since 1.1.0
//! `pr.merged`, `pr.closed`, `pr.approved`, `pr.changes_requested`,
//! `pr.commented`, `issue.closed`, `issue.reopened`, `comment.created`,
//! `deploy.succeeded`, `deploy.failed`, `tag.created` and `security.alert`,
//! named as the GitHub and Bitbucket hooks name the same events (a merge
//! request is their pull request) so that a route written for one works on
//! the others.
//! Each event's payload is the delivery's body exactly as GitLab sent it,
//! for the routes' tools and workflows to read; the hook only names the
//! event and gives it a subject. A merge request update that both asks for
//! changes or a review and adds a label writes an event for each, each with
//! the whole body. A failed pipeline is one `pipeline.failed`, its failed
//! jobs in its `builds`; `job.failed` comes from a job's own delivery.
//! Optional inputs narrow them by project, branch, label and user;
//! `webhook-id` (or, before GitLab 19.0, `Idempotency-Key`) keeps a delivery
//! GitLab retries from firing twice.
//! Anything else is accepted and writes nothing. The same `.wasm` runs on
//! mesher.sh and `AgentRQ`.
//!
//! What it reads, and only that, is in GitLab's documentation:
//! - <https://docs.gitlab.com/user/project/integrations/webhooks/>: the
//!   signing and secret tokens, the delivery headers.
//! - <https://docs.gitlab.com/user/project/integrations/webhook_events/>:
//!   the events and their payloads.
//! - <https://docs.gitlab.com/api/pipelines/> and
//!   <https://docs.gitlab.com/api/jobs/>: pipeline and job statuses.
//! - <https://www.standardwebhooks.com/>: the signature scheme GitLab follows.

mod auth;
mod glob;
mod payload;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::Deserialize;
use serde_json::Value;

use payload::{
    Change, Deployment, Issue, Job, MergeRequest, Note, Pipeline, Project, Push, Release, Reviewer,
    TagPush, Vulnerability,
};

/// The longest dedup key a host takes, in bytes.
const MAX_DEDUP_KEY: usize = 255;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("gitlab", env!("CARGO_PKG_VERSION"))
        .description(
            "Pipelines, failed jobs, merge requests and reviews, issues, comments, deployments, releases, tags, pushes and vulnerabilities. Checks webhook-signature (signing token) or X-Gitlab-Token (secret token).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "The webhook's signing token (whsec_…, recommended) or its secret token",
            )
            .from_provider()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as path globs such as my-group/* (empty is all; a vulnerability's project is the path in its URL)",
                InputType::String,
            )
            .placeholder("my-group/my-project"),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/*: pushed to, run on, or targeted by a merge request (empty is every branch; tags, deployments and vulnerabilities name none and always pass)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .input(
            Input::array(
                "labels",
                "Labels for mr.labeled (empty is any label)",
                InputType::String,
            )
            .placeholder("code-review"),
        )
        .input(
            Input::array(
                "users",
                "Who acted, as GitLab usernames: who opened, labeled, merged, closed, approved, reviewed, commented, pushed, tagged, deployed or ran it (empty is anyone; releases and vulnerabilities carry no user)",
                InputType::String,
            )
            .placeholder("jsmith"),
        )
        .event("pipeline.failed", "A pipeline failed")
        .event("pipeline.succeeded", "A pipeline succeeded")
        .event(
            "job.failed",
            "A job failed, one that is not allowed to fail",
        )
        .event("mr.opened", "A merge request was opened")
        .event(
            "mr.review_requested",
            "A review was requested or re-requested on a merge request",
        )
        .event("mr.labeled", "A label was added to a merge request")
        .event("issue.opened", "An issue was opened")
        .event("release.created", "A release was created")
        .event("push", "Commits were pushed to a branch")
        .event("pr.merged", "A merge request was merged")
        .event("pr.closed", "A merge request was closed without being merged")
        .event("pr.approved", "A user approved a merge request")
        .event(
            "pr.changes_requested",
            "A reviewer requested changes on a merge request",
        )
        .event("pr.commented", "A merge request was commented on")
        .event("issue.closed", "An issue was closed")
        .event("issue.reopened", "An issue was reopened")
        .event("comment.created", "A comment was added to an issue")
        .event("deploy.succeeded", "A deployment succeeded")
        .event("deploy.failed", "A deployment failed")
        .event("tag.created", "A tag was pushed")
        .event(
            "security.alert",
            "A vulnerability was detected or confirmed",
        )
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let token = input.input_str("token").unwrap_or_default();
    if let Err(reason) = auth::check(token, request, &input.now) {
        return Output::reject(reason);
    }
    let filters = Filters {
        // Project paths are matched without case.
        projects: input
            .input_strs("projects")
            .into_iter()
            .map(str::to_lowercase)
            .collect(),
        branches: input.input_strs("branches"),
        labels: input.input_strs("labels"),
        users: input.input_strs("users"),
    };
    let kind = request.header("x-gitlab-event").unwrap_or_default();
    let Ok(mut body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject(NOT_JSON);
    };
    let Some(found) = events(kind, &body, &filters) else {
        return Output::reject(NOT_JSON);
    };
    let delivery = request
        .header("webhook-id")
        .or_else(|| request.header("idempotency-key"))
        .unwrap_or_default();
    // Each event's payload is the whole body: a copy for each but the last,
    // which takes it.
    let count = found.len();
    let mut events = Vec::with_capacity(count);
    for (i, found) in found.into_iter().enumerate() {
        let payload = if i + 1 == count {
            std::mem::take(&mut body)
        } else {
            body.clone()
        };
        let event = EventOut::new(found.name, payload).subject(&found.subject);
        let key = format!("{delivery}/{}", found.name);
        events.push(match found.key {
            Some(key) => event.dedup_key(key),
            None if delivery.is_empty() || key.len() > MAX_DEDUP_KEY => event,
            None => event.dedup_key(key),
        });
    }
    Output::accept(events)
}

/// Why a body is refused.
const NOT_JSON: &str = "the body is not JSON as GitLab sends it";

/// An event a delivery makes, but its payload: the whole body.
#[derive(Debug)]
struct Found {
    name: &'static str,
    subject: String,
    /// Its own dedup key, in place of the delivery's.
    key: Option<String>,
}

impl Found {
    fn new(name: &'static str, subject: String) -> Self {
        Self {
            name,
            subject,
            key: None,
        }
    }
}

/// The registration's inputs that narrow what fires.
#[derive(Debug)]
struct Filters<'a> {
    projects: Vec<String>,
    branches: Vec<&'a str>,
    labels: Vec<&'a str>,
    users: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether `project`, and `user` when the event has one, are watched.
    fn watch(&self, project: &Project, user: Option<&str>) -> bool {
        watched(&project.path_with_namespace.to_lowercase(), &self.projects)
            && user.is_none_or(|user| self.users.is_empty() || self.users.contains(&user))
    }

    /// Whether the branch `name` is watched; a tag only when every branch is.
    fn branch(&self, name: &str, tag: bool) -> bool {
        if tag {
            self.branches.is_empty()
        } else {
            watched(name, &self.branches)
        }
    }
}

/// The events of a delivery of the kind `kind` (`X-Gitlab-Event`); `None`
/// when its body is not of the shape GitLab sends.
fn events(kind: &str, body: &Value, filters: &Filters<'_>) -> Option<Vec<Found>> {
    Some(match kind {
        "Pipeline Hook" => pipeline(&read(body)?, filters).into_iter().collect(),
        "Job Hook" => job(&read(body)?, filters).into_iter().collect(),
        "Merge Request Hook" => merge_request(&read(body)?, filters),
        "Issue Hook" => issue(&read(body)?, filters).into_iter().collect(),
        "Release Hook" => release(&read(body)?, filters).into_iter().collect(),
        "Push Hook" => push(&read(body)?, filters).into_iter().collect(),
        "Note Hook" => note(&read(body)?, filters).into_iter().collect(),
        "Deployment Hook" => deployment(&read(body)?, filters).into_iter().collect(),
        "Tag Push Hook" => tag(&read(body)?, filters).into_iter().collect(),
        "Vulnerability Hook" => vulnerability(&read(body)?, filters).into_iter().collect(),
        // Confidential comments and issues, wikis, the rest: nothing to do,
        // once the body is JSON.
        _ => Vec::new(),
    })
}

/// `body` as `T`.
fn read<'a, T: Deserialize<'a>>(body: &'a Value) -> Option<T> {
    T::deserialize(body).ok()
}

/// A pipeline that failed or succeeded.
fn pipeline(p: &Pipeline, filters: &Filters<'_>) -> Option<Found> {
    let a = &p.object_attributes;
    let (name, verb) = match a.status.as_str() {
        "failed" => ("pipeline.failed", "failed"),
        "success" => ("pipeline.succeeded", "succeeded"),
        _ => return None,
    };
    if !filters.watch(&p.project, Some(&p.user.username)) || !filters.branch(&a.r#ref, a.tag) {
        return None;
    }
    let repo = &p.project.path_with_namespace;
    Some(Found::new(
        name,
        format!("GitLab pipeline {verb} on {}: {repo}", a.r#ref),
    ))
}

/// A job that failed and was not allowed to: one allowed to fail does not
/// fail its pipeline.
fn job(j: &Job, filters: &Filters<'_>) -> Option<Found> {
    if j.build_status != "failed"
        || j.build_allow_failure
        || !filters.watch(&j.project, Some(&j.user.username))
        || !filters.branch(&j.r#ref, j.tag)
    {
        return None;
    }
    Some(Found::new(
        "job.failed",
        format!(
            "GitLab job {} failed on {}: {}",
            j.build_name, j.r#ref, j.project.path_with_namespace
        ),
    ))
}

/// A merge request opened, merged, closed or approved, or one changes or a
/// review were asked on or a label added to.
fn merge_request(m: &MergeRequest, filters: &Filters<'_>) -> Vec<Found> {
    let a = &m.object_attributes;
    if !filters.watch(&m.project, Some(&m.user.username))
        || !filters.branch(&a.target_branch, false)
    {
        return Vec::new();
    }
    let event = |name| Found::new(name, format!("GL !{}: {}", a.iid, a.title));
    match a.action.as_str() {
        "open" => vec![event("mr.opened")],
        "merge" => vec![event("pr.merged")],
        "close" => vec![event("pr.closed")],
        // `approval` is one user's; `approved` (every required approval
        // given) follows it and would say the same twice.
        "approval" => vec![event("pr.approved")],
        "update" => {
            let mut events = Vec::new();
            let reviewers = &m.changes.reviewers;
            if changes_requested(reviewers) {
                events.push(event("pr.changes_requested"));
            }
            if reviewers.current.iter().any(|r| {
                !r.username.is_empty()
                    && (r.re_requested
                        || !reviewers.previous.iter().any(|p| p.username == r.username))
            }) {
                events.push(event("mr.review_requested"));
            }
            let labels = &m.changes.labels;
            let added: Vec<&str> = labels
                .current
                .iter()
                .map(|l| l.title.as_str())
                .filter(|title| !labels.previous.iter().any(|p| p.title == *title))
                .collect();
            if !added.is_empty()
                && (filters.labels.is_empty()
                    || added.iter().any(|title| filters.labels.contains(title)))
            {
                events.push(event("mr.labeled"));
            }
            events
        }
        _ => Vec::new(),
    }
}

/// Whether a reviewer just requested changes: a review submitted turned
/// their state into `requested_changes`.
fn changes_requested(reviewers: &Change<Reviewer>) -> bool {
    reviewers.current.iter().any(|r| {
        !r.username.is_empty()
            && r.state == "requested_changes"
            && !reviewers
                .previous
                .iter()
                .any(|p| p.username == r.username && p.state == r.state)
    })
}

/// An issue opened, closed or reopened. Other work items (tasks,
/// incidents, epics…) are `work_item`s, not issues.
fn issue(i: &Issue, filters: &Filters<'_>) -> Option<Found> {
    let a = &i.object_attributes;
    let name = match a.action.as_str() {
        "open" => "issue.opened",
        "close" => "issue.closed",
        "reopen" => "issue.reopened",
        _ => return None,
    };
    if i.object_kind != "issue" || !filters.watch(&i.project, Some(&i.user.username)) {
        return None;
    }
    Some(Found::new(name, format!("GL #{}: {}", a.iid, a.title)))
}

/// A release created. Its payload names no user.
fn release(r: &Release, filters: &Filters<'_>) -> Option<Found> {
    if r.action != "create" || !filters.watch(&r.project, None) {
        return None;
    }
    Some(Found::new(
        "release.created",
        format!(
            "GitLab release {} in {}",
            r.tag, r.project.path_with_namespace
        ),
    ))
}

/// Commits pushed to a watched branch.
fn push(p: &Push, filters: &Filters<'_>) -> Option<Found> {
    let branch = p.r#ref.strip_prefix("refs/heads/")?;
    if p.commits.is_empty()
        || !filters.watch(&p.project, Some(&p.user_username))
        || !filters.branch(branch, false)
    {
        return None;
    }
    Some(Found::new(
        "push",
        format!("Push to {branch} in {}", p.project.path_with_namespace),
    ))
}

/// A comment created on a merge request or an issue; comments on commits
/// and snippets, and edits, fire nothing.
fn note(n: &Note, filters: &Filters<'_>) -> Option<Found> {
    let a = &n.object_attributes;
    // Before GitLab 16.11 notes had no `action`: only a new one fired.
    if !matches!(a.action.as_str(), "create" | "")
        || !filters.watch(&n.project, Some(&n.user.username))
    {
        return None;
    }
    match a.noteable_type.as_str() {
        "MergeRequest" => {
            let m = n.merge_request.as_ref()?;
            if !filters.branch(&m.target_branch, false) {
                return None;
            }
            Some(Found::new(
                "pr.commented",
                format!("GL !{}: {}", m.iid, m.title),
            ))
        }
        "Issue" => {
            let i = n.issue.as_ref()?;
            Some(Found::new(
                "comment.created",
                format!("GL #{}: {}", i.iid, i.title),
            ))
        }
        _ => None,
    }
}

/// A deployment that succeeded or failed; one running, canceled, blocked,
/// approved or rejected fires nothing. Its payload names no branch.
fn deployment(d: &Deployment, filters: &Filters<'_>) -> Option<Found> {
    let (name, verb) = match d.status.as_str() {
        "success" => ("deploy.succeeded", "succeeded"),
        "failed" => ("deploy.failed", "failed"),
        _ => return None,
    };
    if !filters.watch(&d.project, Some(&d.user.username)) {
        return None;
    }
    Some(Found::new(
        name,
        format!(
            "Deploy {verb} to {} in {}",
            d.environment, d.project.path_with_namespace
        ),
    ))
}

/// A tag pushed; one deleted fires nothing.
fn tag(t: &TagPush, filters: &Filters<'_>) -> Option<Found> {
    let tag = t.r#ref.strip_prefix("refs/tags/")?;
    if is_zero(&t.after)
        || !is_zero(&t.before)
        || !filters.watch(&t.project, Some(&t.user_username))
    {
        return None;
    }
    Some(Found::new(
        "tag.created",
        format!("GitLab tag {tag} in {}", t.project.path_with_namespace),
    ))
}

/// A vulnerability detected or confirmed; dismissed and resolved ones need
/// no action. GitLab sends the event again when an issue is linked to it:
/// the key holds it to once per state. Its payload names the project only
/// by id and in its URL, whose path the `projects` filter is held to (a
/// group webhook sends every project's); it names no user, so `users` does
/// not hold it back.
fn vulnerability(v: &Vulnerability, filters: &Filters<'_>) -> Option<Found> {
    let a = &v.object_attributes;
    if !matches!(a.state.as_str(), "detected" | "confirmed")
        || !watched(&url_project(&a.url).to_lowercase(), &filters.projects)
    {
        return None;
    }
    let key = format!("vulnerability {} {}", a.url, a.state);
    Some(Found {
        name: "security.alert",
        subject: format!("GitLab vulnerability: {}", a.title),
        // Too long a key gives way to the delivery's.
        key: Some(key).filter(|key| key.len() <= MAX_DEDUP_KEY),
    })
}

/// The project path of a GitLab URL such as
/// `https://gitlab.example.com/group/project/-/security/vulnerabilities/1`
/// (`group/project`): the path before its `/-/`; empty when it has none.
fn url_project(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest.split_once('/').map_or("", |(_, path)| path);
    path.split_once("/-/").map_or("", |(project, _)| project)
}

/// Whether `sha` is Git's all-zero id: no commit.
fn is_zero(sha: &str) -> bool {
    sha.bytes().all(|b| b == b'0')
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched<S: AsRef<str>>(name: &str, globs: &[S]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob.as_ref(), name))
}

#[cfg(test)]
mod tests;
