// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Azure DevOps hook, for a service hook subscription with the Web Hooks
//! consumer
//! (<https://learn.microsoft.com/en-us/azure/devops/service-hooks/services/webhooks?view=azure-devops>,
//! <https://learn.microsoft.com/en-us/azure/devops/service-hooks/consumers?view=azure-devops#webhooks>).
//! It checks the subscription's basic authentication and writes one event
//! for some of Azure DevOps' events
//! (<https://learn.microsoft.com/en-us/azure/devops/service-hooks/events?view=azure-devops>):
//!
//! - `build.complete` → `build.failed`, `build.partially_succeeded`,
//!   `build.succeeded`;
//! - `ms.vss-pipelines.stage-state-changed-event`, completed and failed →
//!   `stage.failed`;
//! - `git.pullrequest.created` → `pr.created`;
//! - `ms.vss-code.git-pullrequest-comment-event` → `pr.commented` (not for
//!   system comments,
//!   <https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-thread-comments/get?view=azure-devops-rest-7.1#commenttype>);
//! - `workitem.created` → `workitem.created`.
//!
//! The event's payload is the body exactly as Azure DevOps sent it, for the
//! routes' tools and workflows to read; the hook only names the event and
//! gives it a subject and a dedup key. Optional inputs narrow them by project
//! and repository. The same `.wasm` runs on mesher.sh and `AgentRQ`.

mod auth;
mod glob;
mod payload;

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::Deserialize;
use serde_json::Value;

use payload::{Build, CommentEvent, PullRequest, StageEvent, Webhook, WorkItem};

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("azure-devops", env!("CARGO_PKG_VERSION"))
        .description(
            "Azure DevOps builds and failed pipeline stages, new pull requests and comments, and new work items. Checks the subscription's basic authentication.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "username",
                "Username (the Web Hooks subscription's basic authentication username)",
            )
            .required(),
        )
        .input(
            Input::string(
                "password",
                "Password (the Web Hooks subscription's basic authentication password)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as name globs such as Fabrikam* (empty is every project; events that name no project, such as pipeline stages, are not narrowed)",
                InputType::String,
            )
            .placeholder("Fabrikam"),
        )
        .input(
            Input::array(
                "repositories",
                "Repositories, as name globs (empty is every repository; events that name no repository, such as work items, are not narrowed)",
                InputType::String,
            )
            .placeholder("web, api-*"),
        )
        .event("build.failed", "A build completed failed")
        .event(
            "build.partially_succeeded",
            "A build completed partially succeeded",
        )
        .event("build.succeeded", "A build completed succeeded")
        .event("stage.failed", "A pipeline run stage completed failed")
        .event("pr.created", "A pull request was created")
        .event("pr.commented", "A pull request was commented on")
        .event("workitem.created", "A work item was created")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let username = input.input_str("username").unwrap_or_default();
    let password = input.input_str("password").unwrap_or_default();
    if let Err(reason) = auth::check(username, password, request) {
        return Output::reject(reason);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore(NOT_AN_EVENT);
    };
    let filters = Filters {
        projects: input.input_strs("projects"),
        repositories: input.input_strs("repositories"),
    };
    let resource = body.get("resource").unwrap_or(&Value::Null);
    let event = match webhook.event_type.as_str() {
        "build.complete" => parse(resource).map(|build| build_completed(&build, &filters)),
        "ms.vss-pipelines.stage-state-changed-event" => parse(resource).map(|e| stage_failed(&e)),
        "git.pullrequest.created" => parse(resource).map(|pr| pr_created(&pr, &filters)),
        "ms.vss-code.git-pullrequest-comment-event" => {
            parse(resource).map(|e| pr_commented(&e, &filters))
        }
        "workitem.created" => parse(resource).map(|item| work_item_created(&item, &filters)),
        _ => Ok(None),
    };
    match event {
        Ok(Some(Chosen {
            name,
            subject,
            dedup_key,
        })) => Output::accept(vec![
            EventOut::new(name, body)
                .subject(&subject)
                .dedup_key(dedup_key),
        ]),
        Ok(None) => Output::accept(Vec::new()),
        Err(output) => output,
    }
}

const NOT_AN_EVENT: &str = "the body is not an Azure DevOps service hook event";

/// The resource as `T`, else the delivery ignored.
fn parse<'a, T: Deserialize<'a>>(resource: &'a Value) -> Result<T, Output> {
    T::deserialize(resource).map_err(|_| Output::ignore(NOT_AN_EVENT))
}

/// The event a delivery stands for: its name, subject and dedup key.
struct Chosen {
    name: &'static str,
    subject: String,
    dedup_key: String,
}

/// The registration's project and repository globs.
struct Filters<'a> {
    projects: Vec<&'a str>,
    repositories: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether an event in `project` and `repository` (either empty when the
    /// event does not name it) is watched.
    fn watch(&self, project: &str, repository: &str) -> bool {
        watched(project, &self.projects) && watched(repository, &self.repositories)
    }
}

/// A completed build that failed, partially succeeded or succeeded.
fn build_completed(build: &Build, filters: &Filters) -> Option<Chosen> {
    if !filters.watch(&build.project.name, &build.repository.name) {
        return None;
    }
    let (name, verb) = match build.result.as_str() {
        "failed" => ("build.failed", "failed"),
        "partiallySucceeded" => ("build.partially_succeeded", "partially succeeded"),
        "succeeded" => ("build.succeeded", "succeeded"),
        _ => return None,
    };
    Some(Chosen {
        name,
        subject: format!(
            "Azure DevOps {} {} {verb}",
            build.definition.name, build.number
        ),
        dedup_key: format!("build/{}/{}", build.id, build.result),
    })
}

/// A pipeline run stage that completed failed. The event names neither a
/// project nor a repository: the filters do not narrow it.
fn stage_failed(event: &StageEvent) -> Option<Chosen> {
    let stage = &event.stage;
    if stage.state != "completed" || stage.result != "failed" {
        return None;
    }
    let name = if stage.display_name.is_empty() {
        &stage.name
    } else {
        &stage.display_name
    };
    Some(Chosen {
        name: "stage.failed",
        subject: format!(
            "Azure DevOps {} run {}: stage {name} failed",
            event.pipeline.name, event.run.name
        ),
        dedup_key: format!("stage/{}/{}/failed", event.run.id, stage.id),
    })
}

/// A new pull request.
fn pr_created(pr: &PullRequest, filters: &Filters) -> Option<Chosen> {
    if !watch_pr(pr, filters) {
        return None;
    }
    Some(Chosen {
        name: "pr.created",
        subject: pr_subject(pr, "created"),
        dedup_key: format!("pr/{}/{}/created", pr.repository.id, pr.id),
    })
}

/// A comment on a pull request, new or edited, unless the system wrote it.
fn pr_commented(event: &CommentEvent, filters: &Filters) -> Option<Chosen> {
    let (comment, pr) = (&event.comment, &event.pull_request);
    if comment.kind == "system" || !watch_pr(pr, filters) {
        return None;
    }
    Some(Chosen {
        name: "pr.commented",
        subject: pr_subject(pr, "comment"),
        dedup_key: format!(
            "pr/{}/{}/comment/{}/{}",
            pr.repository.id, pr.id, comment.id, comment.last_content_updated_date
        ),
    })
}

/// Whether the filters watch `pr`'s project and repository.
fn watch_pr(pr: &PullRequest, filters: &Filters) -> bool {
    filters.watch(&pr.repository.project.name, &pr.repository.name)
}

fn pr_subject(pr: &PullRequest, what: &str) -> String {
    format!(
        "Azure DevOps {} PR {} {what}: {}",
        pr.repository.name, pr.id, pr.title
    )
}

/// A new work item. It names no repository: that filter does not narrow it.
fn work_item_created(item: &WorkItem, filters: &Filters) -> Option<Chosen> {
    if !filters.watch(&item.field("System.TeamProject"), "") {
        return None;
    }
    Some(Chosen {
        name: "workitem.created",
        subject: format!(
            "Azure DevOps {} {}: {}",
            item.field("System.WorkItemType"),
            item.id,
            item.field("System.Title")
        ),
        dedup_key: format!("workitem/{}/created", item.id),
    })
}

/// Whether `name` matches one of `globs`, ignoring case; no globs, or no
/// name, watches it.
fn watched(name: &str, globs: &[&str]) -> bool {
    let name = name.to_lowercase();
    name.is_empty()
        || globs.is_empty()
        || globs
            .iter()
            .any(|glob| glob::matches(&glob.to_lowercase(), &name))
}

#[cfg(test)]
mod tests;
