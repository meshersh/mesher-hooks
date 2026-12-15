// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Bitbucket Cloud hook, for a repository's webhook
//! (<https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/>).
//! It checks `X-Hub-Signature` (`sha256=` and the hex HMAC-SHA256 of the
//! body under the webhook's secret) and writes events whose payload is the
//! body as Bitbucket sent it, for the routes' tools and workflows to read;
//! the hook only names the event and gives it a subject and a dedup key.
//! A `repo:push` writes one event per reference it updated (each item of
//! `push.changes` that fires): that event's payload is the whole body with
//! `push.changes` cut down to that one item (`[item]`), every other field as
//! sent. It reads the event key in `X-Event-Key` and the payloads
//! <https://support.atlassian.com/bitbucket-cloud/docs/event-payloads/>
//! documents: `ci.failed` and `ci.succeeded` (a build status on a commit,
//! Bitbucket Pipelines' or another tool's), `pr.opened`,
//! `pr.changes_requested`, `pr.commented` and `push`, and since 1.1.0
//! `pr.merged`, `pr.closed`, `pr.approved`, `issue.opened`, `issue.closed`,
//! `issue.reopened`, `comment.created` and `tag.created`, named as the GitHub
//! and GitLab hooks name the same events. Optional inputs narrow them by
//! repository, branch and author. The same `.wasm` runs on mesher.sh and
//! `AgentRQ`.

mod glob;
mod payload;

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde::Deserialize;
use serde_json::Value;

use payload::{Account, Change, CommitStatus, Webhook};

/// The most events one answer may carry.
const MAX_EVENTS: usize = 32;
/// An issue's states that are closed; the rest (`submitted`, `new`,
/// `open`, `on hold`) are open.
const CLOSED: [&str; 5] = ["resolved", "duplicate", "invalid", "wontfix", "closed"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("bitbucket", env!("CARGO_PKG_VERSION"))
        .description(
            "Bitbucket Cloud build statuses, pull requests and reviews, issues, comments, pushes and tags. Checks X-Hub-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Webhook secret (the webhook's Secret in Bitbucket)")
                .secret()
                .required(),
        )
        .input(
            Input::array(
                "repositories",
                "Repositories, as globs such as my-workspace/* (empty is all)",
                InputType::String,
            )
            .placeholder("my-workspace/my-repo"),
        )
        .input(
            Input::array(
                "branches",
                "Branches pushed to or pull requests target, as globs such as release/* (empty is every branch; build statuses, issues and tags name no branch)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .input(
            Input::array(
                "authors",
                "Pull request authors, and who pushed commits or a tag, as Bitbucket nicknames (empty is anyone; issues pass)",
                InputType::String,
            )
            .placeholder("user_name"),
        )
        .event("ci.failed", "A build status on a commit is FAILED")
        .event("ci.succeeded", "A build status on a commit is SUCCESSFUL")
        .event("pr.opened", "A pull request was created")
        .event("pr.changes_requested", "Changes were requested on a pull request")
        .event("pr.commented", "A pull request was commented on")
        .event("push", "Commits were pushed to a branch")
        .event("pr.merged", "A pull request was merged")
        .event("pr.closed", "A pull request was declined")
        .event("pr.approved", "A pull request was approved")
        .event("issue.opened", "An issue was created")
        .event(
            "issue.closed",
            "An issue's status changed from an open one to resolved, duplicate, invalid, wontfix or closed",
        )
        .event(
            "issue.reopened",
            "An issue's status changed from a closed one to an open one",
        )
        .event("comment.created", "A comment was added to an issue")
        .event("tag.created", "A tag was pushed")
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    // `method=signature`: Bitbucket signs with sha256 only, for now.
    let signed = request
        .header("x-hub-signature")
        .and_then(|header| header.strip_prefix("sha256="))
        .is_some_and(|signature| valid_hmac_sha256(secret.as_bytes(), &request.body, signature));
    if !signed {
        return Output::reject("X-Hub-Signature is not sha256= the body's HMAC under the secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a Bitbucket Cloud event payload");
    };
    let repo = webhook.repository.full_name.as_str();
    let repositories: Vec<String> = input
        .input_strs("repositories")
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    if !watched(&repo.to_lowercase(), &repositories) {
        return Output::accept(Vec::new());
    }
    let filters = Filters {
        branches: input.input_strs("branches"),
        authors: input.input_strs("authors"),
    };
    let kind = request.header("x-event-key").unwrap_or_default();
    // Another event key, or a state, branch or author not watched, fires
    // nothing.
    let chosen = match kind {
        "repo:commit_status_created" | "repo:commit_status_updated" => {
            webhook.commit_status.as_ref().and_then(build)
        }
        "pullrequest:created"
        | "pullrequest:changes_request_created"
        | "pullrequest:comment_created"
        | "pullrequest:fulfilled"
        | "pullrequest:rejected"
        | "pullrequest:approved" => pull_request(kind, repo, &webhook, &filters),
        "issue:created" | "issue:updated" | "issue:comment_created" => issue(kind, repo, &webhook),
        "repo:push" => return Output::accept(split(body, push(repo, &webhook, &filters))),
        _ => None,
    };
    Output::accept(
        chosen
            .map(|chosen| chosen.event(body))
            .into_iter()
            .collect(),
    )
}

/// The event a delivery stands for: its name, subject and dedup key.
#[derive(Debug)]
struct Chosen {
    name: &'static str,
    subject: String,
    dedup_key: String,
}

impl Chosen {
    /// The event, with `payload`.
    fn event(self, payload: Value) -> EventOut {
        EventOut::new(self.name, payload)
            .subject(&self.subject)
            .dedup_key(self.dedup_key)
    }
}

/// The registration's inputs that narrow what fires.
#[derive(Debug)]
struct Filters<'a> {
    branches: Vec<&'a str>,
    authors: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether `branch` is watched and `who` is one of the authors.
    fn take(&self, branch: &str, who: &Account) -> bool {
        watched(branch, &self.branches) && any_or_fold(&self.authors, &who.nickname)
    }
}

/// A build status that failed or succeeded.
fn build(status: &CommitStatus) -> Option<Chosen> {
    let (name, verb) = match status.state.as_str() {
        "FAILED" => ("ci.failed", "failed"),
        "SUCCESSFUL" => ("ci.succeeded", "succeeded"),
        _ => return None,
    };
    Some(Chosen {
        name,
        subject: format!("CI {verb} on {}: {}", short(status.commit()), status.name),
        // A status is one per commit and key; each change of it has its own
        // `updated_on`.
        dedup_key: format!(
            "{} {} {}",
            status.links.api.href, status.state, status.updated_on
        ),
    })
}

/// A pull request created, merged, declined or approved, changes asked on
/// one, or a comment on one, when its target branch and author are watched.
fn pull_request(
    kind: &str,
    repo: &str,
    webhook: &Webhook,
    filters: &Filters<'_>,
) -> Option<Chosen> {
    let pr = webhook.pullrequest.as_ref()?;
    if !filters.take(&pr.destination.branch.name, &pr.author) {
        return None;
    }
    let (name, key) = match kind {
        "pullrequest:created" => ("pr.opened", "opened".to_owned()),
        "pullrequest:changes_request_created" => {
            let request = webhook.changes_request.as_ref()?;
            let key = format!("{} {}", request.user.uuid, request.date);
            ("pr.changes_requested", key)
        }
        "pullrequest:approved" => {
            let approval = webhook.approval.as_ref()?;
            let key = format!("{} {}", approval.user.uuid, approval.date);
            ("pr.approved", key)
        }
        // A pull request is merged or declined once: declined is final.
        "pullrequest:fulfilled" => ("pr.merged", String::new()),
        "pullrequest:rejected" => ("pr.closed", String::new()),
        _ => ("pr.commented", webhook.comment.as_ref()?.id.to_string()),
    };
    let key = format!("{kind} {repo}#{} {key}", pr.id);
    Some(Chosen {
        name,
        subject: format!("BB P#{}: {}", pr.id, pr.title),
        dedup_key: key.trim_end().to_owned(),
    })
}

/// The index in `push.changes` and the event of each change that fires,
/// at most [`MAX_EVENTS`]: a watched branch the push added commits to, or a
/// tag created. Deleted branches and tags fire nothing.
fn push(repo: &str, webhook: &Webhook, filters: &Filters<'_>) -> Vec<(usize, Chosen)> {
    webhook
        .push
        .changes
        .iter()
        .enumerate()
        .filter_map(|(index, change)| {
            pushed(repo, &webhook.actor, change, filters)
                .or_else(|| tagged(repo, &webhook.actor, change, filters))
                .map(|chosen| (index, chosen))
        })
        .take(MAX_EVENTS)
        .collect()
}

/// The events `fired` of a push, each with `body` as its payload but for
/// `push.changes`, cut down to the change it stands for.
fn split(mut body: Value, fired: Vec<(usize, Chosen)>) -> Vec<EventOut> {
    let Some(Value::Array(mut changes)) = body.pointer_mut("/push/changes").map(Value::take) else {
        return Vec::new();
    };
    fired
        .into_iter()
        .map(|(index, chosen)| {
            let mut payload = body.clone();
            payload["push"]["changes"] = Value::Array(vec![changes[index].take()]);
            chosen.event(payload)
        })
        .collect()
}

fn pushed(repo: &str, actor: &Account, change: &Change, filters: &Filters<'_>) -> Option<Chosen> {
    let new = change.new.as_ref().filter(|new| new.kind == "branch")?;
    let branch = new.name.as_str();
    if change.commits.is_empty() || !filters.take(branch, actor) {
        return None;
    }
    let old = change
        .old
        .as_ref()
        .map_or_default(|old| old.target.hash.as_str());
    Some(Chosen {
        name: "push",
        subject: format!("Push to {branch} in {repo}"),
        dedup_key: format!("repo:push {repo} {branch} {old}..{}", new.target.hash),
    })
}

/// A tag created by a push, when its pusher is watched; a tag names no
/// branch.
fn tagged(repo: &str, actor: &Account, change: &Change, filters: &Filters<'_>) -> Option<Chosen> {
    let new = change.new.as_ref().filter(|new| new.kind == "tag")?;
    if change.old.is_some() || !any_or_fold(&filters.authors, &actor.nickname) {
        return None;
    }
    let tag = new.name.as_str();
    Some(Chosen {
        name: "tag.created",
        subject: format!("Bitbucket tag {tag} in {repo}"),
        dedup_key: format!("repo:push {repo} tag {tag} {}", new.target.hash),
    })
}

/// An issue created, commented on, or whose status went from open to
/// closed or back; another update fires nothing.
fn issue(kind: &str, repo: &str, webhook: &Webhook) -> Option<Chosen> {
    let issue = webhook.issue.as_ref()?;
    let (name, key) = match kind {
        "issue:created" => ("issue.opened", String::new()),
        "issue:updated" => {
            let status = webhook.changes.status.as_ref()?;
            let name = match (closed(&status.old), closed(&status.new)) {
                (false, true) => "issue.closed",
                (true, false) => "issue.reopened",
                _ => return None,
            };
            let comment = webhook.comment.as_ref().map_or(0, |c| c.id);
            (name, format!("{} {comment}", status.new))
        }
        _ => ("comment.created", webhook.comment.as_ref()?.id.to_string()),
    };
    let key = format!("{kind} {repo}#{} {key}", issue.id);
    Some(Chosen {
        name,
        subject: format!("BB I#{}: {}", issue.id, issue.title),
        dedup_key: key.trim_end().to_owned(),
    })
}

/// Whether an issue's `state` is a closed one.
fn closed(state: &str) -> bool {
    CLOSED.contains(&state)
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched<S: AsRef<str>>(name: &str, globs: &[S]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob.as_ref(), name))
}

/// Whether `value` is in `list`, ignoring case; an empty list takes
/// anything.
fn any_or_fold(list: &[&str], value: &str) -> bool {
    let value = value.to_lowercase();
    list.is_empty() || list.iter().any(|item| item.to_lowercase() == value)
}

/// The first seven characters of a commit hash.
fn short(hash: &str) -> &str {
    hash.char_indices()
        .nth(7)
        .map_or(hash, |(end, _)| &hash[..end])
}

#[cfg(test)]
mod tests;
