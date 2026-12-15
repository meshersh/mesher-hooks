// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The GitHub hook, for a repository's or an organisation's webhook. It
//! checks `X-Hub-Signature-256` against the registration's webhook secret
//! and writes `ci.failed`, `ci.succeeded`, `pr.opened`, `pr.review_requested`,
//! `pr.labeled`, `issue.opened`, `release.published`, `push` and
//! `dependabot.alert`, as `AgentRQ`'s Go hook names them, and since 1.5.0
//! `pr.merged`, `pr.closed`, `pr.approved`, `pr.changes_requested`,
//! `pr.commented`, `issue.closed`, `issue.reopened`, `comment.created`,
//! `deploy.succeeded`, `deploy.failed`, `tag.created` and `security.alert`
//! (named as the GitLab and Bitbucket hooks name the same events). Each
//! event's payload is the delivery's body exactly as GitHub sent it, for the
//! routes' tools and workflows to read; the hook only names the event, gives
//! it a subject, and keys it by `X-GitHub-Delivery`. Optional inputs narrow
//! them by repository, branch, label and author. The same `.wasm` runs on
//! mesher.sh and `AgentRQ`.
//!
//! The events and the payload fields read are those of
//! <https://docs.github.com/en/webhooks/webhook-events-and-payloads>, as
//! GitHub's `OpenAPI` description (`x-webhooks` in
//! <https://github.com/github/rest-api-description>) details them.

mod glob;

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("github", env!("CARGO_PKG_VERSION"))
        .description(
            "CI runs, pull requests and reviews, issues, comments, deployments, releases, tags, pushes and security alerts. Checks X-Hub-Signature-256.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("webhookSecret", "Webhook secret")
                .secret()
                .required(),
        )
        .input(
            Input::array(
                "branches",
                "Branches, as globs such as release/*: pushed to, run on, or targeted by a pull request (empty is every branch; comments on a pull request's conversation, tags, deployments and alerts name none and always pass)",
                InputType::String,
            )
            .placeholder("main, release/*"),
        )
        .input(
            Input::array(
                "repositories",
                "Repositories, as globs such as agentrq/* (empty is all)",
                InputType::String,
            )
            .placeholder("agentrq/agentrq"),
        )
        .input(
            Input::array(
                "labels",
                "Labels for pr.labeled (empty is any label)",
                InputType::String,
            )
            .placeholder("code-review"),
        )
        .input(
            Input::array(
                "authors",
                "Pull request authors for pr.labeled and pr.merged, pr.closed, pr.approved, pr.changes_requested, pr.commented, as GitHub logins (empty is anyone)",
                InputType::String,
            )
            .placeholder("octocat"),
        )
        .event(
            "ci.failed",
            "A GitHub Actions workflow run finished with failure or timed out",
        )
        .event(
            "ci.succeeded",
            "A GitHub Actions workflow run finished with success",
        )
        .event("pr.opened", "A pull request was opened")
        .event(
            "pr.review_requested",
            "A review was requested on a pull request",
        )
        .event("pr.labeled", "A label was added to a pull request")
        .event("issue.opened", "An issue was opened")
        .event("release.published", "A release was published")
        .event("push", "Commits were pushed to a branch")
        .event(
            "dependabot.alert",
            "A Dependabot alert was opened, reopened or reintroduced",
        )
        .event("pr.merged", "A pull request was merged")
        .event("pr.closed", "A pull request was closed without being merged")
        .event("pr.approved", "A review approved a pull request")
        .event(
            "pr.changes_requested",
            "A review requested changes on a pull request",
        )
        .event(
            "pr.commented",
            "A pull request was commented on: in its conversation, in a review's summary or on a line of its diff",
        )
        .event("issue.closed", "An issue was closed")
        .event("issue.reopened", "An issue was reopened")
        .event("comment.created", "A comment was added to an issue")
        .event("deploy.succeeded", "A deployment status is success")
        .event("deploy.failed", "A deployment status is failure or error")
        .event("tag.created", "A tag was created")
        .event(
            "security.alert",
            "A code scanning or secret scanning alert was opened or reopened, or a secret was found public",
        )
}

/// What becomes of one delivery.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("webhookSecret").unwrap_or_default();
    let signed = request
        .header("x-hub-signature-256")
        .and_then(|header| header.strip_prefix("sha256="))
        .is_some_and(|signature| valid_hmac_sha256(secret.as_bytes(), &request.body, signature));
    if !signed {
        return Output::reject("X-Hub-Signature-256 does not match the webhook secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(payload) = Payload::deserialize(&body) else {
        return Output::reject("the body is not JSON");
    };
    // GitHub repository names are case-insensitive.
    let repositories: Vec<String> = input
        .input_strs("repositories")
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    if !watched(&payload.repository.full_name.to_lowercase(), &repositories) {
        return Output::accept(Vec::new());
    }
    let filters = Filters {
        branches: input.input_strs("branches"),
        labels: input.input_strs("labels"),
        authors: input.input_strs("authors"),
    };
    let kind = request.header("x-github-event").unwrap_or_default();
    let delivery = request.header("x-github-delivery").unwrap_or_default();
    // A ping, an action of no interest, or a branch, label or author not
    // watched, fires nothing.
    let Some((name, subject)) = event(kind, &payload, body.get("alert"), &filters) else {
        return Output::accept(Vec::new());
    };
    Output::accept(vec![
        EventOut::new(name, body)
            .subject(&subject)
            .dedup_key(delivery),
    ])
}

/// The registration's inputs that narrow what fires.
#[derive(Debug)]
struct Filters<'a> {
    branches: Vec<&'a str>,
    labels: Vec<&'a str>,
    authors: Vec<&'a str>,
}

impl Filters<'_> {
    /// Whether the pull request's target branch and author are watched.
    fn pull_request(&self, pr: &PullRequest) -> bool {
        watched(&pr.base.r#ref, &self.branches) && any_or_fold(&self.authors, &pr.user.login)
    }
}

/// The name and subject of the event a delivery of the kind `kind` stands
/// for, if any; `alert` is the delivery's `alert`, read once the event says
/// which kind of alert it is.
fn event(
    kind: &str,
    p: &Payload,
    alert: Option<&Value>,
    filters: &Filters<'_>,
) -> Option<(&'static str, String)> {
    let repo = p.repository.full_name.as_str();
    match (kind, p.action.as_str()) {
        ("workflow_run", "completed") => workflow_run(p.workflow_run.as_ref()?, filters),
        ("pull_request", "opened" | "review_requested") => {
            pull_request(p, p.pull_request.as_ref()?, filters)
        }
        ("pull_request", "labeled") => labeled(p, p.pull_request.as_ref()?, filters),
        ("issues", "opened") => Some(("issue.opened", issue_subject(p.issue.as_ref()?))),
        ("release", "published") => Some((
            "release.published",
            format!("GitHub release {}", p.release.as_ref()?.tag_name),
        )),
        ("push", _) => push(repo, p, filters),
        ("dependabot_alert", "created" | "reopened" | "auto_reopened" | "reintroduced") => {
            let alert: Alert = read(alert?)?;
            Some((
                "dependabot.alert",
                format!("GH D#{}: {}", alert.number, alert.security_advisory.summary),
            ))
        }
        ("pull_request", "closed") => closed(p.pull_request.as_ref()?, filters),
        ("pull_request_review", "submitted") => review(p, filters),
        ("pull_request_review_comment", "created") => review_comment(p, filters),
        ("issue_comment", "created") => issue_comment(p, filters),
        ("issues", "closed") => Some(("issue.closed", issue_subject(p.issue.as_ref()?))),
        ("issues", "reopened") => Some(("issue.reopened", issue_subject(p.issue.as_ref()?))),
        ("deployment_status", "created") => deployment(repo, p),
        ("create", _) if p.ref_type == "tag" => {
            Some(("tag.created", format!("GitHub tag {} in {repo}", p.r#ref)))
        }
        ("code_scanning_alert", "created" | "reopened" | "reopened_by_user") => {
            let alert: CodeScanningAlert = read(alert?)?;
            let rule = &alert.rule;
            let summary = if rule.description.is_empty() {
                &rule.id
            } else {
                &rule.description
            };
            Some((
                "security.alert",
                format!("GH C#{}: {summary}", alert.number),
            ))
        }
        // The payload names the kind of secret, never the secret.
        ("secret_scanning_alert", "created" | "reopened" | "publicly_leaked") => {
            let alert: SecretScanningAlert = read(alert?)?;
            Some((
                "security.alert",
                format!("GH S#{}: {}", alert.number, alert.secret_type_display_name),
            ))
        }
        _ => None,
    }
}

/// A finished workflow run that failed, timed out or succeeded.
fn workflow_run(run: &WorkflowRun, filters: &Filters<'_>) -> Option<(&'static str, String)> {
    if !watched(&run.head_branch, &filters.branches) {
        return None;
    }
    let (name, verb) = match run.conclusion.as_str() {
        "failure" => ("ci.failed", "failed"),
        "timed_out" => ("ci.failed", "timed out"),
        "success" => ("ci.succeeded", "succeeded"),
        _ => return None,
    };
    Some((
        name,
        format!("CI {verb} on {}: {}", run.head_branch, run.name),
    ))
}

/// A pull request opened, or one a review was asked on.
fn pull_request(
    p: &Payload,
    pr: &PullRequest,
    filters: &Filters<'_>,
) -> Option<(&'static str, String)> {
    if !watched(&pr.base.r#ref, &filters.branches) {
        return None;
    }
    let name = if p.action == "review_requested" {
        "pr.review_requested"
    } else {
        "pr.opened"
    };
    Some((name, pr_subject(pr)))
}

/// A label added to a pull request, when its label and author are watched.
fn labeled(p: &Payload, pr: &PullRequest, filters: &Filters<'_>) -> Option<(&'static str, String)> {
    if !watched(&pr.base.r#ref, &filters.branches)
        || !any_or_fold(&filters.labels, &p.label.name)
        || !any_or_fold(&filters.authors, &pr.user.login)
    {
        return None;
    }
    Some(("pr.labeled", pr_subject(pr)))
}

/// Commits pushed to a watched branch.
fn push(repo: &str, p: &Payload, filters: &Filters<'_>) -> Option<(&'static str, String)> {
    let branch = p.r#ref.strip_prefix("refs/heads/")?;
    if p.commits.is_empty() || !watched(branch, &filters.branches) {
        return None;
    }
    Some(("push", format!("Push to {branch} in {repo}")))
}

/// A pull request closed: merged, or closed without merging.
fn closed(pr: &PullRequest, filters: &Filters<'_>) -> Option<(&'static str, String)> {
    if !filters.pull_request(pr) {
        return None;
    }
    let name = if pr.merged { "pr.merged" } else { "pr.closed" };
    Some((name, pr_subject(pr)))
}

/// A review that approved or requested changes, or one that only comments
/// with a summary. A comment review without one is a single line comment:
/// it comes as `pull_request_review_comment`, its own event.
fn review(p: &Payload, filters: &Filters<'_>) -> Option<(&'static str, String)> {
    let (pr, review) = (p.pull_request.as_ref()?, p.review.as_ref()?);
    // `review.state` is lowercase in webhooks (the enum of
    // `pull_request_review.dismissed`); the REST API spells it in capitals.
    let name = match review.state.to_ascii_lowercase().as_str() {
        "approved" => "pr.approved",
        "changes_requested" => "pr.changes_requested",
        "commented" if !review.body.trim().is_empty() => "pr.commented",
        _ => return None,
    };
    if !filters.pull_request(pr) {
        return None;
    }
    Some((name, pr_subject(pr)))
}

/// A comment on a line of a pull request's diff.
fn review_comment(p: &Payload, filters: &Filters<'_>) -> Option<(&'static str, String)> {
    let pr = p.pull_request.as_ref()?;
    p.comment?;
    if !filters.pull_request(pr) {
        return None;
    }
    Some(("pr.commented", pr_subject(pr)))
}

/// A comment in an issue's or a pull request's conversation: both come as
/// `issue_comment`, a pull request's with `issue.pull_request`. Its payload
/// names no branch.
fn issue_comment(p: &Payload, filters: &Filters<'_>) -> Option<(&'static str, String)> {
    let issue = p.issue.as_ref()?;
    p.comment?;
    if issue.pull_request.is_none() {
        return Some(("comment.created", issue_subject(issue)));
    }
    if !any_or_fold(&filters.authors, &issue.user.login) {
        return None;
    }
    Some((
        "pr.commented",
        format!("GH P#{}: {}", issue.number, issue.title),
    ))
}

/// A deployment status that succeeded, failed or errored; `pending` and
/// the rest fire nothing.
fn deployment(repo: &str, p: &Payload) -> Option<(&'static str, String)> {
    let (deployment, status) = (p.deployment.as_ref()?, p.deployment_status.as_ref()?);
    let (name, verb) = match status.state.as_str() {
        "success" => ("deploy.succeeded", "succeeded"),
        "failure" => ("deploy.failed", "failed"),
        "error" => ("deploy.failed", "errored"),
        _ => return None,
    };
    let environment = if status.environment.is_empty() {
        &deployment.environment
    } else {
        &status.environment
    };
    Some((name, format!("Deploy {verb} to {environment} in {repo}")))
}

fn pr_subject(pr: &PullRequest) -> String {
    format!("GH P#{}: {}", pr.number, pr.title)
}

fn issue_subject(issue: &Issue) -> String {
    format!("GH I#{}: {}", issue.number, issue.title)
}

/// `value` as `T`.
fn read<T: Default + for<'de> Deserialize<'de>>(value: &Value) -> Option<T> {
    T::deserialize(value).ok()
}

/// Whether `name` matches one of `globs`; none watches everything.
fn watched<S: AsRef<str>>(name: &str, globs: &[S]) -> bool {
    globs.is_empty() || globs.iter().any(|glob| glob::matches(glob.as_ref(), name))
}

/// Whether `value` is in `list`, ignoring case; an empty list takes
/// anything. GitHub logins and label names are case-insensitive.
fn any_or_fold(list: &[&str], value: &str) -> bool {
    let value = value.to_lowercase();
    list.is_empty() || list.iter().any(|item| item.to_lowercase() == value)
}

/// `null` read as the type's zero value, as Go's `encoding/json` does.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}

/// The parts of a GitHub delivery the hook reads. Every field is read the
/// way Go's `encoding/json` reads it: missing or `null` is the zero value.
/// The delivery's `alert` is read apart, once the event says which kind it
/// is.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Payload {
    #[serde(deserialize_with = "nullable")]
    action: String,
    #[serde(deserialize_with = "nullable")]
    repository: Repository,
    workflow_run: Option<WorkflowRun>,
    pull_request: Option<PullRequest>,
    #[serde(deserialize_with = "nullable")]
    label: Named,
    issue: Option<Issue>,
    release: Option<Release>,
    #[serde(deserialize_with = "nullable")]
    r#ref: String,
    #[serde(deserialize_with = "nullable")]
    commits: Vec<IgnoredAny>,
    review: Option<Review>,
    comment: Option<IgnoredAny>,
    deployment: Option<Deployment>,
    deployment_status: Option<DeploymentStatus>,
    #[serde(deserialize_with = "nullable")]
    ref_type: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Repository {
    #[serde(deserialize_with = "nullable")]
    full_name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct User {
    #[serde(deserialize_with = "nullable")]
    login: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Named {
    #[serde(deserialize_with = "nullable")]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WorkflowRun {
    #[serde(deserialize_with = "nullable")]
    name: String,
    #[serde(deserialize_with = "nullable")]
    head_branch: String,
    #[serde(deserialize_with = "nullable")]
    conclusion: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PullRequest {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    title: String,
    #[serde(deserialize_with = "nullable")]
    user: User,
    #[serde(deserialize_with = "nullable")]
    base: GitRef,
    #[serde(deserialize_with = "nullable")]
    merged: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GitRef {
    #[serde(deserialize_with = "nullable")]
    r#ref: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Issue {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    title: String,
    #[serde(deserialize_with = "nullable")]
    user: User,
    /// Set when the issue is a pull request.
    pull_request: Option<IgnoredAny>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Review {
    #[serde(deserialize_with = "nullable")]
    state: String,
    #[serde(deserialize_with = "nullable")]
    body: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Deployment {
    #[serde(deserialize_with = "nullable")]
    environment: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DeploymentStatus {
    #[serde(deserialize_with = "nullable")]
    state: String,
    #[serde(deserialize_with = "nullable")]
    environment: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CodeScanningAlert {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    rule: Rule,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Rule {
    #[serde(deserialize_with = "nullable")]
    id: String,
    #[serde(deserialize_with = "nullable")]
    description: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SecretScanningAlert {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    secret_type_display_name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Release {
    #[serde(deserialize_with = "nullable")]
    tag_name: String,
}

/// A Dependabot alert.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Alert {
    #[serde(deserialize_with = "nullable")]
    number: i64,
    #[serde(deserialize_with = "nullable")]
    security_advisory: Advisory,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Advisory {
    #[serde(deserialize_with = "nullable")]
    summary: String,
}

#[cfg(test)]
mod tests;
