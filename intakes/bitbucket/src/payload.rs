// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Bitbucket Cloud event payload the intake reads, as
//! <https://support.atlassian.com/bitbucket-cloud/docs/event-payloads/>
//! documents them (its "Common entities" for the account, repository,
//! pull request and comment). A field may be missing or `null`: either
//! reads as empty.

use serde::{Deserialize, Deserializer};

/// One delivery: who did it (`actor`), where (`repository`) and the parts
/// its event key carries.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "nullable")]
    pub(crate) actor: Account,
    #[serde(deserialize_with = "nullable")]
    pub(crate) repository: Repository,
    /// `repo:push`'s.
    #[serde(deserialize_with = "nullable")]
    pub(crate) push: Push,
    /// `repo:commit_status_created` and `_updated`'s.
    pub(crate) commit_status: Option<CommitStatus>,
    /// Every `pullrequest:` event's.
    pub(crate) pullrequest: Option<PullRequest>,
    /// `pullrequest:comment_created`'s, `issue:comment_created`'s and
    /// `issue:updated`'s.
    pub(crate) comment: Option<Comment>,
    /// `pullrequest:changes_request_created`'s.
    pub(crate) changes_request: Option<ChangesRequest>,
    /// `pullrequest:approved`'s: the same date and user.
    pub(crate) approval: Option<ChangesRequest>,
    /// Every `issue:` event's.
    pub(crate) issue: Option<Issue>,
    /// `issue:updated`'s: what changed.
    #[serde(deserialize_with = "nullable")]
    pub(crate) changes: IssueChanges,
}

/// A user, team or app user.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Account {
    #[serde(deserialize_with = "nullable")]
    pub(crate) nickname: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) uuid: String,
}

/// The repository: `full_name` is `<workspace>/<repository>`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Repository {
    #[serde(deserialize_with = "nullable")]
    pub(crate) full_name: String,
}

/// A commit status's links: to itself in the API (`self`) and to its
/// commit (`commit`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Links {
    #[serde(rename = "self", deserialize_with = "nullable")]
    pub(crate) api: Href,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) commit: Href,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Href {
    #[serde(deserialize_with = "nullable")]
    pub(crate) href: String,
}

/// A push: one change per reference it updated.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Push {
    #[serde(deserialize_with = "nullable")]
    pub(crate) changes: Vec<Change>,
}

/// A reference's state after (`new`, `null` when deleted) and before
/// (`old`, `null` when created) the push, and up to 5 of its newest
/// commits.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Change {
    pub(crate) new: Option<Reference>,
    pub(crate) old: Option<Reference>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) commits: Vec<Commit>,
}

/// A branch, tag, named branch or bookmark, and its newest commit.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Reference {
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) target: Commit,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Commit {
    #[serde(deserialize_with = "nullable")]
    pub(crate) hash: String,
}

/// A build's status on a commit: `state` is `INPROGRESS`, `SUCCESSFUL` or
/// `FAILED`; `key` tells it from the commit's other statuses.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct CommitStatus {
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) updated_on: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) links: Links,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct PullRequest {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) author: Account,
    #[serde(deserialize_with = "nullable")]
    pub(crate) destination: Endpoint,
}

/// A pull request's destination.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Endpoint {
    #[serde(deserialize_with = "nullable")]
    pub(crate) branch: Named,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Named {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Comment {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
}

/// Who asked for changes, and when.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct ChangesRequest {
    #[serde(deserialize_with = "nullable")]
    pub(crate) date: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) user: Account,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}

/// An issue of the repository's issue tracker.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Issue {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
}

/// The changes of an `issue:updated`: each field `{old, new}`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct IssueChanges {
    pub(crate) status: Option<OldNew>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct OldNew {
    #[serde(deserialize_with = "nullable")]
    pub(crate) old: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) new: String,
}
