// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a CircleCI outbound webhook the intake reads
//! (<https://circleci.com/docs/reference/outbound-webhooks-reference/>):
//! the common `id` and `type`, and the `project`, `workflow`, `pipeline`
//! and, for `job-completed`, `job` sub-entities. A pipeline names its
//! branch or tag in `vcs` (GitHub OAuth app, Bitbucket Cloud and Forgejo
//! pipelines) or in `trigger_parameters` (GitLab, GitHub App and Cursor
//! Origin pipelines). The docs mark most fields optional and the payloads
//! open maps: a field may be missing or `null`, and either reads as empty.

use serde::{Deserialize, Deserializer};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Body {
    /// The event's id, the same on a duplicated request.
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    /// `workflow-completed` or `job-completed`.
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
    #[serde(deserialize_with = "nullable")]
    pub(crate) workflow: Workflow,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pipeline: Pipeline,
    /// `job-completed`'s.
    pub(crate) job: Option<Job>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Project {
    /// Such as `webhook-service`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    /// Such as `github/circleci/webhook-service`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) slug: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Workflow {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    /// Decoded for its type only: a wrongly typed one refuses the body.
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    /// `success`, `failed`, `error`, `canceled` or `unauthorized`; not in
    /// job events.
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Job {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    /// Decoded for its type only: a wrongly typed one refuses the body.
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    /// `success`, `failed`, `canceled` or `unauthorized`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Pipeline {
    #[serde(deserialize_with = "nullable")]
    vcs: Vcs,
    #[serde(deserialize_with = "nullable")]
    trigger_parameters: TriggerParameters,
}

impl Pipeline {
    /// The branch built; empty for a tag.
    pub(crate) fn branch(&self) -> &str {
        or(&self.vcs.branch, &self.trigger_parameters.git.branch)
    }
}

/// `first`, else `second`.
fn or<'a>(first: &'a str, second: &'a str) -> &'a str {
    if first.is_empty() { second } else { first }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Vcs {
    #[serde(deserialize_with = "nullable")]
    branch: String,
    /// Decoded for its type only: a wrongly typed one refuses the body.
    #[serde(deserialize_with = "nullable")]
    tag: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TriggerParameters {
    #[serde(deserialize_with = "nullable")]
    git: Git,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Git {
    #[serde(deserialize_with = "nullable")]
    branch: String,
    /// Decoded for its type only: a wrongly typed one refuses the body.
    #[serde(deserialize_with = "nullable")]
    tag: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
