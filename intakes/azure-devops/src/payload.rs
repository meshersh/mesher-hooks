// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of an Azure DevOps service hook event the intake reads, as the
//! sample payloads of
//! <https://learn.microsoft.com/en-us/azure/devops/service-hooks/events?view=azure-devops>
//! show them: `{"eventType", "resource", ...}`, the resource's shape chosen
//! by the event. A field may be missing or `null` (the subscription's
//! **Resource details to send** can be Minimal or None): either reads as
//! empty.

use serde::{Deserialize, Deserializer};
use serde_json::Value;

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Webhook {
    /// The event ID, such as `build.complete`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) event_type: String,
}

/// `build.complete`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Build {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(rename = "buildNumber", deserialize_with = "nullable")]
    pub(crate) number: String,
    /// `succeeded`, `partiallySucceeded`, `failed` and others.
    #[serde(deserialize_with = "nullable")]
    pub(crate) result: String,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) definition: Named,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Named,
    #[serde(deserialize_with = "nullable")]
    pub(crate) repository: Named,
}

/// `ms.vss-pipelines.stage-state-changed-event`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct StageEvent {
    #[serde(deserialize_with = "nullable")]
    pub(crate) stage: Stage,
    #[serde(deserialize_with = "nullable")]
    pub(crate) run: Run,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) pipeline: Named,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Stage {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) display_name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) result: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Run {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// A pull request, the resource of `git.pullrequest.created` and the
/// `pullRequest` of a comment event.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct PullRequest {
    #[serde(deserialize_with = "nullable")]
    pub(crate) repository: Repository,
    #[serde(rename = "pullRequestId", deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// Not read: decoded so a wrongly typed value still turns the body away.
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Repository {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Named,
}

/// `ms.vss-code.git-pullrequest-comment-event`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct CommentEvent {
    #[serde(deserialize_with = "nullable")]
    pub(crate) comment: Comment,
    #[serde(deserialize_with = "nullable")]
    pub(crate) pull_request: PullRequest,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Comment {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// `text`, `codeChange`, `system` or `unknown`.
    #[serde(rename = "commentType", deserialize_with = "nullable")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) last_content_updated_date: String,
}

/// `workitem.created`'s resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct WorkItem {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: u64,
    /// Reference name to value, such as `System.Title`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) fields: serde_json::Map<String, Value>,
}

impl WorkItem {
    /// The field `name` as text: a string or a number; else empty.
    pub(crate) fn field(&self, name: &str) -> String {
        match self.fields.get(name) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Named {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
