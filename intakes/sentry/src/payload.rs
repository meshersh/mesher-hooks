// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of Sentry's webhook payloads the intake reads.
//!
//! They choose an event and filter it. Every field is optional: missing or
//! `null` is empty. Fields the intake does not read are skipped, whatever
//! their values.

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};

/// `null` read as the type's empty value.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}

/// A delivery: what happened and what to.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Payload {
    #[serde(deserialize_with = "nullable")]
    pub(crate) action: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) data: Data,
}

/// What it happened to: one of an issue, an error, an issue alert's event,
/// a metric alert, a comment, an activity alert or a Seer run.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Data {
    pub(crate) issue: Option<Issue>,
    pub(crate) error: Option<Event>,
    pub(crate) event: Option<Event>,
    pub(crate) metric_alert: Option<MetricAlert>,
    /// A comment's.
    pub(crate) comment: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project_slug: String,
    /// An activity alert's, with its issue, read only for being there.
    pub(crate) activity: Option<IgnoredAny>,
    /// A Seer run's: what each step found, read only for being there.
    pub(crate) root_cause: Option<IgnoredAny>,
    pub(crate) solution: Option<IgnoredAny>,
    pub(crate) stop: Option<IgnoredAny>,
}

/// A Sentry issue.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Issue {
    /// Why it has its status, such as `regressed` or `escalating`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) substatus: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) project: Project,
}

/// An issue's project.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Project {
    #[serde(deserialize_with = "nullable")]
    pub(crate) slug: String,
}

/// An error event, as an error or an issue alert carries it.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Event {
    #[serde(deserialize_with = "nullable")]
    pub(crate) url: String,
}

impl Event {
    /// The event's project slug, which its API URL names.
    ///
    /// The URL is `/api/0/projects/<org>/<project>/events/<id>/`; the slug
    /// is empty when it is not.
    pub(crate) fn project(&self) -> &str {
        self.url
            .split_once("/projects/")
            .and_then(|(_, rest)| rest.split('/').nth(1))
            .unwrap_or_default()
    }
}

/// A metric alert.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct MetricAlert {
    #[serde(deserialize_with = "nullable")]
    pub(crate) alert_rule: AlertRule,
}

/// A metric alert's rule.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct AlertRule {
    #[serde(deserialize_with = "nullable")]
    pub(crate) projects: Vec<String>,
}
