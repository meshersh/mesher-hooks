// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of Sentry's webhook payloads the hook reads to choose an event,
//! filter it and give it a subject, decoded as the Go hook's structs are
//! ([`gojson`]). Field names are matched folded: upper case. The Go hook
//! reads no substatus, activity alert or Seer run: those fields are this
//! hook's own, read the same way but leniently ([`Decoder::lenient`]), so
//! that a body the Go hook took is never refused for one of them.

use gojson::{Decoder, Fields, Strings};

/// A delivery: what happened and what to.
#[derive(Debug, Default)]
pub(crate) struct Payload {
    pub(crate) action: String,
    pub(crate) data: Data,
}

impl Fields for Payload {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ACTION" => d.string(&mut self.action),
            "DATA" => d.object(&mut self.data),
            _ => return false,
        }
        true
    }
}

/// What it happened to: one of an issue, an error, an issue alert's event,
/// a metric alert, a comment, an activity alert or a Seer run.
#[derive(Debug, Default)]
pub(crate) struct Data {
    pub(crate) issue: Option<Issue>,
    pub(crate) error: Option<Event>,
    pub(crate) event: Option<Event>,
    pub(crate) triggered_rule: String,
    pub(crate) metric_alert: Option<MetricAlert>,
    // A comment's.
    pub(crate) comment: Option<String>,
    pub(crate) issue_id: String,
    pub(crate) project_slug: String,
    // An activity alert's, with its issue.
    pub(crate) activity: Option<Activity>,
    // A Seer run's: what each step found, read only for being there.
    pub(crate) group_id: String,
    pub(crate) root_cause: Option<Present>,
    pub(crate) solution: Option<Present>,
    pub(crate) stop: Option<Present>,
}

impl Fields for Data {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ISSUE" => d.pointer(&mut self.issue),
            "ERROR" => d.pointer(&mut self.error),
            "EVENT" => d.pointer(&mut self.event),
            "TRIGGERED_RULE" => d.string(&mut self.triggered_rule),
            "METRIC_ALERT" => d.pointer(&mut self.metric_alert),
            "COMMENT" => d.string_pointer(&mut self.comment),
            "ISSUE_ID" => d.id(&mut self.issue_id),
            "PROJECT_SLUG" => d.string(&mut self.project_slug),
            // The Go hook skips these: a value of another shape fails nothing.
            "ACTIVITY" => d.lenient(|d| d.pointer(&mut self.activity)),
            "GROUP_ID" => d.id(&mut self.group_id),
            "ROOT_CAUSE" => d.lenient(|d| d.pointer(&mut self.root_cause)),
            "SOLUTION" => d.lenient(|d| d.pointer(&mut self.solution)),
            "STOP" => d.lenient(|d| d.pointer(&mut self.stop)),
            _ => return false,
        }
        true
    }
}

/// A Sentry issue.
#[derive(Debug, Default)]
pub(crate) struct Issue {
    pub(crate) short_id: String,
    pub(crate) title: String,
    /// Why it has its status, such as `regressed` or `escalating`.
    pub(crate) substatus: String,
    pub(crate) project: Project,
}

impl Fields for Issue {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "SHORTID" => d.string(&mut self.short_id),
            "TITLE" => d.string(&mut self.title),
            "SUBSTATUS" => d.lenient(|d| d.string(&mut self.substatus)),
            "PROJECT" => d.object(&mut self.project),
            _ => return false,
        }
        true
    }
}

/// An issue's project.
#[derive(Debug, Default)]
pub(crate) struct Project {
    pub(crate) slug: String,
}

impl Fields for Project {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "SLUG" => d.string(&mut self.slug),
            _ => return false,
        }
        true
    }
}

/// An error event, as an error or an issue alert carries it.
#[derive(Debug, Default)]
pub(crate) struct Event {
    pub(crate) title: String,
    pub(crate) url: String,
}

impl Event {
    /// The event's project slug, which its API URL names:
    /// `/api/0/projects/<org>/<project>/events/<id>/`; empty when it does
    /// not.
    pub(crate) fn project(&self) -> &str {
        self.url
            .split_once("/projects/")
            .and_then(|(_, rest)| rest.split('/').nth(1))
            .unwrap_or_default()
    }
}

impl Fields for Event {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "TITLE" => d.string(&mut self.title),
            "URL" => d.string(&mut self.url),
            _ => return false,
        }
        true
    }
}

/// A metric alert.
#[derive(Debug, Default)]
pub(crate) struct MetricAlert {
    pub(crate) alert_rule: AlertRule,
}

impl Fields for MetricAlert {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ALERT_RULE" => d.object(&mut self.alert_rule),
            _ => return false,
        }
        true
    }
}

/// A metric alert's rule.
#[derive(Debug, Default)]
pub(crate) struct AlertRule {
    pub(crate) name: String,
    pub(crate) projects: Strings,
}

impl Fields for AlertRule {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "NAME" => d.string(&mut self.name),
            "PROJECTS" => d.strings(&mut self.projects),
            _ => return false,
        }
        true
    }
}

/// The issue activity an activity alert fired on.
#[derive(Debug, Default)]
pub(crate) struct Activity {
    /// Such as `seer_root_cause_completed`.
    pub(crate) kind: String,
}

impl Fields for Activity {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "TYPE" => d.string(&mut self.kind),
            _ => return false,
        }
        true
    }
}

/// An object of which only its being there is read.
#[derive(Debug, Default)]
pub(crate) struct Present;

impl Fields for Present {
    fn field(&mut self, _: &str, _: &mut Decoder<'_>) -> bool {
        false
    }
}
