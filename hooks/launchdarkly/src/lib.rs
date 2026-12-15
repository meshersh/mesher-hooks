// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The LaunchDarkly hook: for LaunchDarkly's webhooks, which post each
//! change in an account (a flag turned on, a project created, a member
//! invited, ...) as JSON, the same entry the change history (audit log)
//! keeps.
//!
//! A webhook with a secret signs its body: the [`SIGNATURE_HEADER`] header
//! holds the hex HMAC-SHA256 of the body under the secret. The hook takes a
//! request only when it does, so the webhook must have **Sign this webhook**
//! checked.
//!
//! It writes one event for a feature flag created, deleted, turned on or
//! off, its targeting changed, and an approval requested for a change to
//! it. Each event's payload is the entry exactly as LaunchDarkly sent it,
//! for the routes' tools and workflows to read; the hook only names the
//! event and gives it a subject naming the flag and environment from the
//! entry's resource. An entry with several flag changes writes an event for
//! each, each with the whole entry. Any other change (an environment, a
//! member, a flag's name or tags, ...) is accepted and writes nothing.
//!
//! An entry names the actions it records in `accesses`; the event comes
//! from the action on a flag resource. Whether `updateOn` turned the flag
//! on or off is read from the entry's `currentVersion` (the flag, whose
//! `environments.<key>.on` says), else from its `titleVerb` ("turned on the
//! flag"), else it is `flag.toggled`. Creating or deleting a flag affects
//! every environment of its project, so those events name no environment
//! and count once per flag. The dedup key is the entry's `_id` with the
//! event and the resource, so a retried delivery fires once.
//!
//! LaunchDarkly's documentation:
//! - <https://launchdarkly.com/docs/home/infrastructure/webhooks>: creating
//!   a webhook, signing it (`X-LD-Signature`), its policy filter and the
//!   payload format.
//! - <https://launchdarkly.com/docs/api/webhooks>: the payload, an audit log
//!   entry, with an example (this crate's `environment_name` fixture).
//! - <https://launchdarkly.com/docs/api/audit-log/get-audit-log-entry>: the
//!   audit log entry's fields (`AuditLogEntryRep`), with an example for
//!   each (this crate's `flag_turned_on` fixture).
//! - <https://launchdarkly.com/docs/home/account/roles/role-actions>: the
//!   feature flag actions (`createFlag`, `updateOn`, `updateRules`, ...)
//!   and the flag resource `proj/*:env/*:flag/*`.
//! - <https://launchdarkly.com/docs/api/feature-flags/get-feature-flag>:
//!   the flag representation and its `environments.<key>.on`.

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde::Deserialize;
use serde_json::Value;

/// The header that carries the body's signature.
pub const SIGNATURE_HEADER: &str = "X-LD-Signature";

/// The flag actions that change who gets which variation: the role
/// actions docs' targeting actions, but for workflows and scheduled changes.
const TARGETING: [&str; 6] = [
    "updateExpiringTargets",
    "updateRules",
    "updateTargets",
    "updateFallthrough",
    "updateOffVariation",
    "updatePrerequisites",
];

/// The longest dedup key a host takes, in bytes: it refuses the whole
/// answer when a key is longer.
const MAX_DEDUP_KEY: usize = 255;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("launchdarkly", env!("CARGO_PKG_VERSION"))
        .description(
            "Feature flags created, deleted, turned on or off, targeting changed, approvals \
             requested. Checks X-LD-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret: the webhook's secret (Sign this webhook checked)",
            )
            .secret()
            .required(),
        )
        .event("flag.created", "A feature flag was created")
        .event("flag.deleted", "A feature flag was deleted")
        .event(
            "flag.turned_on",
            "A feature flag's targeting was turned on in an environment",
        )
        .event(
            "flag.turned_off",
            "A feature flag's targeting was turned off in an environment",
        )
        .event(
            "flag.toggled",
            "A feature flag's targeting was turned on or off, and the entry does not say which",
        )
        .event(
            "flag.targeting_changed",
            "A feature flag's rules, targets, expiring targets, default or off variation, or \
             prerequisites changed",
        )
        .event(
            "approval.requested",
            "An approval was requested for a change to a flag",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = input.request.header(SIGNATURE_HEADER).unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &input.request.body, signature.trim()) {
        return Output::reject("X-LD-Signature does not match the secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(entry) = Entry::deserialize(&body) else {
        return Output::ignore("the body is not a LaunchDarkly change history entry");
    };
    // The name, subject and key of each event.
    let mut found = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for access in &entry.accesses {
        let Some(resource) = FlagResource::parse(&access.resource) else {
            continue;
        };
        let Some(kind) = entry.kind_of(&body, &access.action, &resource) else {
            continue;
        };
        // Creating or deleting a flag affects every environment of its
        // project (the role actions docs): one event per flag, naming no
        // environment, however many environments the entry lists.
        let (resource, specifier) = if kind.project_wide {
            let specifier = format!("proj/{}:flag/{}", resource.project, resource.flag);
            let resource = FlagResource {
                environment: "",
                ..resource
            };
            (resource, specifier)
        } else {
            (resource, access.resource.clone())
        };
        if seen.insert((kind.name, specifier.clone())) {
            found.push(entry.event(kind, &resource, &specifier));
        }
    }
    // Each event's payload is the whole entry: a copy for each but the
    // last, which takes it.
    let mut events = Vec::with_capacity(found.len());
    let last = found.pop();
    for (name, subject, key) in found {
        events.push(event(name, body.clone(), &subject, key));
    }
    if let Some((name, subject, key)) = last {
        events.push(event(name, body, &subject, key));
    }
    Output::accept(events)
}

/// The event `name` with `payload`, `subject` and, if any, `key`.
fn event(name: &str, payload: Value, subject: &str, key: Option<String>) -> EventOut {
    let event = EventOut::new(name, payload).subject(subject);
    match key {
        Some(key) => event.dedup_key(key),
        None => event,
    }
}

/// A change history entry, as far as the hook reads it. Every field is
/// optional.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "_id")]
    id: String,
    accesses: Vec<Access>,
    kind: String,
    name: String,
    title_verb: String,
}

/// One action on one resource.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Access {
    action: String,
    resource: String,
}

/// A flag resource specifier, `proj/<project>:env/<environment>:flag/<flag>`.
#[derive(Debug, PartialEq, Eq)]
struct FlagResource<'a> {
    project: &'a str,
    environment: &'a str,
    flag: &'a str,
}

impl<'a> FlagResource<'a> {
    /// The keys `specifier` names, when it is a flag's. A key ends at `;`,
    /// where a specifier's tags would start.
    fn parse(specifier: &'a str) -> Option<Self> {
        let (mut project, mut environment, mut flag) = (None, None, None);
        for part in specifier.split(':') {
            let (kind, key) = part.split_once('/')?;
            let key = key.split(';').next().unwrap_or_default();
            match kind {
                "proj" => project = Some(key),
                "env" => environment = Some(key),
                "flag" => flag = Some(key),
                _ => {}
            }
        }
        let flag = flag.filter(|key| !key.is_empty())?;
        Some(Self {
            project: project.unwrap_or_default(),
            environment: environment.unwrap_or_default(),
            flag,
        })
    }
}

/// An event the hook writes: its name and what happened, in words.
#[derive(Debug, Clone, Copy)]
struct Kind {
    name: &'static str,
    verb: &'static str,
    project_wide: bool,
}

impl Entry {
    /// The event `action` on the flag `resource` makes, if any.
    fn kind_of(&self, body: &Value, action: &str, resource: &FlagResource<'_>) -> Option<Kind> {
        let (name, verb) = match action {
            "createFlag" => ("flag.created", "created"),
            "deleteFlag" => ("flag.deleted", "deleted"),
            "updateOn" => match self.turned_on(body, resource.environment) {
                Some(true) => ("flag.turned_on", "turned on"),
                Some(false) => ("flag.turned_off", "turned off"),
                None => ("flag.toggled", "turned on or off"),
            },
            "createApprovalRequest" => ("approval.requested", "has an approval request"),
            action if TARGETING.contains(&action) => {
                ("flag.targeting_changed", "targeting changed")
            }
            _ => return None,
        };
        let project_wide = matches!(action, "createFlag" | "deleteFlag");
        Some(Kind {
            name,
            verb,
            project_wide,
        })
    }

    /// Whether the flag is now on in `environment`: from the entry's
    /// (`body`'s) `currentVersion`, else from the title's verb.
    fn turned_on(&self, body: &Value, environment: &str) -> Option<bool> {
        let current = body["currentVersion"]["environments"][environment]["on"].as_bool();
        current.or_else(|| {
            let verb = self.title_verb.trim();
            if verb.starts_with("turned on") {
                Some(true)
            } else if verb.starts_with("turned off") {
                Some(false)
            } else {
                None
            }
        })
    }

    /// The name, subject and dedup key (none when it would be too long for
    /// the host) of the event `kind` for the flag `resource` (as `specifier`
    /// writes it).
    fn event(
        &self,
        kind: Kind,
        resource: &FlagResource<'_>,
        specifier: &str,
    ) -> (&'static str, String, Option<String>) {
        // `name` is the name of the entry's resource: a flag's only when
        // its `kind` is `flag`.
        let flag = match self.name.trim() {
            name if self.kind == "flag" && !name.is_empty() => name,
            _ => resource.flag,
        };
        let mut subject = format!("LaunchDarkly flag {flag} {}", kind.verb);
        if !resource.environment.is_empty() {
            subject.extend([" in ", resource.environment]);
        }
        let key = [self.id.as_str(), kind.name, specifier].join("/");
        let key = (key.len() <= MAX_DEDUP_KEY).then_some(key);
        (kind.name, subject, key)
    }
}

#[cfg(test)]
mod tests;
