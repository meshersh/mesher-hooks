// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Microsoft Planner intake: for a Power Automate flow that starts with a
//! trigger of the Planner connector and posts what it gave with the HTTP
//! action. Planner has no webhooks of its own: Microsoft Graph's change
//! notifications cover To Do tasks (`todoTask`), not Planner's.
//!
//! The HTTP action is set up with the registration's token in a custom
//! header, [`TOKEN_HEADER`], with the trigger's body as its body
//! (`@triggerBody()`), and with an intake URL ending with the event the flow is
//! for (`&event=task.created`, say): the body does not say which trigger
//! gave it. The intake takes a request only when the header holds the token.
//!
//! It writes one event per task: created, completed, or assigned to the
//! person whose Planner connection the flow uses. The connector documents
//! its triggers' body as a list of tasks under `value`. A trigger with
//! **Split on** starts a run for each, whose body is that one task: its
//! event's payload is the body as sent. Without it the body is the list:
//! each event's payload is the body with `value` cut down to its one task,
//! for the first 32 tasks (the most events a host takes for one request; the
//! answer's reason says how many there were). A registration may watch some
//! plans only.
//!
//! The HTTP action sends its request again when it times out or is answered
//! 408, 429 or 5xx. So the dedup key is the event, the task's `id` and the
//! time of what happened: `createdDateTime`, `completedDateTime`, or the
//! latest `assignedDateTime` of its `_assignments`. Without that time there
//! is no key: a task completed again would pass for the first time.
//!
//! Microsoft's documentation:
//! - <https://learn.microsoft.com/en-us/connectors/planner/>: the triggers
//!   (`OnNewTask_V3`, `OnCompleteTask_V3`, `OnTaskAssignedToMe_V2`) and the
//!   fields of their body (`ListTasks_Response_V2`).
//! - <https://learn.microsoft.com/en-us/azure/connectors/connectors-native-http>:
//!   the HTTP action, and turning off its asynchronous pattern for an
//!   endpoint that answers 202 without a `location` header, as an intake's URL
//!   does.
//! - <https://learn.microsoft.com/en-us/azure/logic-apps/expression-functions-reference#triggerbody>:
//!   `triggerBody()`.
//! - <https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-workflow-actions-triggers#trigger-multiple-workflow-runs-on-an-array>:
//!   Split on.
//! - <https://learn.microsoft.com/en-us/azure/logic-apps/error-exception-handling#retry-policies>:
//!   what is sent again.
//! - <https://learn.microsoft.com/en-us/graph/api/resources/change-notifications-api-overview>:
//!   the resources Graph notifies of.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon,
};
use serde_json::{Map, Value};

/// The custom header that carries the registration's token.
pub const TOKEN_HEADER: &str = "X-Hook-Token";

/// The most events a host takes for one request.
const MAX_EVENTS: usize = 32;

/// The longest dedup key a host takes, in bytes: it refuses the whole
/// answer when a key is longer.
const MAX_DEDUP_KEY: usize = 255;

/// Why a request without the token is refused.
const NO_TOKEN: &str = "X-Hook-Token does not match the token";

/// Why a request is refused when its URL does not say which event it is.
const NO_EVENT: &str = "the intake URL needs &event=task.created, task.completed or task.assigned";

/// Why a body without a task is refused.
const NO_TASK: &str =
    "the body holds no Planner task: set the HTTP action's body to @triggerBody()";

/// The events, by the `event` query parameter that names them.
const EVENTS: [(&str, &str); 3] = [
    ("task.created", "A task was created in a plan"),
    ("task.completed", "A task of a plan was completed"),
    (
        "task.assigned",
        "A task was assigned to the person whose Planner connection the flow uses",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("microsoft-planner", env!("CARGO_PKG_VERSION"))
        .description(
            "Planner tasks created, completed and assigned, from Power Automate flows (the HTTP action is premium). Checks the X-Hook-Token custom header.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: each flow's HTTP action sends it in the header X-Hook-Token, to a URL ending with &event=task.created, task.completed or task.assigned",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "plans",
                "Plan ids (empty is every plan the flows send)",
                InputType::String,
            )
            .placeholder("xqQg5FS2LkCp935s-FIFm2QAFkHM"),
        );
    for (name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header(TOKEN_HEADER).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject(NO_TOKEN);
    }
    let event = input.request.query("event").unwrap_or_default();
    if !EVENTS.iter().any(|(name, _)| *name == event) {
        return Output::reject(NO_EVENT);
    }
    let Ok(mut body) = serde_json::from_slice::<Map<String, Value>>(&input.request.body) else {
        return Output::reject(NO_TASK);
    };
    let plans = input.input_strs("plans");
    let watched = |task: &Value| {
        let plan = text(task, "/planId");
        !text(task, "/id").is_empty()
            && (plans.is_empty() || plans.iter().any(|watched| watched.trim() == plan))
    };
    if let Some(Value::Array(tasks)) = body.get_mut("value") {
        let tasks = std::mem::take(tasks);
        // Split on is off: the list, given back one task at a time.
        let tasks: Vec<Value> = tasks.into_iter().filter(watched).collect();
        let found = tasks.len();
        let events = tasks
            .into_iter()
            .take(MAX_EVENTS)
            .map(|task| {
                let key = dedup_key(event, &task);
                let mut payload = body.clone();
                payload.insert("value".into(), Value::Array(vec![task]));
                keyed(EventOut::new(event, Value::Object(payload)), key)
            })
            .collect();
        let mut output = Output::accept(events);
        if found > MAX_EVENTS {
            output.reason =
                format!("the request holds {found} tasks: only the first {MAX_EVENTS} are written");
        }
        return output;
    }
    let task = Value::Object(body);
    if text(&task, "/id").is_empty() {
        return Output::reject(NO_TASK);
    }
    if !watched(&task) {
        return Output::accept(Vec::new());
    }
    let key = dedup_key(event, &task);
    Output::accept(vec![keyed(EventOut::new(event, task), key)])
}

/// `event` with its dedup key, if it can have one.
fn keyed(event: EventOut, key: Option<String>) -> EventOut {
    match key {
        Some(key) => event.dedup_key(key),
        None => event,
    }
}

/// The dedup key of the event `name` of `task`: the same when the HTTP
/// action sends the task again. None without the time it happened.
fn dedup_key(name: &str, task: &Value) -> Option<String> {
    let at = match name {
        "task.created" => text(task, "/createdDateTime"),
        "task.completed" => text(task, "/completedDateTime"),
        // Assigned: the latest assignment.
        _ => task
            .get("_assignments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|assignment| text(assignment, "/value/assignedDateTime"))
            .max()
            .unwrap_or_default(),
    };
    let key = format!("{name}/{}/{at}", text(task, "/id"));
    (!at.is_empty() && key.len() <= MAX_DEDUP_KEY).then_some(key)
}

/// The text at the JSON pointer `at` of `value`: empty when it is missing or
/// not text.
fn text<'a>(value: &'a Value, at: &str) -> &'a str {
    value
        .pointer(at)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
