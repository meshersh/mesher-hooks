// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a ClickUp webhook's body the intake reads, as the examples in
//! <https://developer.clickup.com/docs/webhooktaskpayloads> and its sister
//! pages show them. A field that is missing, `null` or of another type reads
//! as empty.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// One webhook event: what happened (`event`), to what (one of the ids) and,
/// for most, what changed (`history_items`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "lenient")]
    pub(crate) event: String,
    #[serde(rename = "webhook_id", deserialize_with = "id")]
    pub(crate) from: String,
    #[serde(deserialize_with = "lenient")]
    pub(crate) history_items: Vec<HistoryItem>,
    #[serde(deserialize_with = "id")]
    task_id: String,
    #[serde(deserialize_with = "id")]
    list_id: String,
    #[serde(deserialize_with = "id")]
    folder_id: String,
    #[serde(deserialize_with = "id")]
    space_id: String,
    #[serde(deserialize_with = "id")]
    goal_id: String,
    #[serde(deserialize_with = "id")]
    key_result_id: String,
}

impl Webhook {
    /// The id of what the event is about. A key result's body also names its
    /// goal; every other body has one id.
    pub(crate) fn resource_id(&self) -> Option<&str> {
        [
            &self.key_result_id,
            &self.goal_id,
            &self.task_id,
            &self.list_id,
            &self.folder_id,
            &self.space_id,
        ]
        .into_iter()
        .map(String::as_str)
        .find(|id| !id.is_empty())
    }
}

/// One change: the `field` that changed, `before` and `after`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct HistoryItem {
    #[serde(deserialize_with = "id")]
    pub(crate) id: String,
    #[serde(deserialize_with = "lenient")]
    field: String,
    before: Value,
    after: Value,
    /// The comment posted or edited; `null` for any other change.
    pub(crate) comment: Value,
}

impl HistoryItem {
    /// Whether it adds an assignee.
    pub(crate) fn assigns(&self) -> bool {
        self.field == "assignee_add"
    }

    /// Whether it adds a tag: one that is in `after` and not in `before`.
    pub(crate) fn tags(&self) -> bool {
        let before: Vec<&str> = tag_names(&self.before).collect();
        self.field == "tag" && tag_names(&self.after).any(|tag| !before.contains(&tag))
    }
}

/// The names in a list of tags; none when it is not a list.
fn tag_names(tags: &Value) -> impl Iterator<Item = &str> {
    tags.as_array()
        .into_iter()
        .flatten()
        .filter_map(|tag| tag.get("name")?.as_str())
}

/// A value, or its default when it is `null` or of another type.
fn lenient<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + DeserializeOwned,
{
    Ok(T::deserialize(Value::deserialize(input)?).unwrap_or_default())
}

/// An id as text, whether it is sent as text or as a number; empty when it
/// is neither.
fn id<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Ok(match Value::deserialize(input)? {
        Value::String(id) => id,
        Value::Number(id) => id.to_string(),
        _ => String::new(),
    })
}
