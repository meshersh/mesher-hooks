// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Shortcut webhook's body the intake reads, as
//! <https://developer.shortcut.com/api/webhook/v1> shows them. A field that
//! is missing, `null` or of another type reads as empty.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

/// One webhook event: the change a member made.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "id")]
    pub(crate) id: String,
    /// The entity the change was made on, when there is a single one.
    #[serde(deserialize_with = "id")]
    pub(crate) primary_id: String,
    #[serde(deserialize_with = "lenient")]
    pub(crate) actions: Vec<Action>,
}

/// What the change did to one entity.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Action {
    #[serde(deserialize_with = "id")]
    pub(crate) id: String,
    /// Such as `story` or `epic`.
    #[serde(deserialize_with = "lenient")]
    pub(crate) entity_type: String,
    /// `create`, `update` or `delete`.
    #[serde(rename = "action", deserialize_with = "lenient")]
    pub(crate) verb: String,
    /// The attributes that changed: each `{"old", "new"}`, or
    /// `{"adds", "removes"}` for a list.
    #[serde(deserialize_with = "lenient")]
    pub(crate) changes: Map<String, Value>,
}

impl Action {
    /// Whether it turned a story completed.
    pub(crate) fn completes(&self) -> bool {
        self.change("completed", "new") == Some(&Value::Bool(true))
    }

    /// Whether it added an owner.
    pub(crate) fn assigns(&self) -> bool {
        self.change("owner_ids", "adds")
            .and_then(Value::as_array)
            .is_some_and(|added| !added.is_empty())
    }

    /// The `part` (`new`, `adds`, ...) of the change of `attribute`.
    fn change(&self, attribute: &str, part: &str) -> Option<&Value> {
        self.changes.get(attribute)?.get(part)
    }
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
