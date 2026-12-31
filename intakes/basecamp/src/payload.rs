// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Basecamp webhook's body the intake reads, as
//! <https://github.com/basecamp/bc3-api/blob/master/sections/webhooks.md>
//! shows them. A field that is missing, `null` or of another type reads as
//! empty.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// One event: what happened (`kind`) and to what (`recording`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "id")]
    pub(crate) id: String,
    #[serde(deserialize_with = "lenient")]
    pub(crate) kind: String,
    #[serde(deserialize_with = "lenient")]
    details: Details,
    #[serde(deserialize_with = "lenient")]
    pub(crate) recording: Recording,
}

impl Webhook {
    /// Whether an assignment change adds someone.
    pub(crate) fn assigns(&self) -> bool {
        !self.details.added_person_ids.is_empty()
    }

    /// Whether an assignment change removes someone.
    pub(crate) fn unassigns(&self) -> bool {
        !self.details.removed_person_ids.is_empty()
    }
}

/// An assignment change's `details`: whom it added and removed.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Details {
    #[serde(deserialize_with = "lenient")]
    added_person_ids: Vec<Value>,
    #[serde(deserialize_with = "lenient")]
    removed_person_ids: Vec<Value>,
}

/// The to-do, card, message, ... the event is about.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Recording {
    #[serde(deserialize_with = "lenient")]
    pub(crate) bucket: Bucket,
}

/// The project a recording is in.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Bucket {
    #[serde(deserialize_with = "id")]
    pub(crate) id: String,
    #[serde(deserialize_with = "lenient")]
    pub(crate) name: String,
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
