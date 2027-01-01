// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Rootly webhook delivery the intake reads, as
//! <https://docs.rootly.com/configuration/event-payloads.md> shows them. A
//! field may be missing or `null`: either reads as empty.

use serde::{Deserialize, Deserializer};

/// A delivery: what happened (`event`) and to what (`data`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Webhook {
    #[serde(deserialize_with = "nullable")]
    pub(crate) event: Meta,
    #[serde(deserialize_with = "nullable")]
    pub(crate) data: Data,
}

/// The event's `id`, the same on every retry of a delivery, and its `type`,
/// such as `incident.created`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Meta {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub(crate) kind: String,
}

/// The event's `data`: an incident (`incident.*`) or an alert (`alert.*`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Data {
    // An incident's.
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    pub(crate) sequential_id: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) title: String,
    // An alert's.
    #[serde(deserialize_with = "nullable")]
    pub(crate) summary: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) alert_urgency: Urgency,
}

/// An alert's urgency: its level (`urgency`, such as `high`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Urgency {
    #[serde(deserialize_with = "nullable")]
    pub(crate) urgency: String,
}

/// A value, or its default when it is `null`.
fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}
