// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Heroku app webhook notification the intake reads, as
//! <https://devcenter.heroku.com/articles/webhook-events> shows them for each
//! entity and <https://devcenter.heroku.com/articles/app-webhooks-schema>
//! describes the envelope. A field may be missing or `null`: either reads as
//! empty.

use serde::{Deserialize, Deserializer};

/// A notification's envelope: its id and what kind of resource it is about
/// (`resource`); the resource as it is now (`data`) is read by [`Build`],
/// [`Release`] or [`Dyno`] once the kind is known.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Notification {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) resource: String,
}

/// A build's `data` (`resource` `build`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Build {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) app: App,
}

/// A release's `data` (`resource` `release`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Release {
    #[serde(deserialize_with = "nullable")]
    pub(crate) id: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) status: String,
    /// Read for its type only, as are `description` and a dyno's `name`:
    /// a wrongly typed one refuses the body.
    pub(crate) version: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) description: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) app: App,
}

/// A dyno's `data` (`resource` `dyno`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Dyno {
    #[serde(deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) state: String,
    #[serde(deserialize_with = "nullable")]
    pub(crate) app: App,
}

/// The app a resource belongs to.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct App {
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
