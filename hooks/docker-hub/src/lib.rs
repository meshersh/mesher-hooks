// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Docker Hub hook: for a Docker Hub repository's webhooks, which post
//! JSON to a URL each time an image is pushed to the repository.
//!
//! Docker Hub documents no signature, secret or header for these requests:
//! a webhook is only a name and a URL (at most 255 characters). So the
//! hook can check only what is in the URL: the webhook's URL carries the
//! registration's token in the query parameter [`TOKEN_PARAM`], and the
//! hook takes a request only when that parameter holds the token. Anyone
//! who has the URL can send it pushes that did not happen: keep the URL
//! secret, as a password.
//!
//! It writes one event, `image.pushed`, for each push. The event's payload
//! is the body exactly as Docker Hub sent it, for the routes' tools and
//! workflows to read; the hook only names the event and gives it a subject
//! (the repository, the tag and who pushed it). A registration may watch
//! some tags only. Docker Hub
//! sends no delivery id: the dedup key is the repository, the tag and the
//! push time, so a push posted twice fires once; a push with no time, or
//! whose key would be over 255 bytes, has none.
//!
//! Docker's documentation:
//! - <https://docs.docker.com/docker-hub/repos/manage/webhooks/>: creating
//!   a webhook, and the payload, with an example (this crate's fixture).

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde::Deserialize;
use serde_json::Value;

mod glob;

/// The query parameter of the webhook's URL that carries the token.
pub const TOKEN_PARAM: &str = "token";

/// The longest dedup key a host takes, in bytes: it refuses the whole
/// answer when a key is longer.
const MAX_DEDUP_KEY: usize = 255;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("docker-hub", env!("CARGO_PKG_VERSION"))
        .description(
            "Images pushed to a Docker Hub repository. Docker Hub signs nothing: checks a token \
             in the webhook's URL, so keep the URL secret.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook URL ends with &token= and this token (letters and digits); \
                 Docker Hub signs nothing, so anyone with the URL can post: keep it secret",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "tags",
                "Tags, as globs such as v* or latest (empty is every tag)",
                InputType::String,
            )
            .placeholder("latest, v*"),
        )
        .event("image.pushed", "An image was pushed to the repository")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.query(TOKEN_PARAM).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("the URL's token parameter does not match the token");
    }
    let Ok(sent) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(body) = Body::deserialize(&sent) else {
        return Output::ignore("the body is not a Docker Hub push");
    };
    let Some(push) = &body.push_data else {
        return Output::ignore("the body has no push_data");
    };
    let tags = input.input_strs("tags");
    if !tags.is_empty() && !tags.iter().any(|tag| glob::matches(tag.trim(), &push.tag)) {
        return Output::accept(Vec::new());
    }
    let (subject, dedup_key) = body.pushed(push);
    Output::accept(vec![
        EventOut::new("image.pushed", sent)
            .subject(&subject)
            .dedup_key(dedup_key),
    ])
}

/// A webhook's body, as far as the hook reads it. Every field is optional.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Body {
    push_data: Option<Push>,
    repository: Repository,
}

/// The push.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Push {
    pushed_at: Value,
    pusher: String,
    tag: String,
}

/// The repository pushed to.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Repository {
    repo_name: String,
    namespace: String,
    name: String,
}

/// A number or a string as text; anything else is empty.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

impl Body {
    /// The repository as `namespace/name`.
    fn repository(&self) -> String {
        let repository = &self.repository;
        if !repository.repo_name.is_empty() {
            repository.repo_name.clone()
        } else if repository.namespace.is_empty() {
            repository.name.clone()
        } else {
            format!("{}/{}", repository.namespace, repository.name)
        }
    }

    /// The subject of the `image.pushed` event for `push`, and its dedup
    /// key (empty when it has none).
    fn pushed(&self, push: &Push) -> (String, String) {
        let repository = self.repository();
        let image = match (repository.as_str(), push.tag.as_str()) {
            ("", "") => "an image".to_owned(),
            ("", tag) => format!("tag {tag}"),
            (repository, "") => repository.to_owned(),
            (repository, tag) => format!("{repository}:{tag}"),
        };
        let mut subject = format!("Docker Hub: {image} pushed");
        if !push.pusher.is_empty() {
            subject.extend([" by ", &push.pusher]);
        }
        let at = text(&push.pushed_at);
        // Without a push time two pushes of a tag would share a key; a
        // repository name (up to 255 characters) and a tag can make it too
        // long for the host.
        let key = [repository.as_str(), &push.tag, &at].join("/");
        if at.is_empty() || key.len() > MAX_DEDUP_KEY {
            return (subject, String::new());
        }
        (subject, key)
    }
}

#[cfg(test)]
mod tests;
