// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Trello publishes no example of a rendered payload, so the bodies here are
//! the intake's own templates, filled in. The card ids and the date's shape
//! are the examples of
//! <https://support.atlassian.com/trello/docs/automation-variables/>; the
//! other values are made up.

use std::collections::BTreeMap;

use mesher_intake_sdk::Request;
use serde_json::json;

use super::*;

const TOKEN: &str = "t0ken";

/// Values for the templates' variables.
const EXAMPLES: [(&str, &str); 21] = [
    ("{cardidlong}", "571d07b591c8b68aeb4f6acc"),
    ("{cardid}", "FY2OWrnc"),
    ("{cardname}", "Security training"),
    ("{cardlink}", "https://trello.com/c/FY2OWrnc"),
    ("{carddescription}", r#"Say \"hi\"\nthen {start}"#),
    ("{cardlistid}", "5f2b8c0e1d3a4b5c6d7e8f90"),
    ("{cardlistname}", "In progress"),
    ("{cardboardid}", "5f2b8c0e1d3a4b5c6d7e8f91"),
    ("{boardname}", "Support planning"),
    ("{cardboardlink}", "https://trello.com/b/aB3dE5fG"),
    ("{cardlabelnames}", "Marketing, Sales"),
    ("{cardmemberusernames}", "ada, grace"),
    ("{cardduedateisodatetime}", "2021-05-08T12:17:01+03:00"),
    ("{cardduecomplete}", "False"),
    ("{username}", "ada"),
    ("{listid}", "5f2b8c0e1d3a4b5c6d7e8f90"),
    ("{listname}", "In progress"),
    ("{boardid}", "5f2b8c0e1d3a4b5c6d7e8f91"),
    ("{boardlink}", "https://trello.com/b/aB3dE5fG"),
    ("{commenttext}", "Looks good"),
    (
        "{commentlink}",
        "https://trello.com/c/FY2OWrnc#comment-571d07b591c8b68aeb4f6acd",
    ),
];

/// `template` as Trello fills it in: with [`EXAMPLES`], each already escaped
/// to be part of a JSON string.
fn filled(template: &str) -> String {
    EXAMPLES
        .iter()
        .fold(template.to_owned(), |body, (name, value)| {
            body.replace(&format!("\"{name}\""), &format!("\"{value}\""))
        })
}

/// A delivery of `body` for the query `event`, with the token `sent`.
fn delivery(sent: Option<&str>, event: Option<&str>, body: &str) -> HandleInput {
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query: event
                .map(|event| ("event".to_owned(), vec![event.to_owned()]))
                .into_iter()
                .collect::<BTreeMap<_, _>>(),
            headers: sent
                .map(|token| ("x-hook-token".to_owned(), vec![token.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_bytes().to_vec(),
        },
        inputs: [("token".to_owned(), json!(TOKEN))].into_iter().collect(),
        now: String::new(),
    }
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

#[test]
fn declares_a_required_secret_token_and_its_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "trello");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("token", true, true)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "card.created",
            "card.copied",
            "card.moved",
            "card.updated",
            "card.completed",
            "card.archived",
            "card.labeled",
            "card.assigned",
            "card.unassigned",
            "card.due_date_changed",
            "card.due",
            "card.custom_field_changed",
            "card.voted",
            "card.mentioned",
            "member.mentioned",
            "comment.created",
            "attachment.created",
            "checklist.created",
            "checklist.completed",
            "checklist_item.created",
            "checklist_item.completed",
            "checklist_item.reopened",
            "list.created",
        ]
    );
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn hook_json_setup_shows_exactly_the_payload_templates() {
    assert_eq!(
        hook_file::setup_templates(env!("CARGO_MANIFEST_DIR")),
        [TEMPLATE, COMMENT_TEMPLATE, LIST_TEMPLATE]
    );
}

#[test]
fn the_readme_gives_the_templates_header_and_each_url() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    let readme = lines(include_str!("../README.md"));
    assert!(readme.contains(&lines(TEMPLATE)));
    assert!(readme.contains(&lines(COMMENT_TEMPLATE)));
    assert!(readme.contains(&lines(LIST_TEMPLATE)));
    assert!(readme.contains(&format!("{{\"{TOKEN_HEADER}\": \"<token>\"}}")));
    for (name, _) in EVENTS {
        assert!(readme.contains(&format!("&event={name}`")), "{name}");
    }
}

// The comment's payload is the other one and the comment, so a workflow
// reads a card the same way in every event.
#[test]
fn the_comment_template_is_the_template_and_the_comment() {
    let mut comment: Map<String, Value> = serde_json::from_str(COMMENT_TEMPLATE).unwrap();
    assert_eq!(comment.remove("comment_text"), Some(json!("{commenttext}")));
    assert_eq!(comment.remove("comment_url"), Some(json!("{commentlink}")));
    assert_eq!(
        comment,
        serde_json::from_str::<Map<String, Value>>(TEMPLATE).unwrap()
    );
}

#[test]
fn each_event_is_the_one_its_url_names_with_the_body_as_sent() {
    for (name, _) in EVENTS {
        let body = filled(match name {
            "comment.created" => COMMENT_TEMPLATE,
            "list.created" => LIST_TEMPLATE,
            _ => TEMPLATE,
        });
        assert!(!body.contains("\"{"), "{body}");
        assert_eq!(
            handle(&delivery(Some(TOKEN), Some(name), &body)),
            Output::accept(vec![EventOut {
                name: name.into(),
                dedup_key: String::new(),
                payload: serde_json::from_str(&body).unwrap(),
            }])
        );
    }
}

#[test]
fn a_filled_in_comment_keeps_its_text_and_card() {
    let output = handle(&delivery(
        Some(TOKEN),
        Some("comment.created"),
        &filled(COMMENT_TEMPLATE),
    ));
    let payload = &output.events[0].payload;
    assert_eq!(payload["comment_text"], "Looks good");
    assert_eq!(payload["card_id"], "571d07b591c8b68aeb4f6acc");
    assert_eq!(payload["card_description"], "Say \"hi\"\nthen {start}");
}

// Trello says some variables are not always available, not what it writes
// then: the event is written all the same.
#[test]
fn a_variable_left_as_written_does_not_matter() {
    let output = handle(&delivery(Some(TOKEN), Some("card.due"), TEMPLATE));
    assert_eq!(output.events[0].payload["username"], "{username}");
}

#[test]
fn needs_one_of_its_events_in_the_url() {
    let body = filled(TEMPLATE);
    for event in [None, Some(""), Some("card.deleted"), Some("Card.Created")] {
        rejected(&handle(&delivery(Some(TOKEN), event, &body)), NO_EVENT);
    }
}

#[test]
fn refuses_a_body_that_is_not_a_json_object() {
    for body in ["", "card=1", "[]", "\"card\"", "{\"card_name\": \"a\"b\"}"] {
        rejected(
            &handle(&delivery(Some(TOKEN), Some("card.created"), body)),
            NOT_JSON,
        );
    }
}

#[test]
fn refuses_another_token_or_none_before_anything_else() {
    for sent in [None, Some(""), Some("t0ke"), Some("T0KEN"), Some("t0ken ")] {
        rejected(&handle(&delivery(sent, None, "nope")), NO_TOKEN);
    }
}

#[test]
fn an_empty_or_missing_token_never_matches() {
    for sent in [None, Some("")] {
        let mut input = delivery(sent, Some("card.created"), "{}");
        input.inputs.insert("token".into(), json!(""));
        rejected(&handle(&input), NO_TOKEN);
        input.inputs.remove("token");
        rejected(&handle(&input), NO_TOKEN);
    }
}
