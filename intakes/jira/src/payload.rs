// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Jira webhook's or Automation rule's body the intake reads.
//! A field may be missing or `null`: either reads as empty. Keys the intake
//! does not read are skipped.

use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// A Jira user.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Person {
    /// The account id, which names one person for good.
    #[serde(deserialize_with = "nullable")]
    pub(crate) account_id: String,
}

/// A project.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Project {
    /// Its key, such as `ABC`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) key: String,
}

/// An issue.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Issue {
    /// Its key, such as `ABC-7`.
    #[serde(deserialize_with = "nullable")]
    pub(crate) key: String,
    /// Its fields.
    #[serde(deserialize_with = "nullable")]
    pub(crate) fields: IssueFields,
}

/// An issue's fields.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct IssueFields {
    /// Its project.
    pub(crate) project: Option<Project>,
    /// Who it is assigned to.
    pub(crate) assignee: Option<Person>,
    /// Its labels.
    #[serde(deserialize_with = "nullable")]
    pub(crate) labels: Vec<String>,
}

/// A comment.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Comment {
    /// Its text (API v2) or Atlassian document (v3), as it was sent.
    pub(crate) body: Value,
    /// Who wrote it.
    pub(crate) author: Option<Person>,
    /// Who last edited it.
    pub(crate) update_author: Option<Person>,
}

/// What an update changed.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Changelog {
    /// The changes.
    #[serde(deserialize_with = "nullable")]
    pub(crate) items: Vec<Change>,
}

/// One field's change.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Change {
    /// The field's name.
    #[serde(deserialize_with = "nullable")]
    pub(crate) field: String,
    /// The field's id (`status`, `customfield_10010`): unlike its name, a
    /// custom field cannot take a system field's.
    #[serde(deserialize_with = "nullable")]
    pub(crate) field_id: String,
    /// Its value after, as text.
    #[serde(rename = "toString", deserialize_with = "nullable")]
    pub(crate) to: String,
    /// Its value after, raw: an assignee's account id, whose `toString`
    /// Atlassian's Jira events reference shows as `null`.
    #[serde(rename = "to", deserialize_with = "nullable")]
    pub(crate) to_raw: String,
}

/// A webhook's body, or an Automation rule's "Work item data (Jira format)".
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Payload {
    /// The webhook event, such as `jira:issue_created`; none from a rule.
    #[serde(deserialize_with = "nullable")]
    pub(crate) webhook_event: String,
    /// Jira's own name for what happened, such as `issue_commented` on the
    /// `jira:issue_updated` a comment also sends.
    #[serde(rename = "issue_event_type_name", deserialize_with = "nullable")]
    pub(crate) issue_event_type: String,
    /// When, in milliseconds since 1970.
    #[serde(deserialize_with = "nullable")]
    pub(crate) timestamp: i64,
    /// Who acted: changed the issue, or ran the rule.
    pub(crate) user: Option<Person>,
    /// The issue.
    pub(crate) issue: Option<Issue>,
    /// The comment, for a comment's event.
    pub(crate) comment: Option<Comment>,
    /// What an update changed.
    pub(crate) changelog: Option<Changelog>,
}

/// `body` decoded, or none when it is not JSON of the payload's shape:
/// `null` is an empty payload.
pub(crate) fn parse(body: &[u8]) -> Option<Payload> {
    serde_json::from_slice::<Option<Payload>>(body)
        .ok()
        .map(Option::unwrap_or_default)
}

/// A value that may be `null`, which reads as its default.
pub(crate) fn nullable<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn null_is_an_empty_payload() {
        let p = parse(b" null ").unwrap();
        assert!(p.issue.is_none());
    }

    #[test]
    fn a_body_is_one_json_value() {
        assert!(parse(b"{} {}").is_none());
        assert!(parse(b"").is_none());
    }

    #[test]
    fn fields_are_read_by_their_names() {
        let body = br#"{"timestamp":17,"issue":{"key":"A-1","fields":{"labels":["x","y"],
            "assignee":{"accountId":"a","displayName":"Ada"},"project":{"key":"P"}}},
            "changelog":{"items":[{"field":"status","fieldId":"status","to":"3",
            "toString":"Done"}]},"comment":{"body":"hi","author":{"accountId":"c"},
            "updateAuthor":null}}"#;
        let p = parse(body).unwrap();
        assert_eq!(p.timestamp, 17);
        let issue = p.issue.unwrap();
        assert_eq!(issue.key, "A-1");
        let f = &issue.fields;
        assert_eq!(f.labels, ["x", "y"]);
        assert_eq!(f.assignee.as_ref().unwrap().account_id, "a");
        assert_eq!(f.project.as_ref().unwrap().key, "P");
        let items = &p.changelog.as_ref().unwrap().items;
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(
            (
                item.field.as_str(),
                item.field_id.as_str(),
                item.to.as_str(),
                item.to_raw.as_str()
            ),
            ("status", "status", "Done", "3")
        );
        let comment = p.comment.unwrap();
        assert_eq!(comment.body, "hi");
        assert_eq!(comment.author.unwrap().account_id, "c");
        assert!(comment.update_author.is_none());
    }

    #[test]
    fn null_fields_are_empty() {
        let body = br#"{"webhookEvent":null,"issue_event_type_name":null,"timestamp":null,
            "issue":{"key":null,"fields":null},"changelog":{"items":null},
            "comment":{"body":null}}"#;
        let p = parse(body).unwrap();
        assert_eq!(p.webhook_event, "");
        assert_eq!(p.issue_event_type, "");
        assert_eq!(p.timestamp, 0);
        let issue = p.issue.unwrap();
        assert_eq!(issue.key, "");
        assert_eq!(issue.fields.labels, Vec::<String>::new());
        assert_eq!(p.changelog.unwrap().items.len(), 0);
        assert!(p.comment.unwrap().body.is_null());
    }

    #[test]
    fn keys_no_field_has_are_skipped() {
        let body = br#"{"x":0,"user":{"x":0},"issue":{"x":0,"key":"A-1","fields":{"x":0,
            "summary":1,"project":{"x":0}}},"comment":{"x":0},
            "changelog":{"x":0,"items":[{"x":0,"field":"f"}]}}"#;
        let p = parse(body).unwrap();
        assert_eq!(p.changelog.unwrap().items[0].field, "f");
    }

    #[test]
    fn keys_are_matched_in_their_own_case() {
        let p = parse(br#"{"WebhookEvent":"a","webhookEvent":"b"}"#).unwrap();
        assert_eq!(p.webhook_event, "b");
    }

    #[test]
    fn a_key_given_twice_is_not_the_payload() {
        assert!(parse(br#"{"webhookEvent":"a","webhookEvent":"b"}"#).is_none());
    }

    #[test]
    fn a_timestamp_must_be_an_integer() {
        for timestamp in ["9223372036854775808", "1e3", "1.0", "\"1\"", "-0"] {
            let body = format!(r#"{{"timestamp":{timestamp}}}"#);
            assert!(parse(body.as_bytes()).is_none(), "{timestamp}");
        }
    }

    #[test]
    fn bytes_that_are_not_utf8_are_not_json() {
        assert!(parse(b"{\"webhookEvent\":\"a\xffb\"}").is_none());
    }
}
