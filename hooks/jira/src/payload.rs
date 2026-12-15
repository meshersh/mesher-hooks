// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Jira webhook's or Automation rule's body the hook reads,
//! decoded as the Go hook's structs are ([`gojson`]). Field names are matched
//! folded: upper case.

use gojson::{Decoder, Fields, Slice, Strings};

/// A Jira user.
#[derive(Debug, Default)]
pub(crate) struct Person {
    /// The account id, which names one person for good.
    pub(crate) account_id: String,
    /// The name shown, which anybody can change. Not read: decoded so a
    /// name of the wrong type still refuses the body, as Go's did.
    pub(crate) display_name: String,
}

impl Fields for Person {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ACCOUNTID" => d.string(&mut self.account_id),
            "DISPLAYNAME" => d.string(&mut self.display_name),
            _ => return false,
        }
        true
    }
}

/// A project.
#[derive(Debug, Default)]
pub(crate) struct Project {
    /// Its key, such as `ABC`.
    pub(crate) key: String,
}

impl Fields for Project {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "KEY" => d.string(&mut self.key),
            _ => return false,
        }
        true
    }
}

/// An issue.
#[derive(Debug, Default)]
pub(crate) struct Issue {
    /// Its key, such as `ABC-7`.
    pub(crate) key: String,
    /// Its fields.
    pub(crate) fields: IssueFields,
}

impl Fields for Issue {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "KEY" => d.string(&mut self.key),
            "FIELDS" => d.object(&mut self.fields),
            _ => return false,
        }
        true
    }
}

/// An issue's fields.
#[derive(Debug, Default)]
pub(crate) struct IssueFields {
    /// Its title. Not read: decoded so a title of the wrong type still
    /// refuses the body, as Go's did.
    pub(crate) summary: String,
    /// Its project.
    pub(crate) project: Option<Project>,
    /// Who it is assigned to.
    pub(crate) assignee: Option<Person>,
    /// Its labels.
    pub(crate) labels: Strings,
}

impl Fields for IssueFields {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "SUMMARY" => d.string(&mut self.summary),
            "PROJECT" => d.pointer(&mut self.project),
            "ASSIGNEE" => d.pointer(&mut self.assignee),
            "LABELS" => d.strings(&mut self.labels),
            _ => return false,
        }
        true
    }
}

/// A comment.
#[derive(Debug, Default)]
pub(crate) struct Comment {
    /// The JSON of its text (API v2) or Atlassian document (v3), as it was
    /// sent; empty when it was not.
    pub(crate) body: String,
    /// Who wrote it.
    pub(crate) author: Option<Person>,
    /// Who last edited it.
    pub(crate) update_author: Option<Person>,
}

impl Fields for Comment {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "BODY" => d.raw(&mut self.body),
            "AUTHOR" => d.pointer(&mut self.author),
            "UPDATEAUTHOR" => d.pointer(&mut self.update_author),
            _ => return false,
        }
        true
    }
}

/// What an update changed.
#[derive(Debug, Default)]
pub(crate) struct Changelog {
    /// The changes.
    pub(crate) items: Slice<Change>,
}

impl Fields for Changelog {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "ITEMS" => d.slice(&mut self.items, Decoder::object),
            _ => return false,
        }
        true
    }
}

/// One field's change.
#[derive(Debug, Default)]
pub(crate) struct Change {
    /// The field's name.
    pub(crate) field: String,
    /// The field's id (`status`, `customfield_10010`): unlike its name, a
    /// custom field cannot take a system field's.
    pub(crate) field_id: String,
    /// Its value after, as text.
    pub(crate) to: String,
    /// Its value after, raw: an assignee's account id, whose `toString`
    /// Atlassian's Jira events reference shows as `null`.
    pub(crate) to_raw: String,
}

impl Fields for Change {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "FIELD" => d.string(&mut self.field),
            "FIELDID" => d.id(&mut self.field_id),
            "TO" => d.id(&mut self.to_raw),
            "TOSTRING" => d.string(&mut self.to),
            _ => return false,
        }
        true
    }
}

/// A webhook's body, or an Automation rule's "Work item data (Jira format)".
#[derive(Debug, Default)]
pub(crate) struct Payload {
    /// The webhook event, such as `jira:issue_created`; none from a rule.
    pub(crate) webhook_event: String,
    /// Jira's own name for what happened, such as `issue_commented` on the
    /// `jira:issue_updated` a comment also sends.
    pub(crate) issue_event_type: String,
    /// When, in milliseconds since 1970.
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

impl Fields for Payload {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "WEBHOOKEVENT" => d.string(&mut self.webhook_event),
            "ISSUE_EVENT_TYPE_NAME" => d.string(&mut self.issue_event_type),
            "TIMESTAMP" => d.int(&mut self.timestamp),
            "USER" => d.pointer(&mut self.user),
            "ISSUE" => d.pointer(&mut self.issue),
            "COMMENT" => d.pointer(&mut self.comment),
            "CHANGELOG" => d.pointer(&mut self.changelog),
            _ => return false,
        }
        true
    }
}

/// `body` decoded as Go's `json.Unmarshal` into the payload does it, or none
/// when Go's fails: `null` is an empty payload.
pub(crate) fn parse(body: &[u8]) -> Option<Payload> {
    let (payload, ok) = gojson::unmarshal::<Payload>(&gojson::lossy(body));
    ok.then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn a_body_is_one_object_or_null() {
        assert!(parse(b" null ").is_some_and(|p| p.issue.is_none()));
        assert!(parse(b"{} {}").is_none());
        assert!(parse(b"[]").is_none());
        assert!(parse(b"").is_none());
        let p = parse(br#"{"timestamp":-0,"issue":{"key":"A-1","fields":null}}"#).unwrap();
        assert_eq!(p.timestamp, 0);
        assert_eq!(p.issue.unwrap().key, "A-1");
    }

    #[test]
    fn fields_are_read_as_go_reads_them() {
        // Keys in any case, a later key over an earlier one, objects merged,
        // a slice decoded into the elements an earlier one left.
        let body = br#"{"ISSUE":{"key":"A-1","fields":{"labels":["x","y"],"Labels":[null],
            "ASSIGNEE":{"accountId":"a"},"assignee":{"displayName":"Ada"},
            "project":{"key":"P"}}},
            "changelog":{"items":[{"field":"status"},{"field":"x"}],
            "items":[{"toString":"Done"}]},"comment":{"body":null,"author":{"accountId":"c"},
            "updateAuthor":null},"timestamp":"#;
        let p = parse(&[&body[..], b"17}"].concat()).unwrap();
        assert_eq!(p.timestamp, 17);
        let issue = p.issue.unwrap();
        let f = &issue.fields;
        assert_eq!(f.labels.as_slice(), ["x"]);
        let assignee = f.assignee.as_ref().unwrap();
        assert_eq!(
            (assignee.account_id.as_str(), assignee.display_name.as_str()),
            ("a", "Ada")
        );
        assert_eq!(f.project.as_ref().unwrap().key, "P");
        let items = p.changelog.as_ref().unwrap().items.as_slice();
        assert_eq!(items.len(), 1);
        assert_eq!(
            (items[0].field.as_str(), items[0].to.as_str()),
            ("status", "Done")
        );
        let comment = p.comment.unwrap();
        assert_eq!(comment.body, "null");
        assert!(comment.author.is_some() && comment.update_author.is_none());
        // An integer out of range, or written with an exponent, is Go's error.
        for timestamp in ["9223372036854775808", "1e3", "1.0", "\"1\""] {
            let body = format!(r#"{{"timestamp":{timestamp}}}"#);
            assert!(parse(body.as_bytes()).is_none(), "{timestamp}");
        }
        // Keys no field has are skipped, at every level.
        let body = br#"{"x":0,"user":{"x":0},"issue":{"x":0,"key":"A-1","fields":{"x":0,
            "project":{"x":0}}},"comment":{"x":0},
            "changelog":{"x":0,"items":[{"x":0,"field":"f"}]}}"#;
        let p = parse(body).unwrap();
        assert_eq!(p.changelog.unwrap().items.as_slice()[0].field, "f");
        // Bytes that are not UTF-8 are U+FFFD.
        let p = parse(b"{\"webhookEvent\":\"a\xffb\"}").unwrap();
        assert_eq!(p.webhook_event, "a\u{fffd}b");
    }
}
