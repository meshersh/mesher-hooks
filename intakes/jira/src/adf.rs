// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Atlassian Document Format, Jira's rich text, as plain text: an issue's
//! description or a comment's body, which API v2 sends as text and v3 as a
//! document.

use std::fmt::Write as _;

use serde::Deserialize;
use serde_json::Value;

use crate::payload::nullable;

/// How deep a document is walked; real ones are a few deep.
const MAX_DEPTH: usize = 32;

/// The milliseconds in a day.
const DAY: i64 = 86_400_000;

/// A node of a document.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Node {
    /// What it is, such as `paragraph` or `text`.
    #[serde(rename = "type", deserialize_with = "nullable")]
    kind: String,
    /// A text node's text.
    #[serde(deserialize_with = "nullable")]
    text: String,
    /// The nodes in it.
    #[serde(deserialize_with = "nullable")]
    content: Vec<Node>,
    /// What it says of itself.
    #[serde(deserialize_with = "nullable")]
    attrs: Attrs,
}

/// A node's attributes the intake reads.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Attrs {
    /// A mention's, status's or emoji's text.
    #[serde(deserialize_with = "nullable")]
    text: String,
    /// An emoji's short name, such as `:smile:`.
    #[serde(deserialize_with = "nullable")]
    short_name: String,
    /// A card's link.
    #[serde(deserialize_with = "nullable")]
    url: String,
    /// A heading's level.
    #[serde(deserialize_with = "nullable")]
    level: i64,
    /// A date's milliseconds since 1970, a number or text.
    timestamp: Value,
}

/// A description or comment as plain text: text as it is, trimmed; a
/// document flattened; anything else, or a document not of the format's
/// shape, nothing.
pub(crate) fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.trim().to_owned(),
        Value::Object(_) => Node::deserialize(value).map_or_else(
            // Not a document: no text to read.
            |_| String::new(),
            |doc| {
                let mut out = String::new();
                write(&mut out, &doc, "", 0);
                squeeze(&out).trim().to_owned()
            },
        ),
        _ => String::new(),
    }
}

/// `s` with each run of three or more line breaks made two.
fn squeeze(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut breaks = 0;
    for c in s.chars() {
        if c == '\n' {
            breaks += 1;
            if breaks > 2 {
                continue;
            }
        } else {
            breaks = 0;
        }
        out.push(c);
    }
    out
}

/// Appends `node`; `indent` starts the lines of a nested list.
fn write(out: &mut String, node: &Node, indent: &str, depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    match node.kind.as_str() {
        "text" => out.push_str(&node.text),
        "hardBreak" => {
            out.push('\n');
            out.push_str(indent);
        }
        "emoji" if node.attrs.text.is_empty() => out.push_str(&node.attrs.short_name),
        "mention" | "status" | "emoji" => out.push_str(&node.attrs.text),
        "inlineCard" => out.push_str(&node.attrs.url),
        "blockCard" | "embedCard" => {
            out.push_str(&node.attrs.url);
            out.push_str("\n\n");
        }
        "date" => out.push_str(&date(&node.attrs.timestamp)),
        "rule" => out.push_str("\n---\n"),
        "heading" => {
            out.push('\n');
            out.push_str(&"######"[..level(node.attrs.level)]);
            out.push(' ');
            children(out, &node.content, indent, depth);
            out.push_str("\n\n");
        }
        "codeBlock" => {
            out.push_str("\n```\n");
            children(out, &node.content, indent, depth);
            out.push_str("\n```\n");
        }
        "bulletList" | "orderedList" => list(out, node, indent, depth),
        "tableRow" => {
            for (i, cell) in node.content.iter().enumerate() {
                if i > 0 {
                    out.push_str(" | ");
                }
                let mut text = String::new();
                for c in &cell.content {
                    write(&mut text, c, "", depth + 2);
                }
                for (j, word) in text.split_whitespace().enumerate() {
                    if j > 0 {
                        out.push(' ');
                    }
                    out.push_str(word);
                }
            }
            out.push('\n');
        }
        "inline" => children(out, &node.content, indent, depth),
        _ => {
            // doc, paragraph, blockquote, panel, table, media and nodes added
            // later: their text, as a block of its own.
            children(out, &node.content, indent, depth);
            out.push_str("\n\n");
        }
    }
}

/// The number of `#` a heading of `level` starts with: 1 to 6.
fn level(level: i64) -> usize {
    usize::try_from(level.clamp(1, 6)).unwrap_or(1)
}

/// Appends the nodes in a node at `depth`.
fn children(out: &mut String, content: &[Node], indent: &str, depth: usize) {
    for c in content {
        write(out, c, indent, depth + 1);
    }
}

/// Appends a list: each item on a line of its own, its paragraphs run on that
/// line, a nested list on lines of its own further in.
fn list(out: &mut String, node: &Node, indent: &str, depth: usize) {
    let nested = format!("{indent}  ");
    out.push('\n');
    for (i, item) in node.content.iter().enumerate() {
        out.push_str(indent);
        if node.kind == "orderedList" {
            let _ = write!(out, "{}. ", i + 1);
        } else {
            out.push_str("- ");
        }
        for c in &item.content {
            if c.kind == "paragraph" {
                // As an inline node of the paragraph's content, two deeper.
                if depth + 2 <= MAX_DEPTH {
                    children(out, &c.content, &nested, depth + 2);
                }
            } else {
                write(out, c, &nested, depth + 2);
            }
        }
        out.push('\n');
    }
}

/// A date node's timestamp, milliseconds as a number or text, as a day
/// (`2025-01-01`, in UTC); nothing when it is no integer. Text may carry a
/// sign: `"+1"`.
fn date(timestamp: &Value) -> String {
    let ms = match timestamp {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse::<i64>().ok(),
        _ => None,
    };
    ms.map_or_default(day)
}

/// The day, in UTC, of `ms` milliseconds since 1970, as `YYYY-MM-DD`: years
/// before 1 are 0 and below, written with a sign.
fn day(ms: i64) -> String {
    // Howard Hinnant's days-to-civil, in the proleptic Gregorian calendar.
    let z = ms.div_euclid(DAY) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let sign = if y < 0 { "-" } else { "" };
    format!("{sign}{:04}-{m:02}-{d:02}", y.unsigned_abs())
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{date, text};

    /// The plain text of the JSON `raw`.
    fn flat(raw: &str) -> String {
        text(&json(raw))
    }

    /// `raw` parsed.
    fn json(raw: &str) -> Value {
        serde_json::from_str(raw).unwrap()
    }

    #[test]
    fn plain_descriptions() {
        for (raw, want) in [
            (r#""  plain\ntext  ""#, "plain\ntext"),
            ("null", ""),
            ("42", ""),
            ("[]", ""),
            (r#"{"type":"doc"}"#, ""),
            // A document not of the format's shape is nothing.
            (r#"{"type":"doc","content":[{"type":"text","text":1}]}"#, ""),
            (r#"{"type":"doc","content":[["text"]]}"#, ""),
            (r#"{"type":"doc","content":[null]}"#, ""),
            (r#"{"type":"doc","attrs":{"level":"1"}}"#, ""),
            (r#"{"type":"doc","content":{}}"#, ""),
            // Keys in their own case only; a later one wins.
            (
                r#"{"type":"doc","content":[{"type":"text","text":"a","TEXT":"b"}]}"#,
                "a",
            ),
            (
                r#"{"type":"doc","content":[{"type":"text","text":"a","text":"b"}]}"#,
                "b",
            ),
        ] {
            assert_eq!(flat(raw), want, "text({raw})");
        }
    }

    #[test]
    fn documents_are_flattened() {
        let doc = r#"{"type":"doc","version":1,"content":[
            {"type":"heading","attrs":{"level":2},"content":[{"type":"text","text":"Steps"}]},
            {"type":"paragraph","content":[
                {"type":"text","text":"Ask ","marks":[{"type":"strong"}]},
                {"type":"mention","attrs":{"id":"1","text":"@Ada"}},
                {"type":"text","text":" "},
                {"type":"emoji","attrs":{"shortName":":smile:","text":"😄"}},
                {"type":"emoji","attrs":{"shortName":":custom:"}},
                {"type":"hardBreak"},
                {"type":"text","text":"see "},
                {"type":"inlineCard","attrs":{"url":"https://x.test/a"}},
                {"type":"text","text":" by "},
                {"type":"date","attrs":{"timestamp":"1735689600000"}},
                {"type":"text","text":" "},
                {"type":"status","attrs":{"text":"BLOCKED"}}
            ]},
            {"type":"bulletList","content":[
                {"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"one"}]},
                    {"type":"orderedList","content":[
                        {"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"first"}]}]},
                        {"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"second"}]}]}
                    ]}]},
                {"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"two"}]}]}
            ]},
            {"type":"codeBlock","attrs":{"language":"go"},"content":[{"type":"text","text":"x := 1"}]},
            {"type":"rule"},
            {"type":"table","content":[
                {"type":"tableRow","content":[
                    {"type":"tableHeader","content":[{"type":"paragraph","content":[{"type":"text","text":"Key"}]}]},
                    {"type":"tableHeader","content":[{"type":"paragraph","content":[{"type":"text","text":"Value"}]}]}]},
                {"type":"tableRow","content":[
                    {"type":"tableCell","content":[{"type":"paragraph","content":[{"type":"text","text":"a"}]}]},
                    {"type":"tableCell","content":[{"type":"paragraph","content":[{"type":"text","text":"b"}]}]}]}
            ]},
            {"type":"blockCard","attrs":{"url":"https://x.test/b"}},
            {"type":"panel","content":[{"type":"paragraph","content":[{"type":"text","text":"Note"}]}]}
        ]}"#;
        let want = "## Steps\n\n\
            Ask @Ada 😄:custom:\nsee https://x.test/a by 2025-01-01 BLOCKED\n\n\
            - one\n  1. first\n  2. second\n\n- two\n\n\
            ```\nx := 1\n```\n\n---\n\
            Key | Value\na | b\n\n\
            https://x.test/b\n\nNote";
        assert_eq!(flat(doc), want);
    }

    #[test]
    fn other_nodes() {
        // An inline node's text runs on; an embed is a block; a hard break
        // in a list item keeps to the item.
        let doc = r#"{"type":"doc","content":[
            {"type":"inline","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]},
            {"type":"embedCard","attrs":{"url":"https://x.test/e"}},
            {"type":"bulletList","content":[
                {"type":"listItem","content":[{"type":"paragraph","content":[
                    {"type":"text","text":"x"},{"type":"hardBreak"},{"type":"text","text":"y"}]}]}]},
            {"type":"tableRow","content":[{"type":"tableCell","content":[
                {"type":"paragraph","content":[{"type":"text","text":" spaced \t out "}]}]}]},
            {"type":"date","attrs":{"timestamp":null}}
        ]}"#;
        assert_eq!(flat(doc), "abhttps://x.test/e\n\n- x\n  y\nspaced out");
    }

    #[test]
    fn dates() {
        for (raw, want) in [
            ("1735689600000", "2025-01-01"),
            (r#""1735689600000""#, "2025-01-01"),
            (r#""+1735689600000""#, "2025-01-01"),
            (r#""soon""#, ""),
            ("{}", ""),
            ("null", ""),
            ("1.5", ""),
            ("1e3", ""),
            ("-0", ""),
            ("9223372036854775808", ""),
            ("-1", "1969-12-31"),
            ("951782400000", "2000-02-29"),
            ("-62135596800001", "0000-12-31"),
            ("-62198755200000", "-0001-01-01"),
            ("253402300800000", "10000-01-01"),
            ("9223372036854775807", "292278994-08-17"),
            ("-9223372036854775808", "-292275055-05-16"),
            (r#""\u0031\u0032""#, "1970-01-01"),
            (r#""1e3""#, ""),
            ("true", ""),
        ] {
            assert_eq!(date(&json(raw)), want, "date({raw})");
        }
    }

    #[test]
    fn heading_levels_are_bounded() {
        for (level, want) in [("0", "# H"), ("9", "###### H"), ("null", "# H")] {
            let doc = format!(
                r#"{{"type":"doc","content":[{{"type":"heading","attrs":{{"level":{level}}},"content":[{{"type":"text","text":"H"}}]}}]}}"#
            );
            assert_eq!(flat(&doc), want, "level {level}");
        }
        let doc = r#"{"type":"doc","content":[{"type":"heading","attrs":{"level":1.5}}]}"#;
        assert_eq!(flat(doc), "");
    }

    /// `depth` blockquotes around `inner`.
    fn nested(depth: usize, inner: &str) -> String {
        let open = r#"{"type":"blockquote","content":["#;
        format!("{}{inner}{}", open.repeat(depth), "]}".repeat(depth))
    }

    /// `depth` blockquotes around a text node of `word`.
    fn quoted(depth: usize, word: &str) -> String {
        nested(depth, &format!(r#"{{"type":"text","text":"{word}"}}"#))
    }

    // A document nested deeper than any real one is cut off, not walked, but
    // still decoded to its end: a value of the wrong type anywhere in it
    // makes it nothing.
    #[test]
    fn deep_documents_stop() {
        assert_eq!(flat(&quoted(5, "near")), "near");
        assert_eq!(flat(&quoted(32, "edge")), "edge");
        assert_eq!(flat(&quoted(33, "past")), "");
        let text_node = r#"{"type":"text","text":"t"}"#;
        let deep = |inner: &str| {
            format!(
                r#"{{"type":"doc","content":[{text_node},{}]}}"#,
                nested(40, inner)
            )
        };
        assert_eq!(
            flat(&deep(
                r#"{"TEXT":"x","content":null,"x":[1],"attrs":{"level":-2,"timestamp":1}}"#
            )),
            "t"
        );
        for wrong in [
            "1",
            "null",
            r#"{"text":1}"#,
            r#"{"content":{}}"#,
            r#"{"attrs":""}"#,
            r#"{"attrs":{"level":1.5}}"#,
            r#"{"attrs":{"level":"1"}}"#,
            r#"{"attrs":{"url":true}}"#,
        ] {
            assert_eq!(flat(&deep(wrong)), "", "{wrong}");
        }
    }

    // A list's paragraph is two deeper than the list: one too deep is not
    // written, though its item's marker is.
    #[test]
    fn deep_lists_stop() {
        let list = |inner: String| {
            format!(
                r#"{{"type":"bulletList","content":[{{"type":"listItem","content":[
                {{"type":"paragraph","content":[{{"type":"text","text":"item"}}]}}, {inner}]}}]}}"#
            )
        };
        let mut doc = r#"{"type":"text","text":"end"}"#.to_owned();
        for _ in 0..16 {
            doc = list(doc);
        }
        let flat = flat(&format!(r#"{{"type":"doc","content":[{doc}]}}"#));
        assert_eq!(flat.matches("item").count(), 15);
        assert!(!flat.contains("end"), "{flat:?}");
        assert!(
            flat.ends_with(&format!("item\n{}-", "  ".repeat(15))),
            "{flat:?}"
        );
    }
}
