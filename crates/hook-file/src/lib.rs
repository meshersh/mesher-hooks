// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! An intake's `hook.json`: what an intakes catalog lists it from, without
//! running its `.wasm`.
//!
//! It is what `<intake> manifest` prints, with three differences:
//!
//! - `group` and `category` file the intake in the catalog, one slug each
//!   from mesher's table (`mesher_manifest::taxonomy`), such as
//!   `"software"` and `"developer-tools"`;
//! - `icon` is the path of the icon file next to `hook.json` (`"icon.svg"`
//!   or `"icon.png"`), not a `data:` URI. The intake must embed that same
//!   file as its manifest's icon;
//! - `setup`, optional, says how to set the vendor up to call the intake, step
//!   by step ([`setup`]).
//!
//! ```json
//! {
//!   "abiVersion": 1,
//!   "name": "github",
//!   "version": "1.4.0",
//!   "description": "CI runs, pull requests, …",
//!   "group": "software",
//!   "category": "developer-tools",
//!   "icon": "icon.svg",
//!   "inputs": [ … ],
//!   "events": [ … ]
//! }
//! ```
//!
//! Each intake keeps it true with one test:
//!
//! ```ignore
//! #[test]
//! fn hook_json_describes_this_intake() {
//!     hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
//! }
//! ```

use std::fmt;
use std::fs;
use std::path::Path;

use mesher_intake_sdk::{Manifest, png_icon, svg_icon};
use mesher_manifest::check_icon;
use mesher_manifest::taxonomy::Classification;
use serde_json::{Map, Value};

pub mod setup;

/// The file's name, in the intake's folder.
pub const HOOK_FILE: &str = "hook.json";

/// The most bytes an icon file may have.
pub const ICON_MAX_BYTES: u64 = 64 * 1024;

/// The most characters of an event name.
pub const EVENT_NAME_MAX_LEN: usize = 64;

/// Whether `name` is an event name a mesher host takes: lowercase letters,
/// digits, `.`, `_` and `-`, starting with a letter, at most
/// [`EVENT_NAME_MAX_LEN`]. mesher refuses a whole manifest with one other
/// name (`HookManifest::check`), and an intakes catalog leaves its intake out.
#[must_use]
pub fn is_event_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && name.len() <= EVENT_NAME_MAX_LEN
}

/// The keys `hook.json` adds to, or changes in, what the intake prints.
const CATALOG_KEYS: [&str; 4] = ["group", "category", "icon", "setup"];

/// Why a `hook.json` does not describe its intake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch(String);

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Mismatch {}

fn mismatch(why: impl Into<String>) -> Mismatch {
    Mismatch(why.into())
}

/// Checks that `<dir>/hook.json` describes the intake whose manifest is
/// `manifest`: filed under a group and category from the table, its `icon`
/// a PNG or SVG file next to it that the intake embeds, every event name one
/// mesher takes ([`is_event_name`]), and every other key exactly what the
/// intake prints.
///
/// # Errors
///
/// What is missing or different, addressed to the intake's author.
pub fn check(manifest: &Manifest, dir: &Path) -> Result<(), Mismatch> {
    let source = fs::read_to_string(dir.join(HOOK_FILE))
        .map_err(|err| mismatch(format!("{HOOK_FILE} cannot be read: {err}")))?;
    let Ok(Value::Object(mut file)) = serde_json::from_str(&source) else {
        return Err(mismatch(format!("{HOOK_FILE} must be a JSON object")));
    };
    let text = |file: &Map<String, Value>, key: &str| {
        file.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| mismatch(format!("{HOOK_FILE} needs \"{key}\", a string")))
    };
    let group = text(&file, "group")?;
    let category = text(&file, "category")?;
    Classification::parse(&group, &category)
        .map_err(|err| mismatch(format!("{HOOK_FILE}: {err}")))?;
    icon(manifest, dir, &text(&file, "icon")?)?;
    // `hook.json` must hold what the intake prints, so its names are these.
    if let Some(event) = manifest.events.iter().find(|e| !is_event_name(&e.name)) {
        return Err(mismatch(format!(
            "{HOOK_FILE}: event name {:?} must be lowercase letters, digits, '.', '_' and '-', starting with a letter, at most {EVENT_NAME_MAX_LEN}",
            event.name
        )));
    }

    let mut printed: Map<String, Value> = serde_json::to_value(manifest)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    if let Some(steps) = file.get("setup") {
        let inputs: Vec<setup::Input> = printed
            .get("inputs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|input| {
                Some(setup::Input {
                    name: input.get("name").and_then(Value::as_str)?,
                    secret: input.get("secret").and_then(Value::as_bool) == Some(true),
                })
            })
            .collect();
        let events: Vec<&str> = printed
            .get("events")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|event| event.get("name").and_then(Value::as_str))
            .collect();
        setup::check(steps, &inputs, &events)?;
    }
    let steps = file.get("setup").cloned();
    for key in CATALOG_KEYS {
        file.remove(key);
    }
    printed.remove("icon");
    if file == printed {
        return Ok(());
    }
    printed.insert("group".into(), group.into());
    printed.insert("category".into(), category.into());
    if let Some(steps) = steps {
        printed.insert("setup".into(), steps);
    }
    Err(mismatch(format!(
        "{HOOK_FILE} is not what the intake prints for `manifest` (with \"icon\" its file): it should hold\n{}",
        serde_json::to_string_pretty(&printed).unwrap_or_default()
    )))
}

/// How an icon file's bytes become a manifest's `data:` URI.
type Embed = fn(&[u8]) -> Option<String>;

/// Checks the `icon` path: a PNG or SVG file in the intake's folder, at most
/// [`ICON_MAX_BYTES`], that the intake embeds as its manifest's icon.
fn icon(manifest: &Manifest, dir: &Path, path: &str) -> Result<(), Mismatch> {
    let named = Path::new(path);
    let plain = named.components().count() == 1 && named.file_name().is_some();
    let (mime, embed): (&str, Embed) = match named.extension().and_then(|ext| ext.to_str()) {
        Some("svg") if plain => ("image/svg+xml", |bytes| {
            std::str::from_utf8(bytes).ok().map(svg_icon)
        }),
        Some("png") if plain => ("image/png", |bytes| Some(png_icon(bytes))),
        _ => {
            return Err(mismatch(format!(
                "{HOOK_FILE}: \"icon\" is the name of a .svg or .png file next to it, not {path:?}"
            )));
        }
    };
    let bytes = fs::read(dir.join(named)).map_err(|err| {
        mismatch(format!(
            "{HOOK_FILE}: its icon {path} cannot be read: {err}"
        ))
    })?;
    if bytes.len() as u64 > ICON_MAX_BYTES {
        return Err(mismatch(format!(
            "{HOOK_FILE}: its icon {path} has {} bytes, at most {ICON_MAX_BYTES} are allowed",
            bytes.len()
        )));
    }
    // The SDK's rules, which the catalog and the host hold it to too.
    check_icon(mime, &bytes).map_err(|err| {
        mismatch(format!(
            "{HOOK_FILE}: its icon {path} is not a safe icon: {err}"
        ))
    })?;
    if embed(&bytes).as_deref() == Some(manifest.icon.as_str()) {
        Ok(())
    } else {
        Err(mismatch(format!(
            "the intake does not embed {path} as its icon: use .icon(svg_icon(include_str!(\"../{path}\"))) (png_icon(include_bytes!(…)) for a PNG)"
        )))
    }
}

/// [`check`], as a test: panics with the reason.
///
/// # Panics
///
/// When `<dir>/hook.json` does not describe the intake.
pub fn assert_matches(manifest: &Manifest, dir: &str) {
    if let Err(err) = check(manifest, Path::new(dir)) {
        panic!("{err}");
    }
}

/// The `template` of each of `<dir>/hook.json`'s setup steps, in order: an
/// intake whose body is a template the person pastes (its `TEMPLATE`) tests
/// that its setup shows exactly that.
///
/// ```ignore
/// assert_eq!(hook_file::setup_templates(env!("CARGO_MANIFEST_DIR")), [TEMPLATE]);
/// ```
///
/// # Panics
///
/// When `<dir>/hook.json` cannot be read as JSON.
#[must_use]
pub fn setup_templates(dir: &str) -> Vec<String> {
    let path = Path::new(dir).join(HOOK_FILE);
    let file: Value = fs::read_to_string(&path)
        .ok()
        .and_then(|source| serde_json::from_str(&source).ok())
        .unwrap_or_else(|| panic!("{} is not JSON", path.display()));
    file.pointer("/setup/steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|step| step.get("template").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// The repository's indexes of intakes, at its root, each with the key it
/// lists them under: `mesher-intakes.json`, and `mesher-hooks.json`, its
/// former name, for a catalog from before intakes were called that. Both list
/// the same files.
pub const INDEX_FILES: [(&str, &str); 2] = [
    ("mesher-intakes.json", "intakes"),
    ("mesher-hooks.json", "hooks"),
];

/// The folder of the repository's intakes, at its root.
pub const INTAKES_DIR: &str = "intakes";

/// Checks that each of [`INDEX_FILES`] at `root` lists the `hook.json` of
/// every intake under `<root>/intakes/`, and nothing else, in path order:
///
/// ```json
/// { "manifestVersion": 1, "intakes": [{ "manifest": "intakes/github/hook.json" }] }
/// ```
///
/// # Errors
///
/// The first index where something is missing or different, with the list it
/// should hold.
pub fn check_index(root: &Path) -> Result<(), Mismatch> {
    let mut expected: Vec<String> = fs::read_dir(root.join(INTAKES_DIR))
        .map_err(|err| mismatch(format!("{INTAKES_DIR}/ cannot be read: {err}")))?
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join(HOOK_FILE).is_file())
        .map(|entry| {
            let name = entry.file_name();
            format!("{INTAKES_DIR}/{}/{HOOK_FILE}", name.to_string_lossy())
        })
        .collect();
    expected.sort_unstable();
    for (file, key) in INDEX_FILES {
        if !lists(&root.join(file), key, &expected) {
            let lines: Vec<String> = expected
                .iter()
                .map(|path| format!("    {{ \"manifest\": \"{path}\" }}"))
                .collect();
            return Err(mismatch(format!(
                "{file} must list every intake's {HOOK_FILE}, in path order, and nothing else:\n{{\n  \"manifestVersion\": 1,\n  \"{key}\": [\n{}\n  ]\n}}",
                lines.join(",\n")
            )));
        }
    }
    Ok(())
}

/// Whether the index at `path` lists exactly `expected` under `key`.
fn lists(path: &Path, key: &str, expected: &[String]) -> bool {
    let source = fs::read_to_string(path).unwrap_or_default();
    let index: Value = serde_json::from_str(&source).unwrap_or_default();
    let listed: Option<Vec<&str>> = index.get(key).and_then(Value::as_array).and_then(|list| {
        list.iter()
            .map(|entry| entry.get("manifest").and_then(Value::as_str))
            .collect()
    });
    let keys_ok = index.as_object().is_some_and(|index| {
        index.len() == 2 && index.get("manifestVersion") == Some(&Value::from(1))
    });
    keys_ok && listed.is_some_and(|listed| listed == expected)
}

#[cfg(test)]
mod tests;
