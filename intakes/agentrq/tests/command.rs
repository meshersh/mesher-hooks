// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The intake as a host runs it: a command answering on stdout.

use std::process::Command;

#[test]
fn answers_manifest_on_stdout() {
    let output = Command::new(env!("CARGO_BIN_EXE_agentrq"))
        .args(["manifest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let manifest: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(manifest["name"], "agentrq");
    assert_eq!(
        manifest["handshake"],
        serde_json::json!({
            "when": {"pointer": "/type", "equals": "webhook.verification"},
            "respond": {"status": 200, "json": {"challenge": "/data/challenge"}},
        })
    );
}

#[test]
fn exits_2_on_an_unknown_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_agentrq"))
        .args(["unknown"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
