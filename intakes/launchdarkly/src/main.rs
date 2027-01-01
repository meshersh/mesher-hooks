// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The LaunchDarkly intake, as the command a host runs.

fn main() {
    std::process::exit(mesher_intake_sdk::run(
        &mesher_intake_launchdarkly::manifest(),
        mesher_intake_launchdarkly::handle,
    ));
}
