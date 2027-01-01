// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Supabase intake, as the command a host runs.

fn main() {
    std::process::exit(mesher_intake_sdk::run(
        &mesher_intake_supabase::manifest(),
        mesher_intake_supabase::handle,
    ));
}
