# Changelog

## 1.0.1

- Event names are in snake case, as a mesher host takes them: AgentRQ's ten camelCase types are
  written as `task.title_updated`, `task.allow_all_commands_toggled`,
  `task.scheduled_run_created`, `workspace.id_reset`, `workspace.site_shared`,
  `workspace.site_unshared`, `workspace.git_sync_updated`, `workspace.git_sync_pushed`,
  `pano.file_attached` and `session.input_requested` (see the README's
  [Event names](README.md#event-names)). The payload, its `type` included, is still the delivery
  as AgentRQ sent it, and the `webhook.verification` handshake is unchanged.
- A patch, not a major: mesher refuses 1.0.0's manifest for those ten names
  (`HookManifest::check`), so no host could load it and nothing depends on the old names.

## 1.0.0

- First release: AgentRQ webhooks, checked with Standard Webhooks signatures, written under
  AgentRQ's event types with the delivery as sent; the `webhook.verification` handshake.
