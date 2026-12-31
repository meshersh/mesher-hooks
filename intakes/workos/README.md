# workos

Events of a [WorkOS webhook endpoint](https://workos.com/docs/events/data-syncing/webhooks):
sign-ins, users, organizations, SSO connections, directory sync, API keys and more.

WorkOS signs every delivery in `WorkOS-Signature`: the hex HMAC-SHA256 of its time and the body
under the endpoint's secret. The intake refuses any that does not match, or is more than 5 minutes
old.

## Set up

1. Register the intake. It needs the endpoint's secret, which comes in step 3: save any value until
   then.
2. In the [WorkOS Dashboard](https://dashboard.workos.com/), open **Webhooks**, create an endpoint
   with the intake's URL, and choose the events to send.
3. Paste the endpoint's secret as the intake's `secret`.
4. Click **Send test event** on the endpoint's page to try it.

## Events

Each payload is the request's body as WorkOS sent it. WorkOS has 127 event types and an intake may have
at most 64 events, so these keep WorkOS's own names:

| Kind | Events |
| --- | --- |
| `authentication` | `authentication.sso_started`, `authentication.radar_risk_detected` |
| `radar` | `radar.challenge_created` |
| `authentication_factor` | `authentication_factor.created`, `authentication_factor.verified`, `authentication_factor.deleted` |
| `email_verification` | `email_verification.created` |
| `magic_auth` | `magic_auth.created` |
| `password_reset` | `password_reset.created`, `password_reset.succeeded` |
| `session` | `session.created`, `session.revoked` |
| `user` | `user.created`, `user.updated`, `user.deleted` |
| `invitation` | `invitation.created`, `invitation.accepted`, `invitation.resent`, `invitation.revoked` |
| `organization` | `organization.created`, `organization.updated`, `organization.deleted` |
| `organization_domain` | `organization_domain.created`, `organization_domain.updated`, `organization_domain.deleted`, `organization_domain.verified`, `organization_domain.verification_failed` |
| `organization_membership` | `organization_membership.created`, `organization_membership.updated`, `organization_membership.deleted` |
| `connection` | `connection.activated`, `connection.deactivated`, `connection.deleted`, `connection.saml_certificate_renewal_required` |
| `dsync` | `dsync.activated`, `dsync.deleted`, `dsync.user.created`, `dsync.user.updated`, `dsync.user.deleted`, `dsync.group.created`, `dsync.group.updated`, `dsync.group.deleted`, `dsync.group.user_added`, `dsync.group.user_removed` |
| `api_key` | `api_key.created`, `api_key.updated`, `api_key.revoked` |

and the others share an event. The payload's `event` always says which type it was:

| Event | WorkOS's types |
| --- | --- |
| `authentication.succeeded` | `authentication.email_verification_succeeded`, `authentication.magic_auth_succeeded`, `authentication.mfa_succeeded`, `authentication.oauth_succeeded`, `authentication.passkey_succeeded`, `authentication.password_succeeded`, `authentication.sso_succeeded` |
| `authentication.failed` | `authentication.email_verification_failed`, `authentication.magic_auth_failed`, `authentication.mfa_failed`, `authentication.oauth_failed`, `authentication.passkey_failed`, `authentication.password_failed`, `authentication.sso_failed` |
| `connection.saml_certificate_changed` | `connection.saml_certificate_renewed`, `connection.saml_certificate_replaced`, `connection.saml_certificate_retired` |
| `dsync.token_changed` | `dsync.token.created`, `dsync.token.revoked` |
| `pipes.reauthorization_needed` | `pipes.account_connection.reauthorization_needed`, `pipes.connected_account.reauthorization_needed` |
| `pipes.activity` | `pipes.account_connection.connected`, `pipes.account_connection.add_failed`, `pipes.account_connection.connection_failed`, `pipes.account_connection.disconnected`, `pipes.connected_account.connected`, `pipes.connected_account.connection_failed`, `pipes.connected_account.disconnected` |
| `agent.activity` | `agent.identity.deleted`, `agent.identity.merged`, `agent.registration.claim.attempt.created`, `agent.registration.claim.completed`, `agent.registration.created`, `agent.registration.credential.issued`, `agent.registration.deleted`, `agent.registration.organization.switched`, `agent.registration.refreshed` |
| `application.activity` | `application.token_exchange_succeeded`, `application.token_exchange_failed` |
| `feature_flag.changed` | `feature_flags.flag.created`, `feature_flags.flag.updated`, `feature_flags.flag.deleted`, `feature_flags.flag_rule.created`, `feature_flags.flag_rule.updated`, `feature_flags.flag_rule.deleted`, `feature_flags.flag_target.created`, `feature_flags.flag_target.deleted`, `flag.created`, `flag.updated`, `flag.deleted`, `flag.rule_updated` |
| `group.changed` | `group.created`, `group.updated`, `group.deleted`, `group.member_added`, `group.member_removed` |
| `issuer_trust.changed` | `issuer_trust.created`, `issuer_trust.updated`, `issuer_trust.deleted` |
| `role.changed` | `role.created`, `role.updated`, `role.deleted` |
| `organization_role.changed` | `organization_role.created`, `organization_role.updated`, `organization_role.deleted` |
| `permission.changed` | `permission.created`, `permission.updated`, `permission.deleted` |
| `vault.activity` | `vault.byok_key.deleted`, `vault.byok_key.verification_completed`, `vault.data.created`, `vault.data.deleted`, `vault.data.read`, `vault.data.updated`, `vault.dek.decrypted`, `vault.dek.read`, `vault.dek.rekeyed`, `vault.kek.created`, `vault.metadata.read`, `vault.names.listed` |

Choose `feature_flags.*`, not the deprecated `flag.*`, and `pipes.account_connection.*` or
`pipes.connected_account.*`, not both: WorkOS sends one event of each family for the same change,
and each starts the workflows.

## Limits

- WorkOS may deliver events out of order; `created_at` gives it.
- The event's `id` keeps an event sent twice from firing twice.
- A type WorkOS adds later is accepted and writes nothing, until the intake knows it.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body with its headers in
[`tests/fixtures/requests.json`](tests/fixtures/requests.json), and where it comes from in
[`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks that each writes its event:
[`user.created`](tests/fixtures/user.created.json),
[`authentication.failed`](tests/fixtures/authentication.failed.json),
[`dsync.user.created`](tests/fixtures/dsync.user.created.json),
[`connection.saml_certificate_renewal_required`](tests/fixtures/connection.saml_certificate_renewal_required.json),
[`organization_role.changed`](tests/fixtures/organization_role.changed.json).
