# auth0

Events of an Auth0 tenant, from the two ways it calls a URL. One registration may use both:

- an [event stream](https://auth0.com/docs/customize/events/create-an-event-stream), when a user,
  organization, group, role or connection changes;
- a [custom webhook log stream](https://auth0.com/docs/customize/log-streams/custom-log-streams), for
  the tenant's logs: sign-ins, attack protection, MFA, issued tokens.

Auth0 signs neither. It sends the token you give it in `Authorization`, and the intake refuses any
request without it.

## Set up

1. Register the intake with a long random value as its `token`.
2. For changes: in the Auth0 Dashboard, open **Event Streams**, select **+Create Event Stream**,
   then **Webhook**. Paste the intake's URL as **Endpoint**, choose **Bearer Token** and paste the
   token, and select the event types.
3. For logs: in **Monitoring** → **Streams**, click **Create Stream**, then **Custom Webhook**.
   Paste the intake's URL as **Payload URL** and the token as **Authorization Token**, set **Content
   Format** to JSON Lines, and choose the categories in **Filter by Event Category**.

## Events of an event stream

Each is Auth0's own type, and its payload the request's body, a CloudEvent: `user.created`,
`user.updated`, `user.deleted`, `organization.created`, `organization.updated`,
`organization.deleted`, `group.created`, `group.updated`, `group.deleted`, `role.created`,
`role.updated`, `role.deleted`, `connection.created`, `connection.updated`, `connection.deleted`,
`user.role.assigned`, `user.role.deleted`, `organization.member.added`,
`organization.member.deleted`, `organization.member.role.assigned`,
`organization.member.role.deleted`, `organization.group.role.assigned`,
`organization.group.role.deleted`, `organization.connection.added`,
`organization.connection.updated`, `organization.connection.removed`, `group.member.added`,
`group.member.deleted`, `group.role.assigned`, `group.role.deleted`.

## Events of a log stream

A request holds several logs, and each makes an event. Auth0 names a log's type by a short code
(`fp` is a wrong password), so the intake writes it as what it is about. The payload's `data.type` is
the code. To take some codes only, list them in `logTypes`.

| Event | Log types |
| --- | --- |
| `log.login_succeeded` | `s`, `scoa`, `sdel`, `sens` |
| `log.login_failed` | `f`, `fc`, `fcoa`, `fens`, `fp`, `fu` |
| `log.login_notice` | `scv`, `w` |
| `log.attack_protection` | `limit_mu`, `limit_phone`, `limit_signup_otp`, `limit_sul`, `limit_wc`, `pwd_leak`, `reset_pwd_leak`, `signup_pwd_leak` |
| `log.mfa` | `gd_auth_email_verification`, `gd_auth_failed`, `gd_auth_rejected`, `gd_auth_succeed`, `gd_email_settings_update`, `gd_enrollment_complete`, `gd_otp_rate_limit_exceed`, `gd_phone_settings_update`, `gd_recovery_failed`, `gd_recovery_succeed`, `gd_send_email`, `gd_send_email_verification`, `gd_send_pn`, `gd_send_pn_failure`, `gd_send_sms`, `gd_send_sms_failure`, `gd_send_voice`, `gd_send_voice_failure`, `gd_start_auth`, `gd_start_enroll`, `gd_start_enroll_failed`, `gd_tenant_update`, `gd_unenroll`, `gd_update_device_account`, `gd_webauthn_challenge_failed`, `gd_webauthn_enrollment_failed`, `mfar` |
| `log.signup_succeeded` | `ss` |
| `log.signup_failed` | `fs` |
| `log.logout_succeeded` | `oidc_backchannel_logout_succeeded`, `slo`, `universal_logout_succeeded` |
| `log.logout_failed` | `federated_logout_failed`, `flo`, `oidc_backchannel_logout_failed`, `universal_logout_failed` |
| `log.silent_auth_succeeded` | `sdelsa`, `ssa` |
| `log.silent_auth_failed` | `fdelsa`, `fsa` |
| `log.token_exchange_succeeded` | `ciba_exchange_succeeded`, `idjag_exchange_succeeded`, `sdeleacft`, `seacft`, `seccft`, `secte`, `sede`, `seoobft`, `seotpft`, `sepft`, `sepkoobft`, `sepkotpft`, `sepkrcft`, `sercft`, `sertft`, `seta`, `success_on_behalf_of_token_exchange` |
| `log.token_exchange_failed` | `ciba_exchange_failed`, `failed_on_behalf_of_token_exchange`, `fdeleacft`, `feacft`, `feccft`, `fecte`, `fede`, `feoobft`, `feotpft`, `fepft`, `fepotpft`, `fercft`, `ferrt`, `fertft`, `feta`, `idjag_exchange_failed`, `jwt_bearer_exchange_failed` |
| `log.user_change_succeeded` | `connected_accounts_connection_succeeded`, `connected_accounts_delete_succeeded`, `my_account_authentication_method_succeeded`, `sce`, `scp`, `scpn`, `scpr`, `scu`, `sd`, `sdu`, `srrt`, `ss_sso_success`, `sui`, `sv`, `svr` |
| `log.user_change_failed` | `blocked_country_code`, `connected_accounts_connection_failed`, `connected_accounts_delete_failed`, `fce`, `fcp`, `fcph`, `fcpn`, `fcpr`, `fcu`, `fd`, `fdeaz`, `fdecc`, `fdu`, `fn`, `fv`, `fvr`, `my_account_authentication_method_failed`, `ss_sso_failure` |
| `log.user_notice` | `cs`, `ss_sso_info`, `ublkdu` |
| `log.management_api` | `mgmt_api_read`, `sapi` |
| `log.system_notice` | `acul_sdk_notice`, `admin_update_launch`, `api_limit`, `api_limit_warning`, `appi`, `coff`, `con`, `custom_domain_verification_failed`, `depnote`, `directory_sync_completed`, `directory_sync_failed`, `directory_sync_started`, `fcpro`, `fui`, `limit_delegation`, `sys_os_update_end`, `sys_os_update_start`, `sys_update_end`, `sys_update_start` |
| `log.action_failed` | `actions_execution_failed` |
| `log.scim` | `fscim`, `sscim` |
| `log.other` | any other |

With JSON Lines, a log's payload is `{"log_id", "data"}`. The intake reads the other content formats
too: the payload is then the whole body with its list cut down to the one log.

## Limits

- The intake writes the first 32 logs of a request, and says so when there were more: choose only the
  categories you need. `logTypes` leaves out a log before they are counted.
- The event's `id` or the log's `log_id` keeps one sent twice from firing twice.
- Auth0 may deliver events out of order; `time` gives it.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body with its headers in
[`tests/fixtures/requests.json`](tests/fixtures/requests.json), and where it comes from in
[`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks that each writes its event:
[`user.created`](tests/fixtures/user.created.json),
[`log.login_failed`](tests/fixtures/log.login_failed.json),
[`log.token_exchange_succeeded`](tests/fixtures/log.token_exchange_succeeded.json),
[`log.system_notice`](tests/fixtures/log.system_notice.json).
