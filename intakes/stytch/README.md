# stytch

Events of a [Stytch webhook
endpoint](https://stytch.com/docs/resources/workspace-management/webhooks), of a Consumer or a B2B
project: users, members, organizations, SSO connections and SCIM groups created, updated or deleted,
and new devices.

Stytch sends its webhooks through Svix, which signs every one (`svix-id`, `svix-timestamp`,
`svix-signature`) with the endpoint's signing secret. The intake refuses any that does not match, or
is more than 5 minutes old.

## Set up

1. Register the intake. It needs the endpoint's signing secret, which comes in step 3: until then,
   save `whsec_` and any base64.
2. In the Stytch Dashboard, open [**Webhooks**](https://stytch.com/dashboard/webhooks), click **+
   Add Endpoint**, paste the intake's URL, choose the events and click **Create**.
3. Paste the endpoint's signing secret (`whsec_…`) as the intake's `secret`.

## Events

Stytch names a type `source.object_type.action`, such as `direct.member.update`. The intake writes one
event per object and action, whatever the source: `direct` (API or SDK), `dashboard` or `scim`. To
take some sources only, list them in `sources`. The payload is the request's body as Stytch sent it,
with its `source`.

| Event | Stytch's object and action |
| --- | --- |
| `user.created` | `user.create` |
| `user.updated` | `user.update` |
| `user.deleted` | `user.delete` |
| `user.new_device` | `user_device.new_device_attribute` |
| `member.created` | `member.create` |
| `member.updated` | `member.update` |
| `member.deleted` | `member.delete` |
| `member.impersonated` | `member.impersonate` |
| `member.new_device` | `member_device.new_device_attribute` |
| `organization.created` | `organization.create` |
| `organization.updated` | `organization.update` |
| `organization.deleted` | `organization.delete` |
| `saml_connection.created` | `saml_connection.create` |
| `saml_connection.updated` | `saml_connection.update` |
| `saml_connection.deleted` | `saml_connection.delete` |
| `oidc_connection.created` | `oidc_connection.create` |
| `oidc_connection.updated` | `oidc_connection.update` |
| `oidc_connection.deleted` | `oidc_connection.delete` |
| `scim_group.created` | `scim_group.create` |
| `scim_group.updated` | `scim_group.update` |
| `scim_group.deleted` | `scim_group.delete` |
| `scim_group.member_added` | `scim_member_group.create` |
| `scim_group.member_removed` | `scim_member_group.delete` |

## Limits

- Stytch may deliver events out of order; `timestamp` gives it.
- `svix-id` keeps a message sent twice from firing twice.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body with its headers in
[`tests/fixtures/requests.json`](tests/fixtures/requests.json), and where it comes from in
[`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks that each writes its event:
[`user.created`](tests/fixtures/user.created.json),
[`user.new_device`](tests/fixtures/user.new_device.json),
[`member.updated`](tests/fixtures/member.updated.json),
[`member.impersonated`](tests/fixtures/member.impersonated.json),
[`scim_group.member_added`](tests/fixtures/scim_group.member_added.json).
