# clerk

Events of a [Clerk webhook endpoint](https://clerk.com/docs/guides/development/webhooks/overview):
users, sessions, organizations, invitations, emails and billing.

Clerk sends its webhooks through Svix, which signs every one (`svix-id`, `svix-timestamp`,
`svix-signature`) with the endpoint's signing secret. The intake refuses any that does not match, or
is more than 5 minutes old.

## Set up

1. Register the intake. It needs the endpoint's signing secret, which comes in step 3: until then,
   save `whsec_` and any base64.
2. In the Clerk Dashboard, open [**Webhooks**](https://dashboard.clerk.com/~/webhooks), select **Add
   Endpoint**, paste the intake's URL as **Endpoint URL**, select events in **Subscribe to events**
   and select **Create**.
3. On the endpoint's page, copy its **Signing Secret** (`whsec_…`) and paste it as the intake's
   `secret`.
4. Send an example from the endpoint's **Testing** tab to try it.

## Events

Each is Clerk's own type in lowercase, with `_` before what was a capital:
`organizationMembership.created` is `organization_membership.created`. Its payload is the request's
body as Clerk sent it, its `type` unchanged.

| Kind | Events |
| --- | --- |
| `user` | `user.created`, `user.updated`, `user.deleted`, `user.merged` |
| `session` | `session.created`, `session.ended`, `session.removed`, `session.revoked` |
| `organization` | `organization.created`, `organization.updated`, `organization.deleted` |
| `organizationDomain` | `organization_domain.created`, `organization_domain.updated`, `organization_domain.deleted` |
| `organizationMembership` | `organization_membership.created`, `organization_membership.updated`, `organization_membership.deleted` |
| `organizationInvitation` | `organization_invitation.created`, `organization_invitation.accepted`, `organization_invitation.revoked` |
| `role` | `role.created`, `role.updated`, `role.deleted` |
| `permission` | `permission.created`, `permission.updated`, `permission.deleted` |
| `directoryGroup` | `directory_group.created`, `directory_group.updated`, `directory_group.synced`, `directory_group.deleted` |
| `directoryGroupMembership` | `directory_group_membership.created`, `directory_group_membership.deleted` |
| `waitlistEntry` | `waitlist_entry.created`, `waitlist_entry.updated` |
| `email` | `email.created`, `email.delivered`, `email.delivery_delayed`, `email.bounced`, `email.complained`, `email.failed`, `email.suppressed` |
| `sms` | `sms.created` |
| `subscription` | `subscription.created`, `subscription.updated`, `subscription.active`, `subscription.past_due` |
| `subscriptionItem` | `subscription_item.created`, `subscription_item.updated`, `subscription_item.active`, `subscription_item.canceled`, `subscription_item.upcoming`, `subscription_item.ended`, `subscription_item.abandoned`, `subscription_item.incomplete`, `subscription_item.past_due`, `subscription_item.free_trial_ending` |
| `paymentAttempt` | `payment_attempt.created`, `payment_attempt.updated` |

## Limits

- `email.created` and `sms.created` hold the message, which may have a sign-in code or link in it:
  choose them only if a route needs them.
- Clerk may deliver events out of order; `timestamp` gives it.
- `svix-id` keeps a message sent twice from firing twice.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body with its headers in
[`tests/fixtures/requests.json`](tests/fixtures/requests.json), and where it comes from in
[`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks that each writes its event:
[`user.created`](tests/fixtures/user.created.json),
[`user.deleted`](tests/fixtures/user.deleted.json),
[`organization_membership.created`](tests/fixtures/organization_membership.created.json).
