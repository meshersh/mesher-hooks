# fusionauth

Events of a [FusionAuth webhook](https://fusionauth.io/docs/events): users, sign-ins, two-factor,
passwords, registrations, groups, entities and tokens.

The intake takes only [signed events](https://fusionauth.io/docs/events/webhooks/signing), which
FusionAuth has since 1.48.0: `X-FusionAuth-Signature-JWT` is a JWT holding the body's SHA-256. The
key must be an HMAC one (HS256, HS384 or HS512). The public keys of RSA, EC and EdDSA ones are
fetched from FusionAuth, and an intake has no network.

## Set up

1. Register the intake with a long random value as its `secret`.
2. In FusionAuth's **Settings** → **Key Master**, import an HMAC secret with that same value.
3. In **Settings** → **Webhooks**, add a webhook with the intake's URL and enable the events to send.
   In its **Security** tab, turn on **Sign events** and choose the key as **Signing key**.
4. In **Tenants** → your tenant → **Webhooks**, select the webhook and enable the same events. Leave
   their transaction setting at **No Webhooks are required to succeed**, so that a sign-in never
   waits for mesher.

## Events

Each is FusionAuth's own type, and its payload the request's body as FusionAuth sent it.

| Kind | Events |
| --- | --- |
| `user` | `user.create`, `user.create.complete`, `user.update`, `user.update.complete`, `user.delete`, `user.delete.complete`, `user.bulk.create`, `user.deactivate`, `user.reactivate`, `user.action`, `user.login_id.duplicate`, `user.email.update`, `user.email.verified`, `user.identity.update`, `user.identity.verified`, `user.identity-provider.changed` |
| `user.login` | `user.login.success`, `user.login.failed`, `user.login.new-device`, `user.login.suspicious` |
| `user.two-factor` | `user.two-factor.challenge`, `user.two-factor.success`, `user.two-factor.failed-attempt`, `user.two-factor.method.add`, `user.two-factor.method.remove` |
| `user.password` | `user.password.breach`, `user.password.reset.send`, `user.password.reset.start`, `user.password.reset.success`, `user.password.update` |
| `user.registration` | `user.registration.create`, `user.registration.create.complete`, `user.registration.update`, `user.registration.update.complete`, `user.registration.delete`, `user.registration.delete.complete`, `user.registration.verified` |
| `group` | `group.create`, `group.create.complete`, `group.update`, `group.update.complete`, `group.delete`, `group.delete.complete`, `group.member.add`, `group.member.add.complete`, `group.member.update`, `group.member.update.complete`, `group.member.remove`, `group.member.remove.complete` |
| `entity` | `entity.create`, `entity.create.complete`, `entity.update`, `entity.update.complete`, `entity.delete`, `entity.delete.complete` |
| `jwt` | `jwt.refresh`, `jwt.refresh-token.revoke`, `jwt.public-key.update` |
| `token` | `token.exchange`, `token.exchange.complete` |
| `cimd` | `cimd.registration` |
| `audit-log` | `audit-log.create` |
| `event-log` | `event-log.create` |
| `kickstart` | `kickstart.success` |

An intake may have at most 64 events and FusionAuth has 67 types, so three pairs share one, and
`event.type` says which it was: `user.login_id.duplicate` (`user.loginId.duplicate.create` and
`.update`), `user.identity-provider.changed` (`user.identity-provider.link` and `.unlink`) and
`cimd.registration` (`cimd.registration.success` and `.failed`).

FusionAuth sends `user.create` before it saves the user, and `user.create.complete` after; so with
every type that has a `.complete`. A workflow that reads the user back wants the second.

## Limits

- `jwt.refresh` holds the tokens themselves: enable it only if a route needs it.
- Some types need a paid FusionAuth plan, such as `user.password.breach` and `user.login.suspicious`.
- The signature holds no time. The event's `id` keeps an event sent twice from firing twice.
- The webhook's **Test** sends an example of a type, which starts workflows like a real one.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body with its headers in
[`tests/fixtures/requests.json`](tests/fixtures/requests.json), and where it comes from in
[`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks that each writes its event:
[`user.create.complete`](tests/fixtures/user.create.complete.json),
[`user.login.failed`](tests/fixtures/user.login.failed.json),
[`user.password.breach`](tests/fixtures/user.password.breach.json),
[`user.login_id.duplicate`](tests/fixtures/user.login_id.duplicate.json),
[`user.two-factor.method.remove`](tests/fixtures/user.two-factor.method.remove.json).
