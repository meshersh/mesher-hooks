# sentry

Webhooks of a Sentry
[integration](https://docs.sentry.io/organization/integrations/integration-platform/internal-integration/),
checked by `Sentry-Hook-Signature`: issues, errors, issue, metric and activity alerts, comments and
Seer runs. Each event's payload is the delivery as Sentry sent it, and `Request-ID` keeps a
delivery sent twice from firing twice. `hook.json` gives the set up steps, the inputs and the
events.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body as the vendor sends
it, with its headers in [`tests/fixtures/requests.json`](tests/fixtures/requests.json) and
where it comes from in [`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks
that each writes its event.

| Event | Body | Source |
| --- | --- | --- |
| `issue.created` | [`issue.created.json`](tests/fixtures/issue.created.json) | Sentry's issue webhook example |
