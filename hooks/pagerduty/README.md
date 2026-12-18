# pagerduty

PagerDuty [V3 webhooks](https://docs.pagerduty.com/integrations/webhooks), checked by
`X-PagerDuty-Signature`: incidents and their notes. Each event's payload is the delivery as
PagerDuty sent it, and the event's `id` keeps a delivery sent twice from firing twice. `hook.json`
gives the set up steps, the inputs and the events.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body as the vendor sends
it, with its headers in [`tests/fixtures/requests.json`](tests/fixtures/requests.json) and
where it comes from in [`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks
that each writes its event.

| Event | Body | Source |
| --- | --- | --- |
| `incident.triggered` | [`incident.triggered.json`](tests/fixtures/incident.triggered.json) | PagerDuty's V3 webhook examples, as a whole `incident.triggered` delivery |
