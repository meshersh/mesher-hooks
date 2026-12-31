# Fixtures

PagerDuty shows no whole `incident.triggered` delivery, so `incident.triggered.json` is built from
its V3 webhook examples (<https://docs.pagerduty.com/developer/webhooks-overview>): the
`incident.priority_updated` delivery (`../../fixtures/incident.priority_updated.json`) with its
`event_type` set to `incident.triggered` and its `data` the example incident
(`../../fixtures/incident.json`), both as they are. Every ID and name is PagerDuty's.

`requests.json` records each request: the registration's `inputs`, then for each body `file` the
`headers` the vendor sends with it and the `event` the intake writes. The bodies are their files'
exact bytes, so a signature only holds for the file as it is: change a body and sign it again.

The headers are what PagerDuty sends with a V3 webhook: `User-Agent` `PagerDuty-Webhook/V3.0`, an
obviously fake `X-Webhook-Id` and `X-Webhook-Subscription`, and `X-PagerDuty-Signature`
(<https://docs.pagerduty.com/developer/verifying-webhook-signatures>), `v1=` and the hex
HMAC-SHA256 of the body under the test secret `s3cret`, computed with Python's `hmac`, apart from
the intake's own code. The event's dedup key is the body's `event.id`.

```python
"v1=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
```
