# Fixtures

`issue.created.json` is the example of Sentry's issue webhooks page, copied as it is
(<https://docs.sentry.io/organization/integrations/integration-platform/webhooks/issues/>,
`docs/integrations/integration-platform/webhooks/issues.mdx` in getsentry/sentry-docs): its
`example-org`, IDs and app are Sentry's placeholders.

`requests.json` records each request: the registration's `inputs`, then for each body `file` the
`headers` the vendor sends with it and the `event` the intake writes. The bodies are their files'
exact bytes, so a signature only holds for the file as it is: change a body and sign it again.

The headers are the ones Sentry documents for every webhook
(<https://docs.sentry.io/organization/integrations/integration-platform/webhooks/>):
`Sentry-Hook-Resource` `issue`, an obviously fake `Request-ID` (the event's dedup key), a
`Sentry-Hook-Timestamp` at the issue's `firstSeen`, and `Sentry-Hook-Signature`, the hex
HMAC-SHA256 of the body under the test client secret `s3cret`, computed with Python's `hmac`,
apart from the intake's own code:

```python
hmac.new(secret, body, hashlib.sha256).hexdigest()
```
