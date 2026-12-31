# Fixtures

Datadog sends the payload the webhook is given, so `monitor.triggered.json` is the intake's payload
(the README's, `TEMPLATE` in `src/lib.rs`) with each `$VARIABLE` filled in with the example
Datadog's docs give it (<https://docs.datadoghq.com/integrations/webhooks/>). `$ALERT_QUERY` has
none there, so it is the query of the docs' `$CASE_CORRELATED_ALERTS` example; `$HOSTNAME` has
none, so it is the host of the `$ALERT_STATUS` example. `$ID`, `1234567`, is the event's dedup key.

`requests.json` records each request: the registration's `inputs`, then for each body `file` the
`headers` the vendor sends with it and the `event` the intake writes. The bodies are their files'
exact bytes.

Datadog signs nothing: the headers are `Content-Type` and the custom header `X-Hook-Token`, with
the test token `t0ken`.
