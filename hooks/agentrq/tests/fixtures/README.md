# Fixtures

AgentRQ documents the delivery's envelope, `{"type", "timestamp", "data"}`, with `data` the
object the event is about as AgentRQ's API returns it
(<https://agentrq.com/features/webhooks>), and the `webhook.verification` check, whose
`data.challenge` the endpoint echoes. It shows no whole delivery, so these are written to that
shape. Every ID, name and text in them is made up: no real AgentRQ workspace, task, person or
secret.

| File | `type` |
| --- | --- |
| `task_created.json` | `task.created` |
| `task_completed.json` | `task.completed` |
| `message_created.json` | `message.created` |
| `session_input_requested.json` | `session.inputRequested` |
| `webhook_tested.json` | `webhook.tested` |
| `webhook_verification.json` | `webhook.verification` |

`signed.json` holds the Standard Webhooks headers of each file, as its exact bytes, signed with
the test secret `secret` at `webhook-timestamp` (2026-01-01T00:00:00Z). They were computed with
Python's `hmac` and `base64`, apart from the hook's own code:

```python
key = base64.b64decode(secret.removeprefix("whsec_"))
mac = hmac.new(key, f"{webhook_id}.{timestamp}.".encode() + body, hashlib.sha256)
signature = "v1," + base64.b64encode(mac.digest()).decode()
```

`task_completed.json` carries two signatures, as while a secret rotates: one with `oldSecret`,
then one with `secret`.
