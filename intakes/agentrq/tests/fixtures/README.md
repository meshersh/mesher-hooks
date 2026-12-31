# Fixtures

Each file is a delivery in the shape AgentRQ's webhook add-on sends: the envelope
`{"type", "timestamp", "data"}`, with `data` holding `workspaceId`, `actor`, `origin`,
`resourceId` and the resource under its kind (`task`, `message`, `session`). The shape is read
from the add-on's source
([`webhook/internal/controller`](https://github.com/agentrq/agentrq-pro/tree/main/webhook/internal/controller):
`dispatch.go`, and `webhook.go` and `verify.go` for the webhook's own two events) and the API views
of [agentrq/agentrq](https://github.com/agentrq/agentrq) (`backend/internal/data/view/api`). These
are not recorded deliveries: every ID, name and text in them is made up, with no real AgentRQ
workspace, task, person or secret.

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
Python's `hmac` and `base64`, apart from the intake's own code:

```python
key = base64.b64decode(secret.removeprefix("whsec_"))
mac = hmac.new(key, f"{webhook_id}.{timestamp}.".encode() + body, hashlib.sha256)
signature = "v1," + base64.b64encode(mac.digest()).decode()
```

`task_completed.json` carries two signatures, as while a secret rotates: one with `oldSecret`,
then one with `secret`.
