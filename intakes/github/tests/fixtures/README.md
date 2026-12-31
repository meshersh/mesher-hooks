# Fixtures

Each body is GitHub's own example delivery, copied as it is from
[octokit/webhooks](https://github.com/octokit/webhooks/tree/main/payload-examples/api.github.com),
which GitHub maintains: Codertocat's `Hello-World` repository and IDs, no real person's.

| File | Event | Source |
| --- | --- | --- |
| `pr.opened.json` | `pr.opened` | `pull_request/opened.payload.json` |
| `pr.review_requested.json` | `pr.review_requested` | `pull_request/review_requested.payload.json` |
| `release.published.json` | `release.published` | `release/published.payload.json` |

`requests.json` records each request: the registration's `inputs`, then for each body `file` the
`headers` the vendor sends with it and the `event` the intake writes. The bodies are their files'
exact bytes, so a signature only holds for the file as it is: change a body and sign it again.

The headers are the ones of the example delivery in GitHub's docs
(<https://docs.github.com/en/webhooks/webhook-events-and-payloads#delivery-headers>): its hook id
and user agent, the repository's id as the installation target, an obviously fake
`X-GitHub-Delivery` per file (the event's dedup key), and both signatures under the test secret
`s3cret`, computed with Python's `hmac`, apart from the intake's own code:

```python
"sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()  # X-Hub-Signature-256
"sha1=" + hmac.new(secret, body, hashlib.sha1).hexdigest()      # X-Hub-Signature
```
