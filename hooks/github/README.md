# github

GitHub [webhooks](https://docs.github.com/en/webhooks/using-webhooks/creating-webhooks) checked by
`X-Hub-Signature-256`: CI runs, pull requests and reviews, issues, comments, deployments, releases,
tags, pushes and security alerts. Each event's payload is the delivery as GitHub sent it, and
`X-GitHub-Delivery` keeps a delivery sent twice from firing twice. `hook.json` gives the set up
steps, the inputs and the events.

## Fixtures

Recorded requests, for workflow tests and "Try it" examples: each body as the vendor sends
it, with its headers in [`tests/fixtures/requests.json`](tests/fixtures/requests.json) and
where it comes from in [`tests/fixtures/README.md`](tests/fixtures/README.md). A test checks
that each writes its event.

| Event | Body | Source |
| --- | --- | --- |
| `pr.opened` | [`pr.opened.json`](tests/fixtures/pr.opened.json) | GitHub's `pull_request` `opened` example |
| `pr.review_requested` | [`pr.review_requested.json`](tests/fixtures/pr.review_requested.json) | GitHub's `pull_request` `review_requested` example |
| `release.published` | [`release.published.json`](tests/fixtures/release.published.json) | GitHub's `release` `published` example |
