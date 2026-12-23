# github

GitHub [webhooks](https://docs.github.com/en/webhooks/using-webhooks/creating-webhooks) checked by
`X-Hub-Signature-256`: CI runs, pull requests and reviews, issues, comments, deployments, releases,
tags, pushes, security alerts and an organization's Projects. Each event's payload is the delivery
as GitHub sent it, and `X-GitHub-Delivery` keeps a delivery sent twice from firing twice.
`hook.json` gives the set up steps, the inputs and the events.

## GitHub Projects

Only an **organization's** webhook sends these, for its organization-level projects: a repository's
webhook does not offer them. GitHub calls its webhook events for projects a public preview, subject
to change.

| GitHub's event | Actions | Events |
| --- | --- | --- |
| [`projects_v2_item`](https://docs.github.com/en/webhooks/webhook-events-and-payloads#projects_v2_item) | `archived`, `converted`, `created`, `deleted`, `edited`, `reordered`, `restored` | `project_item.archived`, `project_item.converted`, `project_item.created`, `project_item.deleted`, `project_item.updated`, `project_item.reordered`, `project_item.restored` |
| [`projects_v2`](https://docs.github.com/en/webhooks/webhook-events-and-payloads#projects_v2) | `closed`, `created`, `deleted`, `edited`, `reopened` | `project.closed`, `project.created`, `project.deleted`, `project.updated`, `project.reopened` |
| [`projects_v2_status_update`](https://docs.github.com/en/webhooks/webhook-events-and-payloads#projects_v2_status_update) | `created`, `edited`, `deleted` | `project_status_update.created`, `project_status_update.updated`, `project_status_update.deleted` |

- GitHub's `edited` is `updated` here; the payload's `action` is still `edited`.
- A project item moved to another status is `project_item.updated`: the payload's `changes` says
  which field changed.
- These deliveries name no repository, branch, label or pull request author, so the `repositories`,
  `branches`, `labels` and `authors` inputs do not apply: they always pass. For the items of some
  projects only, let the workflow look at `projects_v2_item.project_node_id`.
- Classic projects (`project`, `project_card`, `project_column`) write nothing.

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
