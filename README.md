# mesher hooks

Webhook hooks for [mesher.sh](https://mesher.sh): each checks a request from an outside service and
turns it into events. An event is its name, the request's body **as the service sent it**, for the
workflows its routes start to read and decide on, and a key against duplicates (mesher starts nothing
for an event whose key it has seen). A hook writes nothing else of its own (no subject, no text): it
checks the request, picks the event, applies the registration's filters and gives the key. A body holding
several items that are events of their own (the alerts of an Alertmanager or Grafana notification,
the changes of a Bitbucket push, the notifications of an HCP Terraform run) makes one event per
item, each with the whole body but that list cut down to its one item.

A hook is a WASI preview1 command (`wasm32-wasip1`) the host runs in a sandbox: no files, no
network, no environment, 32 MiB of memory and 250 ms per request.

| Hook | Checks | Writes |
| --- | --- | --- |
| [`agentrq`](hooks/agentrq) | `webhook-signature` (Standard Webhooks: `webhook-id`, `webhook-timestamp` within 5 minutes; the webhook's `whsec_` signing secret, any of several signatures while it rotates); declares a `handshake` so mesher answers AgentRQ's `webhook.verification` with its challenge | every AgentRQ event type under its own name: `task.created`, `task.completed`, `message.created`, `session.inputRequested`, … (41), from each workspace whose Webhooks tab holds the URL |
| [`alertmanager`](hooks/alertmanager) | `Authorization: Bearer <token>`, from `webhook_configs: [{url: <hook URL>, http_config: {authorization: {credentials: <token>}}}]` (Alertmanager does not sign webhooks) | `alert.firing`, `alert.resolved`, one per alert of a notification; narrowed by alert labels |
| [`auth0`](hooks/auth0) | `Authorization`, the token of the event stream (`Bearer <token>`) or of the custom webhook log stream (as typed); Auth0 signs neither | from an event stream, every type under Auth0's own name: `user.created`, `user.updated`, `user.deleted`, `organization.member.added`, `connection.updated`, … (30); from a log stream, one per log: `log.login_failed`, `log.attack_protection`, `log.mfa`, `log.token_exchange_failed`, `log.management_api`, … (21), narrowed by log type codes |
| [`azure-devops`](hooks/azure-devops) | `Authorization: Basic`, the Web Hooks subscription's basic authentication username and password (Azure DevOps does not sign service hooks) | `build.failed`, `build.partially_succeeded`, `build.succeeded`, `stage.failed` (a pipeline run stage), `pr.created`, `pr.commented`, `workitem.created`; narrowed by project and repository globs |
| [`basecamp`](hooks/basecamp) | `token` query parameter of the webhook's payload URL (Basecamp does not sign webhooks, nor send custom headers: the token is only as private as that URL) | `created`, `updated`, `archived` and `trashed` of `todo.`, `card.`, `step.`, `message.`, `comment.`, `document.`, `upload.`, `todolist.`, `schedule_entry.` and `question_answer.`; `todo.completed`, `todo.reopened`, `todo.assigned`, `card.assigned`, `step.assigned`, `question.paused`, `question.resumed`; and `recording.*` for the other types and the rarer events of all (`recording.restored`, `recording.copied`, `recording.deleted`, …); optionally only of some projects |
| [`betterstack`](hooks/betterstack) | `X-Hook-Token` custom header (Better Stack does not sign webhooks) | `incident.started`, `incident.acknowledged`, `incident.resolved`, from the body template in its README; optionally only for some monitors |
| [`bitbucket`](hooks/bitbucket) | `X-Hub-Signature` (`sha256=`, the webhook's secret) | `ci.failed`, `ci.succeeded` (a build status on a commit), `pr.opened`, `pr.changes_requested`, `pr.commented`, `pr.approved`, `pr.merged`, `pr.closed` (declined), `issue.opened`, `issue.closed`, `issue.reopened`, `comment.created`, `push`, `tag.created`; narrowed by repository, branch and author globs |
| [`bugsnag`](hooks/bugsnag) | `token` query parameter of the hook URL (BugSnag's webhook docs describe no signature or credentials) | `issue.created` (a new error), `issue.unresolved` (reopened by a collaborator; automatically, and with it `issue.regressed`), `issue.resolved` (marked fixed), `issue.archived` (snoozed or ignored), `issue.spiking` (occurs frequently), `issue.milestone`, `comment.created`, `project.spiking`, `release.created`; narrowed by project and release stage |
| [`buildkite`](hooks/buildkite) | `X-Buildkite-Signature` (HMAC-SHA256 of its timestamp and the body, within 5 minutes) or `X-Buildkite-Token`, as the webhook's **Token** setting chooses | `build.failed`, `build.passed`, `build.canceled`, `job.failed`; narrowed by pipeline and branch globs |
| [`checkly`](hooks/checkly) | `x-checkly-signature` (HMAC-SHA256 of the body, the alert channel's webhook secret) | `check.failed`, `check.degraded`, `check.recovered`, `certificate.expiring`, from the body template in its README; narrowed by check names, groups and tags; reminders optional |
| [`circleci`](hooks/circleci) | `circleci-signature` (its `v1`: HMAC-SHA256 of the body under the webhook's Secret token) | `workflow.failed`, `workflow.succeeded`, `workflow.errored`, `workflow.canceled`, `job.failed`; narrowed by project and branch globs |
| [`clerk`](hooks/clerk) | `svix-signature` (Svix: `svix-id`, `svix-timestamp` within 5 minutes) | every Clerk event type, in snake case: `user.created`, `session.created`, `organization_membership.created`, `organization_invitation.accepted`, `waitlist_entry.created`, `subscription.past_due`, `payment_attempt.updated`, … (58) |
| [`clickup`](hooks/clickup) | `X-Signature` (HMAC-SHA256 of the body) | `task.created`, `task.updated` (also comes with most other task and comment events), `task.deleted`, `task.status_changed`, `task.priority_changed`, `task.assigned`, `task.due_date_changed`, `task.labeled`, `task.moved`, `task.time_estimate_changed`, `task.time_tracked`, `comment.created`, `comment.updated`, and `list.`, `folder.`, `space.`, `goal.` and `key_result.` `created`, `updated`, `deleted` |
| [`cloudflare`](hooks/cloudflare) | `cf-webhook-auth`, the webhook destination's Secret as is (Cloudflare does not sign webhooks) | `health_check.changed`, `origin.error_rate_high`, `load_balancer.health_changed`, `tunnel.health_changed`, `pages.project_updated` (a deployment started, failed or succeeded), `cloudflare.incident_updated`, one per notification |
| [`datadog`](hooks/datadog) | `X-Hook-Token` custom header (Datadog does not sign webhooks) | `monitor.triggered`, `monitor.warning`, `monitor.recovered`, `monitor.no_data`; narrowed by monitor priorities and tags |
| [`docker-hub`](hooks/docker-hub) | `token` query parameter of the webhook URL (Docker Hub does not sign webhooks or send headers: keep the URL secret) | `image.pushed`; optionally only some tags |
| [`firehydrant`](hooks/firehydrant) | `fh-signature` (HMAC-SHA256 of the body) | `incident.opened`, `incident.milestone_changed`, `incident.resolved` (once per incident and milestone), `alert.opened`, `alert.resolved` (Signals); optionally only for some incident severities |
| [`fusionauth`](hooks/fusionauth) | `X-FusionAuth-Signature-JWT` (a JWT of the body's SHA-256: HS256, HS384 or HS512 under the webhook's HMAC signing key; not RSA, EC or EdDSA) | every FusionAuth event type, nearly all under its own name: `user.create.complete`, `user.login.failed`, `user.login.suspicious`, `user.password.breach`, `user.registration.create`, `group.member.add`, … (64) |
| [`generic`](hooks/generic) | The registration's shared token, in `Authorization: Bearer <token>` or in a header it names: for any sender that can add a header but not sign. Built into mesher.sh, so not in the hooks catalog | `received`, the request's body (JSON, else text), once per `Idempotency-Key` / `X-Request-Id` |
| [`github`](hooks/github) | `X-Hub-Signature-256` | `ci.failed`, `ci.succeeded`, `pr.opened`, `pr.review_requested`, `pr.labeled`, `pr.approved`, `pr.changes_requested`, `pr.commented`, `pr.merged`, `pr.closed`, `issue.opened`, `issue.closed`, `issue.reopened`, `comment.created`, `deploy.succeeded`, `deploy.failed`, `release.published`, `tag.created`, `push`, `dependabot.alert`, `security.alert` (code and secret scanning); from an organization's webhook, its Projects (GitHub's public preview): `project_item.created`, `project_item.updated`, `project_item.archived`, `project_item.restored`, `project_item.converted`, `project_item.reordered`, `project_item.deleted`, `project.created`, `project.updated`, `project.closed`, `project.reopened`, `project.deleted`, `project_status_update.created`, `project_status_update.updated`, `project_status_update.deleted`; narrowed by repository, branch, label and author globs (Projects events name none and always pass) |
| [`gitlab`](hooks/gitlab) | `webhook-signature` (signing token, `whsec_…`) or `X-Gitlab-Token` (secret token) | `pipeline.failed`, `pipeline.succeeded`, `job.failed`, `mr.opened`, `mr.review_requested`, `mr.labeled`, `pr.approved`, `pr.changes_requested`, `pr.commented`, `pr.merged`, `pr.closed` (merge requests), `issue.opened`, `issue.closed`, `issue.reopened`, `comment.created`, `deploy.succeeded`, `deploy.failed`, `release.created`, `tag.created`, `push`, `security.alert` (vulnerabilities); narrowed by project, branch, label and user |
| [`honeycomb`](hooks/honeycomb) | `X-Honeycomb-Webhook-Token` (the webhook's Shared Secret; Honeycomb does not sign webhooks) | `trigger.fired`, `trigger.resolved`, `slo.burning`, `slo.recovered`, from the payload templates in its README; narrowed by trigger or SLO names and datasets |
| [`incident-io`](hooks/incident-io) | `webhook-signature` (Svix: `webhook-id`, `webhook-timestamp` within 5 minutes) | `incident.created`, `incident.status_changed`, `incident.resolved`, `follow_up.created`; optionally only for some severities and incident types |
| [`grafana`](hooks/grafana) | HMAC-SHA256 signature header (`X-Grafana-Alerting-Signature` by default), with a signed timestamp header when set | `alert.firing`, `alert.resolved`, one per alert of a notification; narrowed by alert labels |
| [`hcp-terraform`](hooks/hcp-terraform) | `X-TFE-Notification-Signature` (HMAC-SHA512 of the body under the notification configuration's token) | `run.errored`, `run.canceled`, `run.needs_attention`, `run.completed`, `assessment.drifted`, `assessment.check_failed`, `assessment.failed`; the verification request writes nothing; narrowed by organization and workspace |
| [`heroku`](hooks/heroku) | `Heroku-Webhook-Hmac-SHA256` (base64 HMAC-SHA256 of the body) | `build.failed`, `build.succeeded`, `release.failed`, `release.succeeded`, `dyno.crashed`; optionally only for some apps |
| [`jira`](hooks/jira) | `X-Hub-Signature` (admin webhook) or `Authorization: Bearer` (Automation rule) | `jira.issue.sent`, `jira.issue.created`, `jira.issue.updated` (and with it `jira.issue.assigned`, `jira.issue.status_changed`, `jira.issue.priority_changed`), `jira.issue.deleted`, `jira.comment.created`, `jira.comment.updated`, `jira.comment.deleted`, narrowed by assignees, actors, projects, labels, changed fields and comment keywords; and, from the admin webhook, not narrowed by them, `created`, `updated`, `deleted` and more of `jira.worklog.`, `jira.attachment.`, `jira.issue_link.`, `jira.sprint.` (`started`, `closed`), `jira.version.` (`released`, `merged`), `jira.project.` (`archived`, `restored`) and `jira.board.` |
| [`launchdarkly`](hooks/launchdarkly) | `X-LD-Signature` (HMAC-SHA256 of the body, the webhook's secret) | `flag.created`, `flag.deleted`, `flag.turned_on`, `flag.turned_off`, `flag.toggled`, `flag.targeting_changed`, `approval.requested` |
| [`linear`](hooks/linear) | `Linear-Signature` (HMAC-SHA256 of the body), `webhookTimestamp` within a minute | `issue.created`, `issue.updated` (and with it `issue.assigned`, `issue.status_changed`, `issue.priority_changed`, `issue.cycle_changed`, `issue.labeled`), `issue.deleted`, `issue.sla_set`, `issue.sla_high_risk`, `issue.sla_breached`, `comment.created`, `comment.updated`, `comment.deleted` (an issue's), and `created`, `updated`, `deleted` of `project.`, `project_update.`, `cycle.`, `initiative.`, `initiative_update.`, `document.`, `attachment.`, `reaction.`, `label.`, `customer.`, `customer_request.` and `user.`; issues narrowed by team keys, assignees and labels, comments by team keys and keywords, ignoring some users' changes |
| [`microsoft-planner`](hooks/microsoft-planner) | `X-Hook-Token` custom header of a Power Automate flow's HTTP action, a premium connector (Planner has no webhooks, and Microsoft Graph does not notify of its tasks) | `task.created`, `task.completed`, `task.assigned` (to the person whose connection the flow uses), one flow per event (`&event=` in its URL); optionally only for some plans |
| [`netlify`](hooks/netlify) | `X-Webhook-Signature` (JWS, HS256, body SHA-256) | `deploy.failed`, `deploy.succeeded`, `deploy.locked`, `deploy.unlocked`; narrowed by site and branch |
| [`newrelic`](hooks/newrelic) | `Authorization: Bearer <token>` (the webhook destination's Bearer Token; New Relic does not sign webhooks) | `issue.activated`, `issue.acknowledged`, `issue.closed`, from the workflow payload template in its README; narrowed by priorities and policies |
| [`notion`](hooks/notion) | `X-Notion-Signature` (`sha256=`, HMAC-SHA256 of the body under the subscription's verification token, which Notion sends to the hook's URL first: the hook refuses that request with the token as its reason) | every Notion event type under its own name: `page.created`, `page.properties_updated`, `data_source.schema_updated`, `comment.created`, `view.updated`, `file_upload.completed`, … (32) |
| [`openproject`](hooks/openproject) | `X-OP-Signature` (`sha1=`, HMAC-SHA1 of the body under the webhook's Signature secret, which it must have) | `work_package.created`, `work_package.updated`, `comment.created`, `comment.internal_created`, `project.created`, `project.updated`, `time_entry.created`, `attachment.created` |
| [`opsgenie`](hooks/opsgenie) | `X-Hook-Token` custom header (Opsgenie does not sign webhooks); Opsgenie shuts down on 2027-12-15 | `alert.created`, `alert.acknowledged`, `alert.closed`, `alert.escalated`; optionally only alerts with some tags |
| [`pagerduty`](hooks/pagerduty) | `X-PagerDuty-Signature` (V3 webhook subscription; any of its `v1` signatures) | `incident.triggered`, `incident.acknowledged`, `incident.escalated`, `incident.reassigned`, `incident.reopened`, `incident.resolved`, `incident.annotated` (a note); optionally only for some services |
| [`plane`](hooks/plane) | `X-Plane-Signature` (HMAC-SHA256 of the body under the webhook's secret key) | every event of Plane's v2 webhooks under its own name: `workitem.created`, `workitem.updated`, `workitem.comment.created`, `project.created`, `cycle.updated`, `page.created`, … (43); v1 webhooks write nothing |
| [`railway`](hooks/railway) | `Authorization: Bearer <token>`, a custom header of the project webhook (Railway does not sign webhooks: the token is the only check) | `deploy.failed`, `deploy.crashed`, `deploy.oom_killed`, `volume.alert_triggered`, `monitor.triggered`, `automation.failed`; narrowed by environment and service |
| [`render`](hooks/render) | `webhook-signature` (Standard Webhooks: `webhook-id`, `webhook-timestamp` within 5 minutes) | `deploy.failed`, `deploy.succeeded`, `build.failed`, `server.failed`, `server.hardware_failed`, `service.suspended`, `cron_job.failed`; optionally only for some services |
| [`rollbar`](hooks/rollbar) | `auth` query parameter of the hook URL (the token Rollbar's docs say to put in the webhook URL) | `issue.created` (a new item), `issue.unresolved` (reopened; reactivated, and with it `issue.regressed`), `issue.resolved`, `issue.spiking` (high occurrence rate), `issue.milestone` (10^nth occurrence), `deploy.reported`; optionally only some environments |
| [`rootly`](hooks/rootly) | `X-Rootly-Signature` (HMAC-SHA256 of its timestamp and the body, within 5 minutes) | `incident.created`, `incident.updated`, `incident.mitigated`, `incident.resolved`, `incident.cancelled`, `alert.created`; alerts optionally only of some urgencies |
| [`sentry`](hooks/sentry) | `Sentry-Hook-Signature` | `issue.created`, `issue.unresolved` (and with it `issue.regressed` or `issue.escalating`), `issue.assigned`, `issue.resolved`, `issue.archived`, `error.created`, `alert.triggered`, `metric_alert.critical`, `metric_alert.warning`, `metric_alert.resolved`, `activity_alert.triggered`, `comment.created`, `comment.updated`, `seer.root_cause_completed`, `seer.solution_completed`, `seer.pr_created`, `seer.stopped`, `seer.errored`; optionally only for some projects (Seer runs name none: only without that filter) |
| [`shortcut`](hooks/shortcut) | `Payload-Signature` (HMAC-SHA256 of the body) | `story.created`, `story.updated` and with it `story.state_changed`, `story.completed`, `story.assigned`; `story.deleted`; `epic.created`, `epic.updated`, `epic.deleted` |
| [`snyk`](hooks/snyk) | `X-Hub-Signature` (`sha256=`, the webhook's secret) | `issues.found`, `issues.removed`: the new and no longer found issues of a project's test (`project_snapshot`), at or above a severity; narrowed by organization and project globs |
| [`stytch`](hooks/stytch) | `svix-signature` (Svix: `svix-id`, `svix-timestamp` within 5 minutes) | `created`, `updated`, `deleted` of `user.`, `member.`, `organization.`, `saml_connection.`, `oidc_connection.` and `scim_group.`; `user.new_device`, `member.new_device`, `member.impersonated`, `scim_group.member_added`, `scim_group.member_removed`; narrowed by source (API or SDK, dashboard, SCIM) |
| [`supabase`](hooks/supabase) | `webhook-signature` (Standard Webhooks: `webhook-id`, `webhook-timestamp` within 5 minutes; the Platform Webhooks endpoint's signing secret, plain or `whsec_`) | `project.paused`, `project.restored`, `project.unhealthy`, `project.recovered`, `branch.created`, `branch.removed` (preview branches), `secret.leaked` (project or organization); optionally only for some projects |
| [`stripe`](hooks/stripe) | `Stripe-Signature` (`t` and any `v1`: HMAC-SHA256 of `<t>.<body>` under the endpoint's signing secret, within 5 minutes; `v0` and debug entries ignored) | `payment.failed`, `invoice.payment_failed`, `invoice.payment_action_required`, `dispute.created`, `dispute.closed`, `fraud_warning.created`, `subscription.created`, `subscription.updated`, `subscription.canceled`, `subscription.trial_ending` (snapshot events only); optionally live mode only |
| [`sonarqube-cloud`](hooks/sonarqube-cloud) | `X-Sonar-Webhook-HMAC-SHA256` (HMAC-SHA256 of the body under the webhook's Secret) | `quality_gate.failed` (with the failed conditions), `quality_gate.passed`, `analysis.failed`; optionally only for some projects |
| [`splunk-oncall`](hooks/splunk-oncall) | `X-Hook-Token` custom header (Splunk On-Call does not sign outgoing webhooks) | `incident.triggered`, `incident.acknowledged`, `incident.resolved`, from the payload template in its README, one outgoing webhook per event (`&event=` in its URL); optionally only for some routing keys |
| [`statuspage`](hooks/statuspage) | `token` query parameter of the webhook subscriber's URL (Statuspage does not sign webhooks, nor send custom headers: the token is only as private as that URL) | `incident.updated`, `incident.resolved`, `maintenance.started`, `maintenance.completed`, `component.degraded`, `component.recovered` |
| [`todoist`](hooks/todoist) | `X-Todoist-Hmac-SHA256` (base64 HMAC-SHA256 of the body under the app's client secret) | `task.created`, `task.updated`, `task.deleted`, `task.completed`, `task.reopened`, `comment.created`, `comment.updated`, `comment.deleted`, `project.*` and `section.*` (`created`, `updated`, `deleted`, `archived`, `restored`), `label.*` and `filter.*` (`created`, `updated`, `deleted`), `reminder.fired`; narrowed by project ids and task labels. Todoist sends each notification again (it takes only a 200): the repeats are duplicates |
| [`trello`](hooks/trello) | `X-Hook-Token` custom header of an Automation (Butler) rule's HTTP request (Trello does not sign it; its API webhooks need an answer to `HEAD`, which a hook URL does not give) | `card.created`, `card.copied`, `card.moved`, `card.updated`, `card.completed`, `card.archived`, `card.labeled`, `card.assigned`, `card.unassigned`, `card.due_date_changed`, `card.due`, `card.custom_field_changed`, `card.voted`, `card.mentioned`, `member.mentioned`, `comment.created`, `attachment.created`, `checklist.created`, `checklist.completed`, `checklist_item.created`, `checklist_item.completed`, `checklist_item.reopened`, `list.created`, from the payload templates in its README, one automation per event (`&event=` in its URL) |
| [`vercel`](hooks/vercel) | `x-vercel-signature` (HMAC-SHA1) | `deployment.failed`, `deployment.succeeded`, `deployment.ready`, `deployment.canceled`, `deployment.promoted`; narrowed by project and target |
| [`workos`](hooks/workos) | `WorkOS-Signature` (`t`, within 5 minutes, and `v1`: HMAC-SHA256 of `<t>.<body>` under the endpoint's secret) | every WorkOS event type (127), the main ones under their own name: `user.created`, `authentication.failed`, `invitation.accepted`, `organization_membership.created`, `connection.activated`, `connection.saml_certificate_renewal_required`, `dsync.user.created`, `api_key.created`, …; the rarer ones share one per family (`role.changed`, `vault.activity`) |
| [`wrike`](hooks/wrike) | `token` query parameter of the webhook's `hookUrl` (Wrike signs only webhooks made with a `secret`, whose handshake mesher cannot answer: the token is only as private as that URL) | every Wrike event type (45), one per change of a request: `task.created`, `task.status_changed`, `task.assigned`, `task.dates_changed`, `comment.created`, `attachment.created`, `timelog.changed`, `folder.created`, `project.status_changed`, `task.approval_status_changed`, … |
| [`youtrack`](hooks/youtrack) | `X-YouTrack-Token` (the endpoint's webhook token in the Webhook Triggers app, or in the header the app's settings name; the app does not sign webhooks) | `issue.created`, `issue.updated`, `issue.deleted`, `comment.created`, `comment.updated`, `comment.deleted`, `work_item.created`, `work_item.updated`, `work_item.deleted`, `attachment.created`, `attachment.deleted`, one per comment, work item or attachment; narrowed by project and changed fields |
| [`zoho-projects`](hooks/zoho-projects) | `X-ZP-WEBHOOK-SIGNATURE` (base64 HMAC-SHA256 of the body under the webhook's HMAC key) | `task.created`, `task.updated`, `task.completed`, `task.deleted`, `issue.created`, `issue.updated`, `issue.closed`, `phase.created`, `phase.updated`, `phase.deleted`, `project.created`, `project.updated`, `project.deleted`, `comment.created`, one webhook per event (`&event=` in its URL) |

`github`, `gitlab` and
`bitbucket` name the same happening the same way (`pr.merged`, `pr.approved`, `issue.closed`,
`tag.created`, ...; a GitLab merge request is a pull request there), so a route written for one
works on the others. Across the other hooks, `comment.created` is a comment on an issue (Linear,
Sentry, and these three; `jira.comment.created` in `jira`) and `deploy.succeeded` /
`deploy.failed` a deployment (Netlify, Render). Names that differ, kept because renaming one would
break the routes already on it: an issue opened is `issue.opened` in the git hooks and
`issue.created` in Linear and Sentry; `issue.closed` in `newrelic` is an alert issue closed, and
Sentry's error issues are `issue.resolved`; `azure-devops` has `pr.created` and `vercel`
`deployment.*`.
The project management hooks name an item with the vendor's own word (a `task`, a `card`, a
`story`, a `work_package`, a `workitem`), and `comment.created` is a comment on one; `notion` and
`plane` keep the vendor's event names as they are.
The identity hooks (`auth0`, `clerk`, `stytch`, `workos`) write `user.created` for a new user;
`fusionauth` keeps FusionAuth's own `user.create` and `user.create.complete`.
`generic` is the hook mesher.sh builds in: mesher mounts this repository as its `hooks` submodule and
embeds `hooks/generic`. All are built on
[`mesher-hook-sdk`](https://crates.io/crates/mesher-hook-sdk) from
[meshersh/mesher-sdks](https://github.com/meshersh/mesher-sdks).

## Use

Each hook is [released](https://github.com/meshersh/mesher-hooks/releases) on its own, as the tag
`<name>-v<version>` with `<name>.wasm` and `<name>.wasm.sha256`. Upload one as a hook in mesher.sh,
then register it with its inputs (its secret first). [`mesher-hooks.json`](mesher-hooks.json)
lists every hook's `hook.json` for the hooks catalog, but `generic`'s: every mesher.sh already has
it built in, so a catalog row would offer a name a mesher always holds (`NOT_LISTED` in
[`crates/hook-file`](crates/hook-file)). It is still released, for uploads.

For `gitlab`, give the GitLab webhook (project or group **Settings > Webhooks**) the hook's URL,
select **Generate signing token** and paste that `whsec_…` token as the hook's `token` (or, on a
GitLab before 19.0, paste the webhook's **Secret token**), and tick the triggers it reads: push,
tag, comment, work item, merge request, job, pipeline, deployment, release and vulnerability
events. Leave **Custom webhook template** empty: the hook reads GitLab's own payloads.

For `bitbucket`, add a webhook to the repository (**Settings**, **Webhooks** under Workflow, **Add
webhook**) with the hook's URL, enter a **Secret** (or **Generate secret**) and paste it as the hook's `secret`,
and choose the triggers it reads from the full list: repository push, build status created and
updated; issue created, updated and comment created; pull request created, changes request
created, approved, merged, declined and comment created.

For `github`, add a webhook to the repository or organization (**Settings > Webhooks > Add
webhook**) with the hook's URL as **Payload URL**, **Content type** `application/json` and a
**Secret** you paste as the hook's `webhookSecret`, and select the individual events it reads:
`workflow_run`, `pull_request`, `pull_request_review`, `pull_request_review_comment`, `issues`,
`issue_comment`, `release`, `push`, `dependabot_alert`, `deployment_status`, `create`,
`code_scanning_alert` and `secret_scanning_alert`. An organization's webhook also has those of its
GitHub Projects: `projects_v2_item`, `projects_v2` and `projects_v2_status_update`.

For `azure-devops`, in the project's **Project settings > Service hooks**, create a **Web Hooks**
subscription per event it reads (Build completed, Run stage state changed, Pull request created,
Pull request commented on, Work item created) with the hook's URL, and give it **Basic
authentication** with a username and password of your choice, the same as the hook's `username` and
`password`.

For `buildkite`, add a **Webhook** under **Settings > Notification Services** with the hook's URL,
paste its **Token** as the hook's `token` and choose to send it as `X-Buildkite-Signature` (the more
secure; checked within 5 minutes) or `X-Buildkite-Token`, and select the `build.finished` and
`job.finished` events.

For `circleci`, add a webhook in the project's **Project Settings > Webhooks** (**Add Webhook**) with the
hook's URL, keep **Certificate Validation** on, enter a **Secret token** and paste it as the hook's
`secret`, and select the **workflow-completed** and **job-completed** events.

For `statuspage`, turn on webhook notifications (**Subscribers > Options > Settings**, select
**Webhook**, **Save changes**), then subscribe the hook's URL with `&token=<token>` added at its end
as a webhook subscriber: from the status page's **Subscribe to updates** webhook tab, or with the
API (`POST /pages/<page_id>/subscribers` with `endpoint` and `email`).

For `snyk`, set the hook's `secret` first: Snyk signs its first request, a `ping`, with it as soon as
the webhook exists. Then create the webhook with Snyk's API (the Webhooks API is in beta, v1 only;
Snyk has no screen for it): `POST https://api.snyk.io/v1/org/<orgId>/webhooks` (or your region's API
URL) with `{"url": "<hook URL>", "secret": "<secret>"}` and `Authorization: token <API token>`, for a
token allowed to create outbound webhooks. Snyk then sends the `ping`, which the hook takes.

For `sonarqube-cloud` (Team or Enterprise plan), create a webhook in the project's **Administration >
Webhooks** (or the organization's **Webhooks**) with the hook's URL, and set its **Secret** to the
hook's `secret`.

## Build and check

```sh
scripts/ci.sh            # licence notice, fmt, clippy (host + wasm32-wasip1), tests, 100% line coverage, cargo deny
scripts/ci.sh build      # dist/<name>.wasm
```

`cargo llvm-cov` and `cargo deny` are needed for the `coverage` and `deny` jobs. A push to `main`
releases every hook whose `<name>-v<version>` tag does not exist yet, after the checks pass
(`.github/workflows/release.yml`, `scripts/release-plan.sh` prints which): bump a hook's version
(its `Cargo.toml` and `hook.json`) to release it.

## Writing one

A hook is a crate under `hooks/<name>` with a library (`manifest()` and `handle()`, tested on the
host) and a binary `<name>` that runs them:

```rust
fn main() {
    std::process::exit(mesher_hook_sdk::run(&my_hook::manifest(), my_hook::handle));
}
```

See the [SDK's documentation](https://docs.rs/mesher-hook-sdk)
for the contract. Every line of a hook is covered by its tests.

Next to its `Cargo.toml`, a hook keeps its icon (`icon.svg`, or `icon.png`, at most 64 KiB) and a
`hook.json`, the file the hooks catalog lists it from without running it: what
`<name> manifest` prints, with `"icon": "icon.svg"` (the file the hook embeds with
`svg_icon(include_str!("../icon.svg"))`) instead of the `data:` URI, plus `group` and `category`,
one slug each from [mesher's table](https://github.com/meshersh/mesher/blob/main/docs/manifest.md#groups-and-categories)
(such as `software` / `developer-tools`). Its tests check that the file still describes it:

```rust
#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
```

with `hook-file.workspace = true` under `[dev-dependencies]`. To write the file, print the manifest
(`cargo run -q -p mesher-hook-<name> --bin <name> -- manifest`), swap its `icon` for the file name
and add `group` and `category`; on a mismatch the test prints what the file should hold.
[`crates/hook-file`](crates/hook-file) also fails when a hook under `hooks/` has no `hook.json` or
no such test, and when [`mesher-hooks.json`](mesher-hooks.json) does not list, in path order, the
`hook.json` of every hook except those built into mesher.sh (add one line,
`{ "manifest": "hooks/<name>/hook.json" }`; the test prints the whole file it expects).

A `hook.json` may also say how to set the vendor up, for a host to show next to the hook's URL:
`setup`, with the vendor's name, the `https` link to its webhook documentation and 1 to 12 steps.
A step's `text` is markdown (bold and code only: no `<` or `[`); it may add a value to copy (`copy`,
where a host replaces exactly `{{url}}`, the hook's URL, and `{{input.<name>}}`, an input that is not
secret, and leaves any other `{{` as it is), the vendor's event names to tick (`events`), the input
the step yields (`input`), or a body to paste (`template` with its `language`, filled in like `copy`;
a hook with a `TEMPLATE` tests that it is exactly that with `hook_file::setup_templates`). Write only what the
vendor's documentation says, and leave `setup` out rather than guess
([`crates/hook-file/src/setup.rs`](crates/hook-file/src/setup.rs) has the rules and an example).

Each box to tick in `events` may also say which of the hook's events it makes the vendor send, so a
host can tell the person which boxes the events they route need, and which they ticked for nothing:
`{ "name": "Issues", "sends": ["issue.created", "issue.deleted"] }` instead of `"Issues"`. A plain
name stays valid, and is what a box keeps when the vendor's documentation does not say what it
sends. `setup.sendsUnticked` names the hook's events that no box of these steps sends: the vendor
sends them from another of its settings (a Sentry alert rule, a Jira Automation rule, the box of a
Vercel integration's own webhook), which a step's text says. A host says so, never that they come
with nothing set up. Once any box says what it sends, every event of the hook is sent by a box or
named in `sendsUnticked`, never both, and no step names a box twice. A host older than this field
shows no `setup` for a hook that uses it (it still lists and installs the hook).

## Licence

[Apache-2.0](LICENSE).
