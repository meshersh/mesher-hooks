# sonarqube-cloud

The quality gate result of a [SonarQube Cloud webhook](https://docs.sonarsource.com/sonarqube-cloud/discovering-sonarcloud/integrations/webhooks/):
a project's quality gate that failed (with the conditions that failed) or passed, after an analysis
or after an issue update changed it, and an analysis whose background task failed.

SonarQube Cloud calls a webhook when a project analysis is complete, whatever its background task
or quality gate status, and when an issue update changes a quality gate status. With a **Secret**,
it signs each call: `X-Sonar-Webhook-HMAC-SHA256` holds the lower-case hex HMAC-SHA256 of the body,
keyed with the secret
([Securing webhooks](https://docs.sonarsource.com/sonarqube-cloud/managing-your-projects/administering-your-projects/integrations/webhooks/#securing-webhooks)),
which the hook checks.

## Set up

Webhooks need the Team or Enterprise plan.

1. Register the hook with a secret (generate one), and optionally the `projects` (keys) to watch.
2. In SonarQube Cloud, open the project's **Administration** > **Webhooks**
   ([project webhooks](https://docs.sonarsource.com/sonarqube-cloud/managing-your-projects/administering-your-projects/integrations/webhooks/)),
   or the organization's **Webhooks** for all its projects
   ([organization webhooks](https://docs.sonarsource.com/sonarqube-cloud/administering-sonarcloud/integrations/webhooks/)),
   and select **Create**:
   - **Name**: any, **URL**: the hook's URL.
   - **Secret**: the hook's secret.
3. Select **Create**. The project's next analysis calls the hook; **Last delivery** shows the result
   and the payload.

## Events

| Event | When |
| --- | --- |
| `quality_gate.failed` | `qualityGate.status` is `ERROR` |
| `quality_gate.passed` | `qualityGate.status` is `OK` |
| `analysis.failed` | the background task's `status` is `FAILED` |

Any other call is accepted and writes nothing: a background task `CANCELED`, or a quality gate
`WARN` or `NONE` (a project without one;
[statuses](https://sonarcloud.io/web_api/api/qualitygates/project_status)).

Each event's payload is the webhook call's body exactly as SonarQube Cloud sent it (the project,
the quality gate and its conditions, the analysis time, the revision, the `sonar.analysis.*`
properties, the background task, ...), for the routes' tools and workflows to read; its subject
names the project. SonarQube Cloud sends no delivery id: an analysis's `taskId` is its key, the same
in every retry, as the docs say. A call for an issue update has no `taskId`, so its event has no
key.

The `X-SonarQube-Project` header (the project's key, also in the body) is not read.
