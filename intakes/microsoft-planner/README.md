# microsoft-planner

Tasks of Microsoft Planner, from a Power Automate flow: a trigger of the
[Planner connector](https://learn.microsoft.com/en-us/connectors/planner/) followed by the
[HTTP action](https://learn.microsoft.com/en-us/azure/connectors/connectors-native-http).

Planner has no webhooks of its own: Microsoft Graph's
[change notifications](https://learn.microsoft.com/en-us/graph/api/resources/change-notifications-api-overview)
cover To Do tasks, not Planner's. The HTTP action is a
[premium connector](https://learn.microsoft.com/en-us/power-automate/error-reference): the flow needs a
Power Automate Premium licence, not the one that comes with Microsoft 365.

The HTTP action does not sign its request. So each flow sends the registration's token in a custom
header. What a trigger gives does not say which trigger it was, so each flow's URL ends with its
event.

## Set up

1. Register the intake with a token (generate one), and optionally the `plans` to watch, by their ids.
2. In Power Automate, create an automated cloud flow for each event you want, starting with its
   Planner trigger. Do not take one marked **[DEPRECATED]**.

   | Trigger | URI of the HTTP action |
   | --- | --- |
   | **When a new task is created** | the intake's URL, then `&event=task.created` |
   | **When a task is completed** | the intake's URL, then `&event=task.completed` |
   | **When a task is assigned to me** | the intake's URL, then `&event=task.assigned` |

   The first two watch the plan you choose. The third watches the tasks of the person whose Planner
   connection the flow uses, in every plan.
3. Add the **HTTP** action after the trigger:
   - **Method**: `POST`.
   - **URI**: as in the table.
   - **Headers**: `X-Hook-Token`, with the token as its value.
   - **Body**: the expression `triggerBody()`, which is `@triggerBody()` in the flow's code.
4. In the HTTP action's **Settings**, under **Networking**, turn **Asynchronous pattern** off. An intake
   URL answers 202 without a `location` header, and Microsoft's docs say to turn it off then, so that
   the action does not keep checking for a status.
5. Save the flow.

## Events

| URL ends with | Event | Key against duplicates |
| --- | --- | --- |
| `&event=task.created` | `task.created` | the task's `id`, `createdDateTime` |
| `&event=task.completed` | `task.completed` | the task's `id`, `completedDateTime` |
| `&event=task.assigned` | `task.assigned` | the task's `id`, the latest `assignedDateTime` of its `_assignments` |

The event's payload is the body as the flow sent it: what the Planner connector gave. The HTTP action
sends its request again after a timeout, 408, 429 or 5xx; the key keeps that from starting a workflow
twice. A task without the time has no key.

The connector documents what its triggers give as a list of tasks under `value`. With the trigger's
**Split on** setting on, each task is a flow run of its own, and the body is that task. With it off,
the body is the list, and the intake writes one event per task, each with the list cut down to it.

A request whose URL names no event, or one not in this table, is refused; so is a body that holds no
task.

## Limits

- The connector supports basic plans only.
- It looks for new tasks at most once every 6 minutes, so events come that much later.
- With **Split on** off, only the first 32 tasks of a request are written, and the
  delivery's reason in mesher says how many there were. Leave it on.
- There is no event for a task that is updated, deleted or commented on: the connector has no trigger
  for these.
