# Fixtures

`user.created.json` is the event of Auth0's catalog overview (<https://auth0.com/docs/events>) with
its placeholders filled in. The logs are examples of Auth0's documentation (a failed login, a client
credentials exchange, a deprecation notice), each put in the `{"log_id", "data"}` a log stream
sends, as one JSON line.

`requests.json` records each request: the time it was signed (`now`), the registration's `inputs`,
then for each body `file` the `headers` sent with it and the `event` the intake writes. The bodies are
their files' exact bytes, so a signature only holds for the file as it is: change a body and sign it
again.

`Authorization` holds the test token `example-auth0-token`: after `Bearer ` from the event stream,
as it is from the log stream. They were computed in Python, apart from the intake's own code.
