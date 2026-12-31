# Fixtures

WorkOS's own examples (<https://workos.com/docs/events>), as they are.

`requests.json` records each request: the time it was signed (`now`), the registration's `inputs`,
then for each body `file` the `headers` sent with it and the `event` the intake writes. The bodies are
their files' exact bytes, so a signature only holds for the file as it is: change a body and sign it
again.

`WorkOS-Signature` is `t=` and Unix milliseconds, then `v1=` and the hex HMAC-SHA256 of `<t>.<body>`
under the test secret `example-workos-secret`. They were computed in Python, apart from the intake's
own code.
