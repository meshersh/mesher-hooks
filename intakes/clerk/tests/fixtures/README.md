# Fixtures

`user.created.json` is Clerk's own example
(<https://clerk.com/docs/guides/development/webhooks/overview>). Clerk shows no whole delivery of
the others, so they are built from the types its library declares
(<https://github.com/clerk/javascript/blob/main/packages/backend/src/api/resources/JSON.ts>), with
made-up values.

`requests.json` records each request: the time it was signed (`now`), the registration's `inputs`,
then for each body `file` the `headers` sent with it and the `event` the intake writes. The bodies are
their files' exact bytes, so a signature only holds for the file as it is: change a body and sign it
again.

`svix-signature` is `v1,` and the base64 HMAC-SHA256 of `<svix-id>.<svix-timestamp>.<body>` under
the base64 part of the test secret, which says `example key, not a secret`. They were computed in
Python, apart from the intake's own code.
