# Fixtures

FusionAuth's own examples (<https://fusionauth.io/docs/events/reference>), as they are.

`requests.json` records each request: the time it was signed (`now`), the registration's `inputs`,
then for each body `file` the `headers` sent with it and the `event` the intake writes. The bodies are
their files' exact bytes, so a signature only holds for the file as it is: change a body and sign it
again.

`X-FusionAuth-Signature-JWT` is a JWT of the body's base64 SHA-256 as `request_body_sha256`, signed
HS256, HS384 or HS512 in turn under the test key `example-fusionauth-key`. They were computed in
Python, apart from the intake's own code.
