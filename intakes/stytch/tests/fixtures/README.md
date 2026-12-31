# Fixtures

The examples of Stytch's event catalogs, as they are: `dashboard.user.create` and
`direct.user_device.new_device_attribute` of the Consumer one
(<https://www.svix.com/event-types/us/org_2olWIePjxAFYube1xW8DoQUEnyY/>), and `scim.member.update`,
`direct.member.impersonate` and `scim.scim_member_group.create` of the B2B one
(<https://www.svix.com/event-types/us/org_2XtyUqbN4SKO3pqtd1Yp5eNLYas/>).

`requests.json` records each request: the time it was signed (`now`), the registration's `inputs`,
then for each body `file` the `headers` sent with it and the `event` the intake writes. The bodies are
their files' exact bytes, so a signature only holds for the file as it is: change a body and sign it
again.

`svix-signature` is `v1,` and the base64 HMAC-SHA256 of `<svix-id>.<svix-timestamp>.<body>` under
the base64 part of the test secret, which says `example key, not a secret`. They were computed in
Python, apart from the intake's own code.
