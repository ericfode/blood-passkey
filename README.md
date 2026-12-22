# blood-passkey

Passkey sign-in (WebAuthn level 3) for [Blood](https://github.com/anomalyco/blood) 0.0.19. Checks registrations and sign-ins with ES256, EdDSA (Ed25519) and RS256 keys. Pure: no function reads a clock, a file, the network or random numbers.

```sh
blood pkg add github:ericfode/blood-passkey@v0.1.0 --path pkg/passkey
```

The package's capability line names `.Fs` only because Blood's `tls`, which holds the P-256 and RSA code, declares it. `gate.sh` refuses any function in `pkg/passkey` that needs a capability.

| Entry point | Does |
|---|---|
| `Site.new(id, name, origins, verification)` | names the site and the origins it accepts |
| `Registration.decode(json)`, `site.check_registration(user, registration, challenge)` | checks a new passkey and returns the `Credential` to store |
| `Assertion.decode(json)`, `site.check_sign_in(stored, assertion, challenge)` | checks a sign-in and returns the `Credential` to store in its place |
| `PublicKey.from_cose`, `to_cose`, `from_spki`, `to_spki` | read and write stored keys |

The JSON is what the browser's `credential.toJSON()` gives. Every refusal is one `Refused` value.

```blood
let site = passkey.Site.new("example.org", "Example", ["https://example.org"], .Required)?
let answer = passkey.Assertion.decode(body)?
let stored = find_credential(answer.credential_id())?
let signed_in = site.check_sign_in(stored, answer, challenge)?
replace_credential(stored, signed_in.credential)?
```

The caller keeps three promises:

- A challenge is at least 16 random bytes, belongs to one browser session and is used once.
- Replacing the stored credential fails when it changed since it was read. Otherwise two copies of a key can sign in at the same time.
- A credential id is registered once.
