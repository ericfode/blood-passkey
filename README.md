# blood-passkey

[![BloodPkg](https://bloodpkg.org/badge/ericfode/blood-passkey.svg)](https://bloodpkg.org/pkg/ericfode/blood-passkey/)

Passkey sign-in (WebAuthn level 3) for [Blood](https://github.com/anomalyco/blood) 0.0.19. Checks registrations and sign-ins with ES256, EdDSA (Ed25519) and RS256 keys. Pure: no function reads a clock, a file, the network or random numbers.

```sh
blood pkg add github:ericfode/blood-passkey@v0.1.0 --path pkg/passkey --caps Fs
```

Put this line in your `package.blood` first, or in `workspace.blood` if you have one:

```blood
grants: [Grant { via: ["passkey", "tls"], caps: [.Fs] }]
```

The package's capability line names `.Fs` only because Blood's `tls`, which holds the P-256 and RSA code, declares it. `gate.sh` refuses any function in `pkg/passkey` that needs a capability.

| Entry point | Does |
|---|---|
| `Site.new(id, name, origins, verification)` | names the site and the origins it accepts |
| `Challenges.new(lifetime_ms, capacity)` | holds open challenges in memory. Each belongs to one ceremony and session and is used once |
| `site.begin_registration(mut open, session, user, existing, random, now_ms)` | returns the JSON for `PublicKeyCredential.parseCreationOptionsFromJSON` |
| `site.finish_registration(mut open, session, user_id, registration, now_ms)` | checks the new passkey and returns the `Credential` to store |
| `site.begin_sign_in(mut open, session, allowed, random, now_ms)` | returns the JSON for `PublicKeyCredential.parseRequestOptionsFromJSON` |
| `site.finish_sign_in(mut open, session, stored, assertion, now_ms)` | checks the sign-in and returns the `Credential` to store in its place |
| `site.check_registration`, `site.check_sign_in` | the same checks for a caller that keeps challenges itself |
| `Registration.decode(json)`, `Assertion.decode(json)` | read what the browser's `credential.toJSON()` gives |
| `PublicKey.from_cose`, `to_cose`, `from_spki`, `to_spki` | read and write stored keys |

Every refusal is one `Refused` value.

```blood
let site = passkey.Site.new("example.org", "Example", ["https://example.org"], .Required)?
let options = site.begin_sign_in(mut open, session, [], random, now_ms)

let answer = passkey.Assertion.decode(body)?
let stored = find_credential(answer.credential_id())?
let signed_in = site.finish_sign_in(mut open, session, stored, answer, now_ms)?
replace_credential(stored, signed_in.credential)?
```

The caller keeps three promises:

- `random` is 32 fresh random bytes and `session` names one browser session. With `check_registration` and `check_sign_in`, the caller also uses each challenge once and lets it expire.
- Replacing the stored credential fails when it changed since it was read. Otherwise two copies of a key can sign in at the same time.
- A credential id is registered once.

`gate.sh` compares generated answers with SimpleWebAuthn and needs Bun. `node tools/compare/browser.mjs` signs up and signs in with Chromium's virtual passkey device and needs Playwright.

## Status

Early, like Blood itself. It is tested with Blood 0.0.19 and may need changes for later versions. The interface can change between tags, so pin one. No outside party has audited this code or the cryptography under it.

Bug reports are welcome as issues. Include the Blood version and a small example. For a security problem, use "Report a vulnerability" on the Security tab instead.

MIT license, see [LICENSE](LICENSE).

Other libraries in this set:

- [blood-mcp](https://github.com/ericfode/blood-mcp): Model Context Protocol servers and clients
- [blood-oauth](https://github.com/ericfode/blood-oauth): OAuth 2.1 authorization server
- [blood-pgkit](https://github.com/ericfode/blood-pgkit): PostgreSQL sessions, transactions with a known outcome, and typed rows
- [blood-workers](https://github.com/ericfode/blood-workers): work in separate processes
- [blood-views](https://github.com/ericfode/blood-views): derived views that update only what changed
- [blood-spacemolt](https://github.com/ericfode/blood-spacemolt): typed client and fake server for the game SpaceMolt
