import { execFileSync, spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import { createServer } from "node:http"
import { createRequire } from "node:module"
import { join } from "node:path"
import { createInterface } from "node:readline"

const { chromium } = createRequire(import.meta.url)("playwright")
const ROOT = join(import.meta.dirname, "../..")
const PROGRAM = join(ROOT, ".blood/passkey_check")
execFileSync("blood", ["build", "passkey_check.main", "-o", PROGRAM], { cwd: ROOT, stdio: "inherit" })

const program = spawn(PROGRAM, { stdio: ["pipe", "pipe", "inherit"] })
const lines = createInterface({ input: program.stdout })[Symbol.asyncIterator]()
const ask = async (request) => {
  program.stdin.write(`${JSON.stringify(request)}\n`)
  return JSON.parse((await lines.next()).value)
}
const expect = (what, seen, wanted) => {
  if (JSON.stringify(seen) !== JSON.stringify(wanted)) throw new Error(`${what}: ${JSON.stringify(seen)}, expected ${JSON.stringify(wanted)}`)
  console.log(`ok: ${what}`)
}
const random = () => randomBytes(32).toString("base64url")

const server = createServer((_, res) => res.setHeader("content-type", "text/html").end("<title>check</title>"))
await new Promise((ready) => server.listen(8787, "localhost", ready))
const browser = await chromium.launch()
const page = await browser.newPage()
await page.goto("http://localhost:8787/")
const device = await page.context().newCDPSession(page)
await device.send("WebAuthn.enable")
const { authenticatorId } = await device.send("WebAuthn.addVirtualAuthenticator", {
  options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
})

const create = (options) => page.evaluate(async (o) => JSON.stringify((await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(o) })).toJSON()), options)
const get = (options) => page.evaluate(async (o) => JSON.stringify((await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o) })).toJSON()), options)

const user = Buffer.from("user-1").toString("base64url")
const made = await create(await ask({ op: "begin_registration", challenge: random(), user, verified: true, now_ms: 1000 }))
const registered = await ask({ op: "finish_registration", response: made, user, verified: true, now_ms: 2000 })
expect("a passkey made in Chromium is registered", registered.ok, true)
expect("the user was verified", registered.verified, true)
expect("a registration cannot be used twice", await ask({ op: "finish_registration", response: made, user, verified: true, now_ms: 2000 }), { ok: false, why: "Refused.WrongChallenge" })

const kept = (from) => ({ id: from.id, key: from.key, count: from.count, user, backup: from.backup.replace("Backup.", ""), verified: true })
const signIn = async (from, now) => {
  const response = await get(await ask({ op: "begin_sign_in", challenge: random(), verified: true, now_ms: now }))
  return { response, stored: kept(from) }
}
const first = await signIn(registered, 3000)
const signedIn = await ask({ op: "finish_sign_in", response: first.response, ...first.stored, now_ms: 4000 })
expect("a sign-in with that passkey is accepted", signedIn.ok, true)
expect("the counter moved", signedIn.count > registered.count, true)
expect("a sign-in cannot be used twice", await ask({ op: "finish_sign_in", response: first.response, ...first.stored, now_ms: 4000 }), { ok: false, why: "Refused.WrongChallenge" })

const late = await signIn(signedIn, 5000)
expect("a late sign-in is refused", await ask({ op: "finish_sign_in", response: late.response, ...late.stored, now_ms: 5000 + 60_001 }), { ok: false, why: "Refused.WrongChallenge" })

await device.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false })
const unverified = await signIn(signedIn, 70_000).then(() => "answered", () => "browser refused")
expect("the browser gives no answer without user verification", unverified, "browser refused")

program.stdin.end()
await browser.close()
server.close()
