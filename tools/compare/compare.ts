import { createHash, createPublicKey, generateKeyPairSync, type KeyObject, sign, verify } from "node:crypto"
import { verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server"
import { ask, buildChecker, type Verdict } from "./checker.ts"

const ORIGIN = "http://localhost:8787"
const SITE = "localhost"
const ROUNDS = Number(process.argv[2] ?? 600)

let state = Number(process.argv[3] ?? 20261222)
const pick = (below: number): number => {
  state = (Math.imul(state, 1664525) + 1013904223) >>> 0
  return Math.floor((state / 2 ** 32) * below)
}
const chance = (oneIn: number): boolean => pick(oneIn) === 0
const some = <T>(xs: readonly T[]): T => xs[pick(xs.length)] as T
const bytes = (n: number): Buffer => Buffer.from(Array.from({ length: n }, () => pick(256)))
const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64url")
const sha256 = (b: Uint8Array | string): Buffer => createHash("sha256").update(b).digest()

const head = (major: number, n: number): Buffer =>
  n < 24 ? Buffer.from([(major << 5) | n]) : n < 256 ? Buffer.from([(major << 5) | 24, n]) : Buffer.from([(major << 5) | 25, n >> 8, n & 255])
type Cbor = number | string | Uint8Array | ReadonlyMap<number | string, Cbor>
const cbor = (v: Cbor): Buffer => {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v)
  if (typeof v === "string") return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)])
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), v])
  return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])])
}

type Key = { readonly alg: number; readonly secret: KeyObject; readonly cose: Buffer; readonly spki: string }
const keyOf = (alg: number): Key => {
  const pair =
    alg === -7 ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : alg === -8 ? generateKeyPairSync("ed25519") : generateKeyPairSync("rsa", { modulusLength: 2048 })
  const jwk = pair.publicKey.export({ format: "jwk" })
  const part = (name: "x" | "y" | "n" | "e"): Buffer => Buffer.from(jwk[name] as string, "base64url")
  const fields: [number, Cbor][] =
    alg === -7 ? [[1, 2], [3, -7], [-1, 1], [-2, part("x")], [-3, part("y")]] : alg === -8 ? [[1, 1], [3, -8], [-1, 6], [-2, part("x")]] : [[1, 3], [3, -257], [-1, part("n")], [-2, part("e")]]
  return { alg, secret: pair.privateKey, cose: cbor(new Map(fields)), spki: b64(pair.publicKey.export({ format: "der", type: "spki" })) }
}
const signed = (key: Key, message: Buffer): Buffer => sign(key.alg === -8 ? null : "sha256", message, key.secret)

const clientData = (kind: string, challenge: Buffer): Buffer => {
  const fields: [string, unknown][] = [
    ["type", chance(15) ? some(["webauthn.get", "webauthn.create", "", "payment.get"]) : kind],
    ["challenge", chance(15) ? b64(bytes(32)) : b64(challenge)],
    ["origin", chance(15) ? some(["https://localhost:8787", "http://localhost", "http://evil.localhost:8787", ""]) : ORIGIN],
  ]
  if (chance(3)) fields.push(["crossOrigin", chance(4)])
  if (chance(25)) fields.push(["topOrigin", "https://a.example"])
  if (chance(4)) fields.push(["other_keys_can_be_added_here", { a: [1, "x"] }])
  const text = `{${fields.map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`).join(",")}${chance(25) ? `,"origin":${JSON.stringify(ORIGIN)}` : ""}}`
  return Buffer.from(chance(30) ? text.slice(0, -1) : text)
}
const flagsOf = (): number => {
  const backup = some([0, 0, 8, 24, 24, chance(5) ? 16 : 0])
  return (chance(15) ? 0 : 1) | (chance(4) ? 0 : 4) | backup
}
const authenticatorData = (count: number, attested: Buffer | null): Buffer => {
  const extension = chance(6)
  const flags = Buffer.from([flagsOf() | (attested ? 0x40 : 0) | (extension ? 0x80 : 0)])
  const counter = Buffer.alloc(4)
  counter.writeUInt32BE(count)
  const tail = chance(25) ? bytes(1 + pick(3)) : Buffer.alloc(0)
  return Buffer.concat([sha256(chance(15) ? "example.org" : SITE), flags, counter, attested ?? Buffer.alloc(0), extension ? cbor(new Map([["credProtect", 2]])) : Buffer.alloc(0), tail])
}
const flip = (b: Buffer): Buffer => {
  const out = Buffer.from(b)
  if (out.length > 0) out[pick(out.length)]! ^= 1 << pick(8)
  return out
}

const backupOf = (flags: number): string => ((flags & 8) === 0 ? "Backup.DeviceBound" : (flags & 16) === 0 ? "Backup.Eligible" : "Backup.BackedUp")

type Case = { readonly request: Record<string, unknown>; readonly reference: () => Promise<Verdict>; readonly allowed: (mine: Verdict, theirs: Verdict) => string | null }

const quietly = async (work: () => Promise<Verdict>): Promise<Verdict> => {
  try {
    return await work()
  } catch (cause) {
    return { ok: false, why: cause instanceof Error ? cause.message : String(cause) }
  }
}

const opensslRefuses = (key: Key, message: Buffer, signature: Buffer): boolean => !verify(key.alg === -8 ? null : "sha256", message, createPublicKey(key.secret), signature)

const strictClient = (mine: Verdict, client: Buffer): string | null => {
  const text = client.toString()
  if (mine.why === "Refused.Embedded" && /"crossOrigin":true|"topOrigin"/.test(text)) return "stricter: answers from embedded pages are refused"
  if (mine.why === "Refused.Malformed { part: Part.ClientData }" && text.split('"origin":').length > 2) return "stricter: a repeated field in the client data is refused"
  return null
}

const registration = (key: Key): Case => {
  const id = bytes(some([16, 32, 64, 300]))
  const challenge = bytes(32)
  const client = clientData("webauthn.create", challenge)
  const size = Buffer.from([id.length >> 8, id.length & 255])
  const damagedKey = chance(20)
  const cose = damagedKey ? flip(key.cose) : key.cose
  const data = authenticatorData(pick(3), Buffer.concat([Buffer.alloc(16), size, id, cose]))
  const self = chance(3)
  const signature = signed(key, Buffer.concat([data, sha256(client)]))
  const sentSignature = chance(8) ? flip(signature) : signature
  const statement: Cbor = self ? new Map<string, Cbor>([["alg", chance(12) ? -7 : key.alg], ["sig", sentSignature]]) : new Map()
  const whole = cbor(new Map<string, Cbor>([["fmt", self ? "packed" : "none"], ["attStmt", statement], ["authData", data]]))
  const damagedWhole = chance(20)
  const claimed = b64(chance(20) ? bytes(16) : id)
  const response = {
    id: claimed,
    rawId: claimed,
    type: "public-key" as const,
    clientExtensionResults: {},
    response: { clientDataJSON: b64(client), attestationObject: b64(damagedWhole ? flip(whole) : whole) },
  }
  const verified = chance(2)
  return {
    request: { op: "check_registration", verified, response: JSON.stringify(response), challenge: b64(challenge), user: b64(Buffer.from("user")) },
    reference: () =>
      quietly(async () => {
        const r = await verifyRegistrationResponse({ response, expectedChallenge: b64(challenge), expectedOrigin: ORIGIN, expectedRPID: SITE, requireUserVerification: verified, supportedAlgorithmIDs: [-7, -8, -257] })
        if (!r.verified) return { ok: false, why: "not verified" }
        const info = r.registrationInfo
        return { ok: true, id: info.credential.id, key: b64(info.credential.publicKey), count: info.credential.counter, verified: info.userVerified }
      }),
    allowed: (mine, theirs) => {
      if (mine.ok) {
        return mine.attestation === "Attestation.Unverified" && (theirs.why ?? "").startsWith("Unsupported Attestation Format") ? "laxer: an unknown attestation format is accepted and reported as Unverified" : null
      }
      if (mine.why === "Refused.WrongCredential" && theirs.id !== claimed) return "stricter: the answer's id must be the id in the signed data"
      if ((damagedKey || damagedWhole) && /UnsupportedKey|Part.PublicKey|Part.AuthenticatorData/.test(mine.why ?? "")) return "stricter: a damaged public key is refused at registration"
      if (damagedWhole && mine.why === "Refused.Malformed { part: Part.Attestation }") return "stricter: a damaged attestation statement is refused"
      if (self && mine.why === "Refused.BadSignature" && opensslRefuses(key, Buffer.concat([data, sha256(client)]), sentSignature)) return "stricter: a signature that OpenSSL refuses too"
      return strictClient(mine, client)
    },
  }
}

const assertion = (key: Key): Case => {
  const id = bytes(16)
  const challenge = bytes(32)
  const stored = some([0, 0, 5])
  const client = clientData("webauthn.get", challenge)
  const data = authenticatorData(some([0, 0, 5, 6, 7]), null)
  const signature = signed(key, Buffer.concat([data, sha256(client)]))
  const damaged = pick(12)
  const user = chance(12) ? "other" : "user"
  const sentSignature = damaged === 2 ? flip(signature) : signature
  const response = {
    id: b64(id),
    rawId: b64(id),
    type: "public-key" as const,
    clientExtensionResults: {},
    response: {
      clientDataJSON: b64(damaged === 0 ? flip(client) : client),
      authenticatorData: b64(damaged === 1 ? flip(data) : data),
      signature: b64(sentSignature),
      userHandle: b64(Buffer.from(user)),
    },
  }
  const verified = chance(2)
  const backup = chance(3) ? some(["DeviceBound", "Eligible"]) : "Unknown"
  return {
    request: { op: "check_sign_in", verified, response: JSON.stringify(response), challenge: b64(challenge), id: b64(id), key: b64(key.cose), count: stored, user: b64(Buffer.from("user")), backup },
    reference: () =>
      quietly(async () => {
        const r = await verifyAuthenticationResponse({
          response,
          expectedChallenge: b64(challenge),
          expectedOrigin: ORIGIN,
          expectedRPID: SITE,
          requireUserVerification: verified,
          credential: { id: b64(id), publicKey: new Uint8Array(key.cose), counter: stored },
        })
        if (!r.verified) return { ok: false, why: "not verified" }
        return { ok: true, id: r.authenticationInfo.credentialID, key: b64(key.cose), spki: key.spki, count: r.authenticationInfo.newCounter, verified: r.authenticationInfo.userVerified, backup: backupOf(data[32] as number) }
      }),
    allowed: (mine) => {
      if (mine.ok) return null
      const eligible = ((data[32] as number) & 8) !== 0
      if (mine.why === "Refused.BackupChanged" && backup !== "Unknown" && eligible !== (backup === "Eligible")) return "stricter: a key that changes whether it may be backed up is refused"
      if (mine.why === "Refused.WrongUser" && user !== "user") return "stricter: a user handle of somebody else is refused"
      if (mine.why === "Refused.BadSignature" && opensslRefuses(key, Buffer.concat([data, sha256(client)]), sentSignature)) return "stricter: a signature that OpenSSL refuses too"
      return strictClient(mine, client)
    },
  }
}

const keys = [-7, -8, -257].flatMap((alg) => [keyOf(alg), keyOf(alg)])
const cases = Array.from({ length: ROUNDS }, () => keys.flatMap((key) => [registration(key), assertion(key)])).flat()
const checker = await buildChecker()
const answers = await ask(checker, cases.map((c) => c.request))

const differences = new Map<string, number>()
const reasons = new Map<string, number>()
let accepted = 0
let wrong = 0
for (const [at, c] of cases.entries()) {
  const mine = JSON.parse(answers[at] as string) as Verdict
  const theirs = await c.reference()
  if (mine.ok) accepted += 1
  else reasons.set(mine.why ?? "", (reasons.get(mine.why ?? "") ?? 0) + 1)
  const same = mine.ok === theirs.ok && (!mine.ok || (["id", "key", "spki", "count", "verified", "backup"] as const).every((f) => theirs[f] === undefined || mine[f] === theirs[f]))
  if (same) continue
  const known = mine.ok === theirs.ok ? null : c.allowed(mine, theirs)
  if (known !== null) {
    differences.set(known, (differences.get(known) ?? 0) + 1)
    continue
  }
  wrong += 1
  if (wrong <= 5) console.error("unexplained difference", { request: c.request, mine, theirs })
}
console.log(`${cases.length} generated answers, ${accepted} accepted by both`)
for (const [why, n] of [...reasons].sort((a, b) => b[1] - a[1])) console.log(`  refused ${n}: ${why}`)
for (const [why, n] of differences) console.log(`  ${n} ${why}`)
if (wrong > 0) {
  console.error(`${wrong} unexplained differences`)
  process.exit(1)
}
