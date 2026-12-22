import { join } from "node:path"

export type Verdict = {
  readonly ok: boolean
  readonly why?: string
  readonly id?: string
  readonly key?: string
  readonly spki?: string
  readonly count?: number
  readonly backup?: string
  readonly verified?: boolean
  readonly attestation?: string
}

const ROOT = join(import.meta.dir, "../..")

export const buildChecker = async (): Promise<string> => {
  const out = join(ROOT, ".blood/passkey_check")
  const build = Bun.spawn(["blood", "build", "passkey_check.main", "-o", out], { cwd: ROOT, stdout: "inherit", stderr: "inherit" })
  if ((await build.exited) !== 0) throw new Error("passkey_check did not build")
  return out
}

export const ask = async (checker: string, requests: readonly object[]): Promise<string[]> => {
  const input = requests.map((r) => `${JSON.stringify(r)}\n`).join("")
  const run = Bun.spawn([checker], { stdin: new Blob([input]), stdout: "pipe", stderr: "inherit" })
  const lines = (await new Response(run.stdout).text()).trimEnd().split("\n")
  if ((await run.exited) !== 0 || lines.length !== requests.length) throw new Error("passkey_check stopped early")
  return lines
}
