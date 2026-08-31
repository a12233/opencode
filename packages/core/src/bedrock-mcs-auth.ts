import { AwsV4Signer } from "aws4fetch"
import { createHash, randomBytes } from "node:crypto"
import {
  chmod,
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises"
import { createConnection } from "node:net"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { Schema } from "effect"

const EXTENSION = "get-session-token-expiration@amazon.com"
const IDENTITY_PROVIDER = "midway-auth.amazon.com"
const TOKEN_LIFETIME_MS = 12 * 60 * 60 * 1000
const REFRESH_SKEW_MS = 2 * 60 * 1000
const MAX_AGENT_RESPONSE_BYTES = 1024 * 1024
const MAX_AGENT_IDENTITIES = 1024
const UNKNOWN_SESSION_EXPIRATION = Number.MAX_SAFE_INTEGER
const MCS_IDENTITY = "MidwayClientSuite SSH Key"

export const placeholder = "opencode-mcs-request-time"

const ExportedCredentials = Schema.Struct({
  AccessKeyId: Schema.String,
  SecretAccessKey: Schema.String,
  SessionToken: Schema.String,
  Expiration: Schema.String,
})

export interface Credentials {
  readonly accessKeyId: string
  readonly secretAccessKey: string
  readonly sessionToken: string
  readonly expiresAt: number
}

export interface Session {
  readonly expiresAt: number
  readonly username: string
}

export interface Minted {
  readonly token: string
  readonly expiresAt: number
}

export interface CommandResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

export interface Dependencies {
  readonly now: () => number
  readonly socketPath: () => string | undefined
  readonly discoverSockets: () => Promise<readonly string[]>
  readonly isSocket: (path: string) => Promise<boolean>
  readonly inspect: (path: string) => Promise<Session>
  readonly runAda: (profile: string, socketPath: string) => Promise<CommandResult>
  readonly runAdaCookie: (profile: string) => Promise<CommandResult>
  readonly mint: (input: {
    readonly credentials: Credentials
    readonly region: string
    readonly sessionExpiresAt: number
    readonly now: number
  }) => Promise<Minted>
  readonly cache: {
    readonly load: (profile: string, region: string) => Promise<Minted | undefined>
    readonly save: (profile: string, region: string, value: Minted) => Promise<void>
    readonly remove: (profile: string, region: string) => Promise<void>
  }
}

export interface Client {
  readonly token: (input: {
    readonly profile: string
    readonly region: string
    readonly force?: boolean
  }) => Promise<string>
}

export class AuthenticationError extends Error {
  override readonly name = "BedrockMCSAuthenticationError"
}

export function make(dependencies: Partial<Dependencies> = {}): Client {
  const deps: Dependencies = {
    now: dependencies.now ?? Date.now,
    socketPath: dependencies.socketPath ?? (() => process.env.SSH_AUTH_SOCK),
    discoverSockets: dependencies.discoverSockets ?? discoverSockets,
    isSocket: dependencies.isSocket ?? (async (path) => (await stat(path)).isSocket()),
    inspect: dependencies.inspect ?? inspect,
    runAda: dependencies.runAda ?? ((profile, socketPath) => runAda(profile, { socketPath })),
    runAdaCookie: dependencies.runAdaCookie ?? runAdaCookie,
    mint: dependencies.mint ?? mint,
    cache: dependencies.cache ?? diskCache(),
  }
  const cache = new Map<
    string,
    {
      value?: Minted
      inflight?: Promise<Minted>
      loaded?: Promise<void>
    }
  >()

  return {
    token: async (input) => {
      const key = `${input.profile}\0${input.region}`
      const entry = cache.get(key) ?? {}
      cache.set(key, entry)
      if (!entry.loaded) {
        entry.loaded = deps.cache.load(input.profile, input.region).then((value) => {
          if (value && value.expiresAt > deps.now()) entry.value = value
          if (value && value.expiresAt <= deps.now())
            void deps.cache.remove(input.profile, input.region).catch(() => undefined)
        })
      }
      await entry.loaded
      if (input.force) {
        entry.value = undefined
        await deps.cache.remove(input.profile, input.region).catch(() => undefined)
      }
      if (!input.force && entry.value && entry.value.expiresAt - REFRESH_SKEW_MS > deps.now()) return entry.value.token
      const fallback = !input.force && entry.value && entry.value.expiresAt > deps.now() ? entry.value : undefined
      if (!entry.inflight) {
        const pending = refresh(input.profile, input.region, deps)
          .then((value) => {
            entry.value = value
            void deps.cache.save(input.profile, input.region, value).catch(() => undefined)
            return value
          })
          .finally(() => {
            if (entry.inflight === pending) entry.inflight = undefined
          })
        entry.inflight = pending
      }
      try {
        return (await entry.inflight).token
      } catch (error) {
        if (fallback && fallback.expiresAt > deps.now()) return fallback.token
        throw error
      }
    },
  }
}

function diskCache() {
  const directory = join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "opencode", "bedrock-mcs")
  const file = (profile: string, region: string) =>
    join(directory, `${createHash("sha256").update(`${profile}\0${region}`).digest("hex")}.json`)
  return {
    load: async (profile: string, region: string) => {
      const path = file(profile, region)
      try {
        const info = await lstat(path)
        const uid = process.getuid?.()
        if (
          info.isSymbolicLink() ||
          !info.isFile() ||
          (uid !== undefined && info.uid !== uid) ||
          (info.mode & 0o077) !== 0
        )
          return undefined
        const value = JSON.parse(await readFile(path, "utf8")) as Partial<Minted>
        if (
          typeof value.token !== "string" ||
          !value.token.startsWith("bedrock-api-key-") ||
          typeof value.expiresAt !== "number" ||
          !Number.isSafeInteger(value.expiresAt)
        )
          return undefined
        return { token: value.token, expiresAt: value.expiresAt }
      } catch {
        return undefined
      }
    },
    save: async (profile: string, region: string, value: Minted) => {
      await ensureCacheDirectory(directory)
      const path = file(profile, region)
      const temporary = `${path}.tmp-${process.pid}-${randomBytes(8).toString("hex")}`
      try {
        await writeFile(temporary, `${JSON.stringify(value)}\n`, { flag: "wx", mode: 0o600 })
        await chmod(temporary, 0o600)
        await rename(temporary, path)
      } finally {
        await rm(temporary, { force: true })
      }
    },
    remove: async (profile: string, region: string) => {
      await rm(file(profile, region), { force: true })
    },
  } satisfies Dependencies["cache"]
}

async function ensureCacheDirectory(directory: string) {
  await mkdir(directory, { recursive: true, mode: 0o700 })
  const info = await lstat(directory)
  const uid = process.getuid?.()
  if (info.isSymbolicLink() || !info.isDirectory() || (uid !== undefined && info.uid !== uid))
    throw new AuthenticationError(`Refusing unsafe Bedrock token cache directory: ${directory}`)
  await chmod(directory, 0o700)
}

async function refresh(profile: string, region: string, deps: Dependencies) {
  const now = deps.now()
  let auth: {
    readonly credentials: Credentials
    readonly sessionExpiresAt: number
  }
  try {
    auth = await exchangeMCS(profile, deps, now)
  } catch (mcsError) {
    auth = await exchangeCookie(profile, deps, now, mcsError)
  }
  return deps.mint({
    credentials: auth.credentials,
    region,
    sessionExpiresAt: auth.sessionExpiresAt,
    now,
  })
}

async function exchangeMCS(profile: string, deps: Dependencies, now: number) {
  const configured = deps.socketPath()
  const discovered = await deps.discoverSockets().catch(() => [])
  const paths = [...new Set([configured, ...discovered].filter((path): path is string => Boolean(path)))]
  if (paths.length === 0)
    throw new AuthenticationError(
      "Bedrock MCS authentication requires a forwarded SSH agent. Reconnect with `wssh fwd` and try again.",
    )

  const failures: string[] = []
  for (const path of paths) {
    try {
      return await exchangeMCSAtPath(profile, path, deps, now)
    } catch (error) {
      failures.push(`${path}: ${message(error)}`)
    }
  }
  throw new AuthenticationError(
    `Bedrock MCS authentication could not use any available forwarded SSH agent: ${failures.join("; ")}`,
  )
}

async function exchangeMCSAtPath(profile: string, path: string, deps: Dependencies, now: number) {
  const socket = await deps.isSocket(path).catch(() => false)
  if (!socket) throw new AuthenticationError("it is missing or is not a Unix socket")

  const session = await deps.inspect(path).catch((error) => {
    if (error instanceof AuthenticationError) throw error
    throw new AuthenticationError(`could not validate the forwarded session: ${message(error)}`)
  })
  if (session.expiresAt <= now)
    throw new AuthenticationError(
      "the forwarded MCS session has expired; refresh MCS on the local machine, then reconnect with `wssh fwd`",
    )

  const result = await deps.runAda(profile, path).catch((error) => {
    throw new AuthenticationError(`Bedrock MCS credential exchange failed to start: ${message(error)}`)
  })
  if (/falling back to (the )?local keys process/i.test(result.stderr))
    throw new AuthenticationError(
      "Bedrock MCS credential exchange lost session forwarding and refused the remote authentication fallback. Reconnect with `wssh fwd`.",
    )
  if (result.code !== 0)
    throw new AuthenticationError(
      `Bedrock MCS credential exchange failed for ADA profile ${profile}: ${commandError(result.stderr)}`,
    )
  if (!/authorizing with session forwarding/i.test(result.stderr))
    throw new AuthenticationError(
      "ADA did not confirm MCS session forwarding, so Bedrock authentication refused credentials that may have come from remote authentication state.",
    )

  const credentials = await decodeCredentials(result.stdout, now)
  return { credentials, sessionExpiresAt: session.expiresAt }
}

async function exchangeCookie(profile: string, deps: Dependencies, now: number, mcsError: unknown) {
  const result = await deps.runAdaCookie(profile).catch((error) => {
    throw cookieFallbackError(mcsError, `could not start ADA: ${message(error)}`)
  })
  if (result.code !== 0) throw cookieFallbackError(mcsError, commandError(result.stderr))
  const credentials = await decodeCredentials(result.stdout, now).catch((error) => {
    throw cookieFallbackError(mcsError, message(error))
  })
  return {
    credentials,
    sessionExpiresAt: credentials.expiresAt,
  }
}

async function decodeCredentials(output: string, now: number): Promise<Credentials> {
  const value = await Schema.decodeUnknownPromise(Schema.fromJsonString(ExportedCredentials))(output).catch((error) => {
    throw new AuthenticationError(`ADA returned malformed AWS credentials: ${message(error)}`)
  })
  const expiresAt = Date.parse(value.Expiration)
  if (!Number.isFinite(expiresAt))
    throw new AuthenticationError("ADA returned AWS credentials with an invalid expiration time.")
  if (expiresAt <= now) throw new AuthenticationError("ADA returned expired AWS credentials.")
  if (!value.AccessKeyId || !value.SecretAccessKey || !value.SessionToken)
    throw new AuthenticationError("ADA returned incomplete AWS credentials.")
  return {
    accessKeyId: value.AccessKeyId,
    secretAccessKey: value.SecretAccessKey,
    sessionToken: value.SessionToken,
    expiresAt,
  }
}

export async function runAda(
  profile: string,
  options: {
    readonly executable?: string
    readonly env?: NodeJS.ProcessEnv
    readonly socketPath?: string
  } = {},
): Promise<CommandResult> {
  const inherited = options.env ?? process.env
  const home = inherited.HOME ?? homedir()
  const isolated = await mkdtemp(join(tmpdir(), "opencode-bedrock-mcs-"))
  try {
    const sourceConfig = inherited.AWS_CONFIG_FILE ?? join(home, ".aws", "config")
    const isolatedConfig = join(isolated, ".aws", "config")
    const sourceProfiles = join(inherited.XDG_CONFIG_HOME ?? join(home, ".config"), "ada", "profile.json")
    const isolatedConfigHome = join(isolated, ".config")
    const isolatedProfiles = join(isolatedConfigHome, "ada", "profile.json")
    await Promise.all([mkdir(join(isolated, ".aws")), mkdir(join(isolatedConfigHome, "ada"), { recursive: true })])
    if (await Bun.file(sourceConfig).exists()) await copyFile(sourceConfig, isolatedConfig)
    if (await Bun.file(sourceProfiles).exists()) await copyFile(sourceProfiles, isolatedProfiles)
    const child = Bun.spawn(
      [options.executable ?? "ada", "credentials", "print", "--profile", profile, "--format", "json"],
      {
        // ADA loads a Midway cookie jar eagerly. Isolating HOME prevents both the
        // remote cookie and ADA's cached credentials from entering this flow.
        env: {
          ...inherited,
          HOME: isolated,
          XDG_CONFIG_HOME: isolatedConfigHome,
          AWS_CONFIG_FILE: isolatedConfig,
          BUILDER_TOOLBOX_HOME: inherited.BUILDER_TOOLBOX_HOME ?? join(home, ".toolbox"),
          MCS_DEBUG: "1",
          ...(options.socketPath ? { SSH_AUTH_SOCK: options.socketPath } : {}),
        },
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      },
    )
    const [stdout, stderr, code] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ])
    return { code, stdout, stderr }
  } finally {
    await rm(isolated, { recursive: true, force: true })
  }
}

export async function discoverSockets(root = tmpdir()): Promise<readonly string[]> {
  const uid = process.getuid?.()
  const directories = await readdir(root, { withFileTypes: true })
  const candidates: { readonly path: string; readonly modified: number }[] = []
  await Promise.all(
    directories
      .filter((entry) => entry.isDirectory() && entry.name.startsWith("ssh-"))
      .map(async (entry) => {
        const directory = join(root, entry.name)
        const directoryInfo = await lstat(directory).catch(() => undefined)
        if (
          !directoryInfo ||
          directoryInfo.isSymbolicLink() ||
          !directoryInfo.isDirectory() ||
          (uid !== undefined && directoryInfo.uid !== uid) ||
          (directoryInfo.mode & 0o077) !== 0
        )
          return
        const sockets = await readdir(directory, { withFileTypes: true }).catch(() => [])
        await Promise.all(
          sockets
            .filter((socket) => socket.name.startsWith("agent."))
            .map(async (socket) => {
              const path = join(directory, socket.name)
              const info = await lstat(path).catch(() => undefined)
              if (!info || info.isSymbolicLink() || !info.isSocket() || (uid !== undefined && info.uid !== uid)) return
              candidates.push({ path, modified: info.mtimeMs })
            }),
        )
      }),
  )
  return candidates.sort((left, right) => right.modified - left.modified).map((candidate) => candidate.path)
}

export async function runAdaCookie(
  profile: string,
  options: {
    readonly executable?: string
    readonly env?: NodeJS.ProcessEnv
  } = {},
): Promise<CommandResult> {
  const inherited = options.env ?? process.env
  const home = inherited.HOME ?? homedir()
  const cookie = join(home, ".midway", "cookie")
  const info = await lstat(cookie).catch(() => undefined)
  const uid = process.getuid?.()
  if (
    !info ||
    info.isSymbolicLink() ||
    !info.isFile() ||
    (uid !== undefined && info.uid !== uid) ||
    (info.mode & 0o077) !== 0
  )
    throw new AuthenticationError(`Legacy Midway cookie fallback requires a private, user-owned cookie at ${cookie}.`)

  const env: NodeJS.ProcessEnv = {
    ...inherited,
    HOME: home,
    BUILDER_TOOLBOX_HOME: inherited.BUILDER_TOOLBOX_HOME ?? join(home, ".toolbox"),
    MCS_DEBUG: "1",
  }
  delete env.SSH_AUTH_SOCK
  const child = Bun.spawn(
    [options.executable ?? "ada", "credentials", "print", "--profile", profile, "--format", "json"],
    {
      env,
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    },
  )
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ])
  return { code, stdout, stderr }
}

export async function mint(input: {
  readonly credentials: Credentials
  readonly region: string
  readonly sessionExpiresAt: number
  readonly now: number
}): Promise<Minted> {
  const url = new URL("https://bedrock.amazonaws.com/")
  url.searchParams.set("Action", "CallWithBearerToken")
  url.searchParams.set("X-Amz-Expires", String(TOKEN_LIFETIME_MS / 1000))
  const signed = await new AwsV4Signer({
    method: "POST",
    url: url.toString(),
    headers: { host: url.hostname },
    accessKeyId: input.credentials.accessKeyId,
    secretAccessKey: input.credentials.secretAccessKey,
    sessionToken: input.credentials.sessionToken,
    service: "bedrock",
    region: input.region,
    datetime: new Date(input.now).toISOString().replace(/[:-]|\.\d{3}/g, ""),
    signQuery: true,
  }).sign()
  const encoded = `${signed.url.toString().replace("https://", "")}&Version=1`
  return {
    token: `bedrock-api-key-${Buffer.from(encoded).toString("base64")}`,
    expiresAt: Math.min(input.now + TOKEN_LIFETIME_MS, input.credentials.expiresAt, input.sessionExpiresAt),
  }
}

export async function inspect(path: string): Promise<Session> {
  const body = Buffer.concat([Buffer.from([27]), sshString(EXTENSION), sshString(IDENTITY_PROVIDER)])
  const packet = Buffer.alloc(4 + body.length)
  packet.writeUInt32BE(body.length)
  body.copy(packet, 4)
  const response = await exchange(path, packet)
  if (response[0] === 5 || response[0] === 28) return inspectLegacyAgent(path)
  if (response[0] !== 6)
    throw new AuthenticationError(
      `The forwarded MCS agent rejected session validation (code ${response[0] ?? "empty"}).`,
    )

  const cursor = { offset: 1 }
  const extension = readString(response, cursor).toString()
  if (extension !== EXTENSION)
    throw new AuthenticationError(`The forwarded SSH agent returned an unexpected extension response: ${extension}.`)
  const expired = readByte(response, cursor) === 1
  const expiration = readInt64(response, cursor)
  const username = readString(response, cursor).toString()
  const detail = cursor.offset < response.length ? readString(response, cursor).toString() : ""
  if (detail) throw new AuthenticationError(`The forwarded MCS agent could not validate the session: ${detail}`)
  const expiresAt = expiration < 1_000_000_000_000 ? expiration * 1000 : expiration
  if (expired) return { expiresAt: 0, username }
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= 0)
    throw new AuthenticationError("The forwarded MCS agent returned an invalid session expiration time.")
  return { expiresAt, username }
}

async function inspectLegacyAgent(path: string): Promise<Session> {
  const packet = Buffer.alloc(5)
  packet.writeUInt32BE(1)
  packet[4] = 11
  const response = await exchange(path, packet)
  if (response[0] !== 12)
    throw new AuthenticationError(
      "SSH_AUTH_SOCK is not an MCS forwarded agent. Reconnect with `wssh fwd` instead of a standard SSH agent.",
    )

  const cursor = { offset: 1 }
  const count = readUint32(response, cursor)
  if (count > MAX_AGENT_IDENTITIES)
    throw new AuthenticationError("The forwarded SSH agent returned too many identities.")
  for (let index = 0; index < count; index++) {
    readString(response, cursor)
    const comment = readString(response, cursor).toString()
    if (comment.includes(MCS_IDENTITY))
      return {
        // Older MCS agents authorize forwarded requests but do not expose the
        // session-expiration extension. ADA confirmation remains mandatory,
        // and the AWS credential expiration caps the minted Bedrock token.
        expiresAt: UNKNOWN_SESSION_EXPIRATION,
        username: "",
      }
  }
  throw new AuthenticationError(
    "SSH_AUTH_SOCK is not an MCS forwarded agent. Reconnect with `wssh fwd` instead of a standard SSH agent.",
  )
}

function exchange(path: string, request: Buffer) {
  return new Promise<Buffer>((resolve, reject) => {
    const socket = createConnection(path)
    const chunks: Buffer[] = []
    let expected: number | undefined
    let received = 0
    let settled = false
    const timeout = setTimeout(() => socket.destroy(new Error("timed out after 3 seconds")), 3000)
    const done = (result: Buffer | Error) => {
      if (settled) return
      settled = true
      clearTimeout(timeout)
      socket.destroy()
      if (result instanceof Error) reject(result)
      else resolve(result)
    }
    socket.once("connect", () => socket.write(request))
    socket.on("data", (chunk) => {
      chunks.push(chunk)
      received += chunk.length
      const data = Buffer.concat(chunks, received)
      if (expected === undefined && data.length >= 4) {
        expected = data.readUInt32BE(0)
        if (expected > MAX_AGENT_RESPONSE_BYTES) {
          done(new Error(`response exceeds ${MAX_AGENT_RESPONSE_BYTES} bytes`))
          return
        }
      }
      if (expected !== undefined && data.length >= expected + 4) done(data.subarray(4, expected + 4))
    })
    socket.once("error", done)
    socket.once("end", () => done(new Error("agent closed the connection before returning a complete response")))
  })
}

function sshString(value: string | Buffer) {
  const content = typeof value === "string" ? Buffer.from(value) : value
  const result = Buffer.alloc(4 + content.length)
  result.writeUInt32BE(content.length)
  content.copy(result, 4)
  return result
}

function readString(value: Buffer, cursor: { offset: number }) {
  if (cursor.offset + 4 > value.length)
    throw new AuthenticationError("The forwarded MCS agent returned a truncated response.")
  const length = value.readUInt32BE(cursor.offset)
  cursor.offset += 4
  if (length > MAX_AGENT_RESPONSE_BYTES || cursor.offset + length > value.length)
    throw new AuthenticationError("The forwarded MCS agent returned an invalid response.")
  const result = value.subarray(cursor.offset, cursor.offset + length)
  cursor.offset += length
  return result
}

function readByte(value: Buffer, cursor: { offset: number }) {
  if (cursor.offset >= value.length)
    throw new AuthenticationError("The forwarded MCS agent returned a truncated response.")
  return value[cursor.offset++]!
}

function readUint32(value: Buffer, cursor: { offset: number }) {
  if (cursor.offset + 4 > value.length)
    throw new AuthenticationError("The forwarded MCS agent returned a truncated response.")
  const result = value.readUInt32BE(cursor.offset)
  cursor.offset += 4
  return result
}

function readInt64(value: Buffer, cursor: { offset: number }) {
  if (cursor.offset + 8 > value.length)
    throw new AuthenticationError("The forwarded MCS agent returned a truncated response.")
  const result = Number(value.readBigInt64BE(cursor.offset))
  cursor.offset += 8
  return result
}

function commandError(value: string) {
  const text = value.trim().replace(/\s+/g, " ")
  return text ? text.slice(0, 1000) : "ADA exited without an error message"
}

function cookieFallbackError(mcsError: unknown, detail: string) {
  return new AuthenticationError(`${message(mcsError)} Legacy Midway cookie fallback also failed: ${detail}`)
}

function message(value: unknown) {
  return value instanceof Error ? value.message : String(value)
}

export * as BedrockMCSAuth from "./bedrock-mcs-auth"
