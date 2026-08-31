import { BedrockMCSAuth } from "@opencode-ai/core/bedrock-mcs-auth"
import { afterEach, describe, expect, test } from "bun:test"
import { chmod, mkdir, mkdtemp, rm } from "node:fs/promises"
import { createServer, type Server } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"

const now = Date.parse("2026-08-20T12:00:00.000Z")
const socket = "/tmp/opencode-bedrock-mcs-test.sock"
const credentials = (expiresAt = now + 60 * 60 * 1000) =>
  JSON.stringify({
    Version: 1,
    AccessKeyId: "ASIATEST",
    SecretAccessKey: "secret",
    SessionToken: "session",
    Expiration: new Date(expiresAt).toISOString(),
  })

const defaults = {
  now: () => now,
  socketPath: () => socket,
  discoverSockets: async () => [],
  isSocket: async () => true,
  inspect: async () => ({ expiresAt: now + 2 * 60 * 60 * 1000, username: "tester" }),
  runAda: async () => ({ code: 0, stdout: credentials(), stderr: "Authorizing with session forwarding" }),
  runAdaCookie: async () => ({ code: 1, stdout: "", stderr: "cookie unavailable" }),
  cache: {
    load: async () => undefined,
    save: async () => undefined,
    remove: async () => undefined,
  },
}

const temporary: string[] = []
const servers: Server[] = []

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.close(() => resolve())
        }),
    ),
  )
  await Promise.all(temporary.splice(0).map((path) => rm(path, { recursive: true, force: true })))
})

describe("BedrockMCSAuth", () => {
  test("returns a clear error when SSH agent forwarding is unavailable", async () => {
    const client = BedrockMCSAuth.make({
      socketPath: () => undefined,
      discoverSockets: async () => [],
      runAdaCookie: defaults.runAdaCookie,
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow("wssh fwd")
  })

  test("rejects an SSH_AUTH_SOCK path that is not a Unix socket", async () => {
    const directory = await mkdtemp(join(tmpdir(), "bedrock-mcs-"))
    temporary.push(directory)
    const path = join(directory, "agent")
    await Bun.write(path, "")
    const client = BedrockMCSAuth.make({
      socketPath: () => path,
      discoverSockets: async () => [],
      runAdaCookie: defaults.runAdaCookie,
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow("not a Unix socket")
  })

  test("rejects an ordinary SSH agent without the MCS extension", async () => {
    const path = await agent((request) =>
      request[4] === 27
        ? Buffer.from([5])
        : Buffer.concat([Buffer.from([12]), uint32(1), sshString("key"), sshString("ordinary key")]),
    )
    await expect(BedrockMCSAuth.inspect(path)).rejects.toThrow("not an MCS forwarded agent")
  })

  test("accepts an older MCS agent when ADA confirms session forwarding", async () => {
    const path = await agent((request) =>
      request[4] === 27
        ? Buffer.from([5])
        : Buffer.concat([
            Buffer.from([12]),
            uint32(1),
            sshString("key"),
            sshString("MidwayClientSuite SSH Key (ECDSA-CERT)"),
          ]),
    )
    const session = await BedrockMCSAuth.inspect(path)
    expect(session.expiresAt).toBe(Number.MAX_SAFE_INTEGER)

    const client = BedrockMCSAuth.make({
      ...defaults,
      inspect: async () => session,
      mint: async (input) => ({
        token: "token",
        expiresAt: Math.min(input.credentials.expiresAt, input.sessionExpiresAt),
      }),
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).resolves.toBe("token")
  })

  test("reads expiration and username from the MCS agent extension", async () => {
    const expiresAt = Math.floor((now + 60 * 60 * 1000) / 1000)
    const expiration = Buffer.alloc(8)
    expiration.writeBigInt64BE(BigInt(expiresAt))
    const path = await agent(
      Buffer.concat([
        Buffer.from([6]),
        sshString("get-session-token-expiration@amazon.com"),
        Buffer.from([0]),
        expiration,
        sshString("tester"),
        sshString(""),
      ]),
    )
    await expect(BedrockMCSAuth.inspect(path)).resolves.toEqual({
      expiresAt: expiresAt * 1000,
      username: "tester",
    })
  })

  test("recovers from a stale configured socket by discovering a forwarded MCS agent", async () => {
    const discovered = "/tmp/ssh-current/agent.123"
    let adaSocket: string | undefined
    const client = BedrockMCSAuth.make({
      ...defaults,
      socketPath: () => "/tmp/ssh-stale/agent.456",
      discoverSockets: async () => [discovered],
      isSocket: async (path) => path === discovered,
      inspect: async (path) => {
        expect(path).toBe(discovered)
        return { expiresAt: now + 60 * 60 * 1000, username: "tester" }
      },
      runAda: async (_profile, path) => {
        adaSocket = path
        return { code: 0, stdout: credentials(), stderr: "Authorizing with session forwarding" }
      },
      mint: async (input) => ({
        token: "bedrock-api-key-discovered",
        expiresAt: input.credentials.expiresAt,
      }),
    })

    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).resolves.toBe("bedrock-api-key-discovered")
    expect(adaSocket).toBe(discovered)
  })

  test("rejects an expired forwarded MCS session before calling ADA", async () => {
    let calls = 0
    const client = BedrockMCSAuth.make({
      ...defaults,
      inspect: async () => ({ expiresAt: now - 1, username: "tester" }),
      runAda: async () => {
        calls++
        return { code: 0, stdout: credentials(), stderr: "Authorizing with session forwarding" }
      },
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow(
      "forwarded MCS session has expired",
    )
    expect(calls).toBe(0)
  })

  test("rejects malformed and expired ADA credential responses", async () => {
    const malformed = BedrockMCSAuth.make({
      ...defaults,
      runAda: async () => ({ code: 0, stdout: "not-json", stderr: "Authorizing with session forwarding" }),
    })
    await expect(malformed.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow(
      "malformed AWS credentials",
    )

    const expired = BedrockMCSAuth.make({
      ...defaults,
      runAda: async () => ({
        code: 0,
        stdout: credentials(now - 1),
        stderr: "Authorizing with session forwarding",
      }),
    })
    await expect(expired.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow("expired AWS credentials")
  })

  test("refuses ADA credentials obtained after local Keys Process fallback", async () => {
    const client = BedrockMCSAuth.make({
      ...defaults,
      runAda: async () => ({
        code: 0,
        stdout: credentials(),
        stderr: "Forwarding failed. Falling back to local keys process.",
      }),
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow(
      "refused the remote authentication fallback",
    )
  })

  test("refuses ADA credentials when forwarding was not confirmed", async () => {
    const client = BedrockMCSAuth.make({
      ...defaults,
      runAda: async () => ({ code: 0, stdout: credentials(), stderr: "" }),
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow(
      "did not confirm MCS session forwarding",
    )
  })

  test("uses an existing Midway cookie only after MCS authentication fails", async () => {
    let cookieCalls = 0
    const client = BedrockMCSAuth.make({
      ...defaults,
      socketPath: () => undefined,
      runAdaCookie: async () => {
        cookieCalls++
        return { code: 0, stdout: credentials(), stderr: "legacy Midway cookie" }
      },
      mint: async (input) => ({
        token: "bedrock-api-key-cookie",
        expiresAt: input.credentials.expiresAt,
      }),
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).resolves.toBe("bedrock-api-key-cookie")
    expect(cookieCalls).toBe(1)
  })

  test("cookie fallback preserves the MCS error when the cookie is unavailable", async () => {
    const client = BedrockMCSAuth.make({
      ...defaults,
      socketPath: () => undefined,
    })
    await expect(client.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow(
      "Legacy Midway cookie fallback also failed: cookie unavailable",
    )
  })

  test("isolates ADA from remote Midway cookies and cached credentials", async () => {
    const directory = await mkdtemp(join(tmpdir(), "bedrock-mcs-ada-"))
    temporary.push(directory)
    const home = join(directory, "remote")
    await Promise.all([
      mkdir(join(home, ".aws"), { recursive: true }),
      mkdir(join(home, ".config", "ada"), { recursive: true }),
      mkdir(join(home, ".midway"), { recursive: true }),
      mkdir(join(home, ".ada"), { recursive: true }),
    ])
    await Promise.all([
      Bun.write(join(home, ".aws", "config"), "[profile bedrock]\ncredential_process = ada credentials print\n"),
      Bun.write(join(home, ".config", "ada", "profile.json"), '{"bedrock":{"provider":"isengard"}}'),
      Bun.write(join(home, ".midway", "cookie"), "remote-cookie"),
      Bun.write(join(home, ".ada", "credentials"), "remote-cache"),
    ])
    const executable = join(directory, "ada")
    await Bun.write(
      executable,
      `#!/bin/sh
printf '{"Version":1,"AccessKeyId":"test","SecretAccessKey":"test","SessionToken":"test","Expiration":"2026-08-20T13:00:00Z"}'
printf 'home=%s\\nconfig=%s\\ntoolbox=%s\\ndebug=%s\\nsocket=%s\\n' "$HOME" "$AWS_CONFIG_FILE" "$BUILDER_TOOLBOX_HOME" "$MCS_DEBUG" "$SSH_AUTH_SOCK" >&2
cat "$HOME/.aws/config" >&2
cat "$XDG_CONFIG_HOME/ada/profile.json" >&2
test -e "$HOME/.midway/cookie" && printf 'cookie=present\\n' >&2 || printf 'cookie=missing\\n' >&2
test -e "$HOME/.ada/credentials" && printf 'cache=present\\n' >&2 || printf 'cache=missing\\n' >&2
`,
    )
    await chmod(executable, 0o700)
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
    delete env.AWS_CONFIG_FILE
    delete env.BUILDER_TOOLBOX_HOME
    const result = await BedrockMCSAuth.runAda("bedrock", {
      executable,
      env,
      socketPath: "/tmp/ssh-current/agent.123",
    })
    const isolated = result.stderr.match(/^home=(.+)$/m)?.[1]

    expect(result.code).toBe(0)
    expect(isolated).toStartWith(join(tmpdir(), "opencode-bedrock-mcs-"))
    expect(isolated).not.toBe(env.HOME)
    expect(result.stderr).toContain(`config=${join(isolated!, ".aws", "config")}`)
    expect(result.stderr).toContain(`toolbox=${join(home, ".toolbox")}`)
    expect(result.stderr).toContain("debug=1")
    expect(result.stderr).toContain("socket=/tmp/ssh-current/agent.123")
    expect(result.stderr).toContain("[profile bedrock]")
    expect(result.stderr).toContain('"provider":"isengard"')
    expect(result.stderr).toContain("cookie=missing")
    expect(result.stderr).toContain("cache=missing")
    expect(await Bun.file(join(isolated!, ".midway", "cookie")).exists()).toBe(false)
  })

  test("cookie fallback keeps HOME, removes SSH forwarding, and disables prompts", async () => {
    const directory = await mkdtemp(join(tmpdir(), "bedrock-midway-cookie-"))
    temporary.push(directory)
    await mkdir(join(directory, ".midway"), { recursive: true })
    await Bun.write(join(directory, ".midway", "cookie"), "cookie")
    await chmod(join(directory, ".midway", "cookie"), 0o600)
    const executable = join(directory, "ada")
    await Bun.write(
      executable,
      `#!/bin/sh
printf '{"Version":1,"AccessKeyId":"test","SecretAccessKey":"test","SessionToken":"test","Expiration":"2026-08-20T13:00:00Z"}'
printf 'home=%s\\nsocket=%s\\ntoolbox=%s\\n' "$HOME" "\${SSH_AUTH_SOCK-unset}" "$BUILDER_TOOLBOX_HOME" >&2
`,
    )
    await chmod(executable, 0o700)

    const result = await BedrockMCSAuth.runAdaCookie("bedrock", {
      executable,
      env: {
        HOME: directory,
        SSH_AUTH_SOCK: "/tmp/forwarded-agent",
      },
    })
    expect(result.code).toBe(0)
    expect(result.stderr).toContain(`home=${directory}`)
    expect(result.stderr).toContain("socket=unset")
    expect(result.stderr).toContain(`toolbox=${join(directory, ".toolbox")}`)
  })

  test("mints the aws_bedrock_token_generator format and caps its expiration", async () => {
    const result = await BedrockMCSAuth.mint({
      credentials: {
        accessKeyId: "ASIATEST",
        secretAccessKey: "secret",
        sessionToken: "session",
        expiresAt: now + 45 * 60 * 1000,
      },
      region: "us-west-2",
      sessionExpiresAt: now + 30 * 60 * 1000,
      now,
    })
    expect(result.token).toStartWith("bedrock-api-key-")
    const decoded = Buffer.from(result.token.slice("bedrock-api-key-".length), "base64").toString()
    expect(decoded).toEndWith("&Version=1")
    const url = new URL(`https://${decoded.slice(0, -"&Version=1".length)}`)
    expect(url.hostname).toBe("bedrock.amazonaws.com")
    expect(url.searchParams.get("Action")).toBe("CallWithBearerToken")
    expect(url.searchParams.get("X-Amz-Expires")).toBe("43200")
    expect(url.searchParams.get("X-Amz-Credential")).toContain("/us-west-2/bedrock/aws4_request")
    expect(result.expiresAt).toBe(now + 30 * 60 * 1000)
  })

  test("shares concurrent refreshes and refreshes within the expiration skew", async () => {
    let current = now
    let calls = 0
    let release: (() => void) | undefined
    const wait = new Promise<void>((resolve) => {
      release = resolve
    })
    const client = BedrockMCSAuth.make({
      ...defaults,
      now: () => current,
      runAda: async () => {
        calls++
        if (calls === 1) await wait
        return {
          code: 0,
          stdout: credentials(current + 10 * 60 * 1000),
          stderr: "Authorizing with session forwarding",
        }
      },
      mint: async (input) => ({
        token: `token-${calls}`,
        expiresAt: input.credentials.expiresAt,
      }),
    })
    const first = client.token({ profile: "bedrock", region: "us-east-1" })
    const second = client.token({ profile: "bedrock", region: "us-east-1" })
    release!()
    expect(await Promise.all([first, second])).toEqual(["token-1", "token-1"])
    expect(calls).toBe(1)

    current += 8 * 60 * 1000
    expect(await client.token({ profile: "bedrock", region: "us-east-1" })).toBe("token-2")
    expect(calls).toBe(2)
  })

  test("deduplicates caches by profile and region and supports forced refresh", async () => {
    let calls = 0
    const client = BedrockMCSAuth.make({
      ...defaults,
      runAda: async () => {
        calls++
        return { code: 0, stdout: credentials(), stderr: "Authorizing with session forwarding" }
      },
      mint: async () => ({ token: `token-${calls}`, expiresAt: now + 60 * 60 * 1000 }),
    })
    expect(await client.token({ profile: "a", region: "us-east-1" })).toBe("token-1")
    expect(await client.token({ profile: "a", region: "us-east-1" })).toBe("token-1")
    expect(await client.token({ profile: "a", region: "us-west-2" })).toBe("token-2")
    expect(await client.token({ profile: "a", region: "us-east-1", force: true })).toBe("token-3")
  })

  test("uses an unexpired persisted token when MCS refresh is unavailable", async () => {
    let stored: BedrockMCSAuth.Minted | undefined
    const cache = {
      load: async () => stored,
      save: async (_profile: string, _region: string, value: BedrockMCSAuth.Minted) => {
        stored = value
      },
      remove: async () => {
        stored = undefined
      },
    }
    const first = BedrockMCSAuth.make({
      ...defaults,
      cache,
      mint: async () => ({ token: "bedrock-api-key-cached", expiresAt: now + 60 * 1000 }),
    })
    expect(await first.token({ profile: "bedrock", region: "us-east-1" })).toBe("bedrock-api-key-cached")

    const second = BedrockMCSAuth.make({
      ...defaults,
      cache,
      now: () => now + 30 * 1000,
      inspect: async () => {
        throw new Error("forwarding disconnected")
      },
    })
    expect(await second.token({ profile: "bedrock", region: "us-east-1" })).toBe("bedrock-api-key-cached")
  })

  test("does not use persisted tokens after expiry or forced refresh", async () => {
    let stored: BedrockMCSAuth.Minted | undefined = {
      token: "bedrock-api-key-cached",
      expiresAt: now + 60 * 1000,
    }
    let removes = 0
    const cache = {
      load: async () => stored,
      save: async () => undefined,
      remove: async () => {
        removes++
        stored = undefined
      },
    }
    const forced = BedrockMCSAuth.make({
      ...defaults,
      cache,
      inspect: async () => {
        throw new Error("forwarding disconnected")
      },
    })
    await expect(forced.token({ profile: "bedrock", region: "us-east-1", force: true })).rejects.toThrow(
      "forwarding disconnected",
    )
    expect(removes).toBe(1)

    stored = { token: "bedrock-api-key-expired", expiresAt: now - 1 }
    const expired = BedrockMCSAuth.make({
      ...defaults,
      cache,
      inspect: async () => {
        throw new Error("forwarding disconnected")
      },
    })
    await expect(expired.token({ profile: "bedrock", region: "us-east-1" })).rejects.toThrow("forwarding disconnected")
    expect(removes).toBe(2)
  })
})

async function agent(response: Buffer | ((request: Buffer) => Buffer)) {
  const directory = await mkdtemp(join(tmpdir(), "bedrock-mcs-agent-"))
  temporary.push(directory)
  const path = join(directory, "agent.sock")
  const server = createServer((connection) => {
    connection.once("data", (request) => {
      expect(request.readUInt32BE(0)).toBe(request.length - 4)
      const body = typeof response === "function" ? response(request) : response
      const packet = Buffer.alloc(4 + body.length)
      packet.writeUInt32BE(body.length)
      body.copy(packet, 4)
      connection.end(packet)
    })
  })
  servers.push(server)
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(path, resolve)
  })
  return path
}

function sshString(value: string) {
  const content = Buffer.from(value)
  const result = Buffer.alloc(4 + content.length)
  result.writeUInt32BE(content.length)
  content.copy(result, 4)
  return result
}

function uint32(value: number) {
  const result = Buffer.alloc(4)
  result.writeUInt32BE(value)
  return result
}
