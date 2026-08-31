import { expect } from "bun:test"
import { Agent } from "@opencode-ai/schema/agent"
import { Model } from "@opencode-ai/schema/model"
import { Provider } from "@opencode-ai/schema/provider"
import { Session } from "@opencode-ai/schema/session"
import { SessionModelHttp } from "@opencode-ai/core/session/model-http"
import { PluginHooks } from "@opencode-ai/core/plugin/hooks"
import { Effect, Layer } from "effect"
import { HttpClientRequest, HttpClientResponse } from "effect/unstable/http"
import { testEffect } from "./lib/effect"

const layer = PluginHooks.node.implementation as Layer.Layer<PluginHooks.Service>
const it = testEffect(layer)

it.effect("refreshes auth before sending and re-authenticates one 401 replay", () =>
  Effect.gen(function* () {
    const hooks = yield* PluginHooks.Service
    const attempts: Array<{ readonly authorization: string | undefined; readonly body: string }> = []
    const sessionID = Session.ID.make("ses_model_http_retry")
    const agent = Agent.ID.make("build")
    const model = Model.Ref.make({ providerID: Provider.ID.make("bedrock"), id: Model.ID.make("model") })

    yield* hooks.register("session", "http", (event) =>
      Effect.gen(function* () {
        expect(event).toMatchObject({ sessionID, agent, model })
        yield* event.use((request, next) =>
          Effect.gen(function* () {
            const replay = request.clone()
            const send = (token: string, input: ReturnType<typeof request.clone>) => {
              const authenticated = input.clone()
              authenticated.headers.set("authorization", `Bearer ${token}`)
              return next(authenticated as Parameters<typeof next>[0])
            }
            const response = yield* send("fresh-before-send", request)
            if (response.status !== 401) return response
            return yield* send("fresh-after-401", replay)
          }),
        )
      }),
    )

    const middleware = SessionModelHttp.make(hooks, { sessionID, agent, model })
    const request = HttpClientRequest.post("https://bedrock-mantle.us-east-1.api.aws/v1/responses").pipe(
      HttpClientRequest.setHeader("authorization", "Bearer stale"),
      HttpClientRequest.bodyText('{"prompt":"hello"}', "application/json"),
    )
    const response = yield* middleware(request, (sent) =>
      Effect.gen(function* () {
        const web = yield* HttpClientRequest.toWeb(sent)
        attempts.push({
          authorization: web.headers.get("authorization") ?? undefined,
          body: yield* Effect.promise(() => web.text()),
        })
        return HttpClientResponse.fromWeb(
          sent,
          attempts.length === 1 ? new Response("expired", { status: 401 }) : new Response("ok"),
        )
      }),
    )

    expect(attempts).toEqual([
      { authorization: "Bearer fresh-before-send", body: '{"prompt":"hello"}' },
      { authorization: "Bearer fresh-after-401", body: '{"prompt":"hello"}' },
    ])
    expect(yield* response.text).toBe("ok")
  }),
)
