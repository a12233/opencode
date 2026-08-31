export * as SessionModelHttp from "./model-http"

import type { StreamOptions } from "@opencode-ai/ai/route"
import type { SessionHttpHandler, SessionHttpMiddleware } from "@opencode-ai/plugin/effect/session"
import type { Agent } from "@opencode-ai/schema/agent"
import type { Model } from "@opencode-ai/schema/model"
import type { Session } from "@opencode-ai/schema/session"
import { Effect, Stream } from "effect"
import { HttpClientRequest, HttpClientResponse } from "effect/unstable/http"
import { PluginHooks } from "../plugin/hooks"

export const make = (
  hooks: PluginHooks.Interface,
  input: {
    readonly sessionID: Session.ID
    readonly agent: Agent.ID
    readonly model: Model.Ref
  },
): NonNullable<StreamOptions["http"]> =>
  (request, handler) =>
    Effect.gen(function* () {
      let latest = request
      const origins = new WeakMap<Response, HttpClientRequest.HttpClientRequest>()
      const middlewares: SessionHttpMiddleware[] = []
      const web = yield* HttpClientRequest.toWeb(request)
      yield* hooks.trigger("session", "http", {
        ...input,
        use: (item) =>
          Effect.sync(() => {
            middlewares.push(item)
          }),
      })
      const send = (input: Request) =>
        Effect.gen(function* () {
          let sent = HttpClientRequest.fromWeb(input)
          if (input.body)
            sent = HttpClientRequest.bodyUint8Array(
              sent,
              new Uint8Array(yield* Effect.promise(() => input.clone().arrayBuffer())),
              input.headers.get("content-type") ?? undefined,
            )
          latest = sent
          const response = yield* handler(sent)
          const body = [204, 205, 304].includes(response.status)
            ? null
            : yield* Stream.toReadableStreamEffect(response.stream)
          const output = new Response(body, { status: response.status, headers: response.headers })
          origins.set(output, sent)
          return output
        })
      const dispatch = middlewares.reduce<SessionHttpHandler>(
        (next, item) => (input: Request) => item(input, next),
        send,
      )
      const response = yield* dispatch(web)
      const origin = origins.get(response) ?? latest
      return HttpClientResponse.fromWeb(origin, response)
    }).pipe(Effect.mapError((cause) => (cause instanceof Error ? cause : new Error(String(cause)))))
