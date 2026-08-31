import { Effect } from "effect"
import type { LanguageModelV3 } from "@ai-sdk/provider"
import { define } from "@opencode-ai/plugin/effect/plugin"
import { Provider } from "../../provider"
import { Bedrock } from "../../bedrock"
import { BedrockMCSAuth } from "../../bedrock-mcs-auth"
import { Catalog } from "../../catalog"

type MantleSDK = {
  languageModel: (modelID: string) => LanguageModelV3
  chat: (modelID: string) => LanguageModelV3
  responses: (modelID: string) => LanguageModelV3
}

const BEDROCK_HOST = /^bedrock-(mantle|runtime)[.a-z0-9-]*\.(api\.aws|amazonaws\.com)$/

function selectMantleModel(sdk: MantleSDK, modelID: string) {
  if (modelID === "openai.gpt-oss-safeguard-20b" || modelID === "openai.gpt-oss-safeguard-120b")
    return sdk.chat(modelID)
  return sdk.responses(modelID)
}

export const makeAmazonBedrockPlugin = (auth: BedrockMCSAuth.Client = BedrockMCSAuth.make()) =>
  define({
    id: "opencode.provider.amazon-bedrock",
    effect: Effect.fn(function* (ctx) {
      const catalog = yield* Catalog.Service
      yield* ctx.catalog.transform((evt) => {
        for (const item of evt.provider.list()) {
          if (!Provider.isAISDK(item.provider.package)) continue
          if (Provider.packageName(item.provider.package) !== "@ai-sdk/amazon-bedrock") continue
          for (const model of item.models.values()) {
            evt.model.update(item.provider.id, model.id, (draft) => {
              draft.name = Bedrock.inferenceProfileName(model.modelID ?? model.id, model.name)
            })
          }
          evt.provider.update(item.provider.id, (provider) => {
            if (typeof provider.settings?.endpoint !== "string") return
            // The AI SDK expects a base URL, but users configure Bedrock private/VPC
            // endpoints as `endpoint`; move it into the catalog endpoint URL once.
            provider.settings.baseURL = provider.settings.endpoint
            delete provider.settings.endpoint
          })
        }
      })
      yield* ctx.aisdk.hook(
        "sdk",
        Effect.fn(function* (evt) {
          if (!["@ai-sdk/amazon-bedrock", "@ai-sdk/amazon-bedrock/mantle"].includes(evt.package)) return
          const options = { ...evt.options }
          const mcs = options.mcs === true
          delete options.mcs
          const profile = typeof options.profile === "string" ? options.profile : process.env.AWS_PROFILE
          const region = typeof options.region === "string" ? options.region : (process.env.AWS_REGION ?? "us-east-1")
          const bearerToken = mcs
            ? BedrockMCSAuth.placeholder
            : (process.env.AWS_BEARER_TOKEN_BEDROCK ??
              (typeof options.bearerToken === "string" ? options.bearerToken : undefined))
          if (!mcs && bearerToken && !process.env.AWS_BEARER_TOKEN_BEDROCK)
            process.env.AWS_BEARER_TOKEN_BEDROCK = bearerToken
          const containerCreds = Boolean(
            process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI || process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI,
          )

          options.region = region
          if (mcs) options.apiKey = bearerToken
          if (typeof options.endpoint === "string") options.baseURL = options.endpoint
          if (!bearerToken && options.credentialProvider === undefined) {
            // Do not gate SDK creation on explicit AWS env vars. The default chain
            // also handles ~/.aws/credentials, SSO, process creds, and instance roles.
            const { fromNodeProviderChain } = yield* Effect.promise(() => import("@aws-sdk/credential-providers"))
            options.credentialProvider = fromNodeProviderChain(profile ? { profile } : {})
          }

          if (evt.package === "@ai-sdk/amazon-bedrock/mantle") {
            const mod = yield* Effect.promise(() => import("@ai-sdk/amazon-bedrock/mantle"))
            evt.sdk = mod.createBedrockMantle(options)
            return
          }

          const mod = yield* Effect.promise(() => import("@ai-sdk/amazon-bedrock"))
          evt.sdk = mod.createAmazonBedrock(options)
        }),
      )
      yield* ctx.aisdk.hook(
        "language",
        Effect.fn(function* (evt) {
          if (evt.model.providerID !== Provider.ID.amazonBedrock) return
          if (
            Provider.isAISDK(evt.model.package) &&
            Provider.packageName(evt.model.package) === "@ai-sdk/amazon-bedrock/mantle"
          ) {
            evt.language = selectMantleModel(evt.sdk, evt.model.modelID ?? evt.model.id)
            return
          }
          const region = typeof evt.options.region === "string" ? evt.options.region : process.env.AWS_REGION
          evt.language = evt.sdk.languageModel(Bedrock.resolveModelID(evt.model.modelID ?? evt.model.id, region))
        }),
      )
      yield* ctx.session.hook("http", (evt) =>
        evt.use((request, next) => {
          if (!BEDROCK_HOST.test(new URL(request.url).hostname)) return next(request)
          return Effect.gen(function* () {
            const provider = yield* catalog.provider.get(evt.model.providerID)
            if (provider?.settings?.mcs !== true) return yield* next(request)
            const profile =
              typeof provider.settings.profile === "string"
                ? provider.settings.profile
                : (process.env.AWS_PROFILE ?? "default")
            const region =
              typeof provider.settings.region === "string"
                ? provider.settings.region
                : (process.env.AWS_REGION ?? "us-east-1")
            const fresh = (force = false) =>
              Effect.tryPromise({
                try: () => auth.token({ profile, region, force }),
                catch: (cause) => (cause instanceof Error ? cause : new Error(String(cause))),
              })
            const send = (token: string, input: Parameters<typeof next>[0]) => {
              const authenticated = input.clone()
              authenticated.headers.set("authorization", `Bearer ${token}`)
              return next(authenticated as Parameters<typeof next>[0])
            }
            const replay = request.clone() as Parameters<typeof next>[0]
            const response = yield* send(yield* fresh(), request as Parameters<typeof next>[0])
            if (response.status !== 401 && response.status !== 403) return response
            return yield* send(yield* fresh(true), replay)
          })
        }),
      )
    }),
  })

export const AmazonBedrockPlugin = makeAmazonBedrockPlugin()
