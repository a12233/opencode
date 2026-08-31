const INFERENCE_PROFILE_PREFIXES = ["global.", "us.", "eu.", "jp.", "apac.", "au."]

// Bedrock cross-region inference profiles require regional prefixes only for
// specific model/region combinations. Preserve IDs already supplied as profiles.
export function resolveModelID(modelID: string, region: string | undefined) {
  if (INFERENCE_PROFILE_PREFIXES.some((prefix) => modelID.startsWith(prefix))) return modelID

  const resolvedRegion = region ?? "us-east-1"
  const regionPrefix = resolvedRegion.split("-")[0]
  if (regionPrefix === "us") {
    const requiresPrefix = ["nova-micro", "nova-lite", "nova-pro", "nova-premier", "nova-2", "claude", "deepseek"].some(
      (item) => modelID.includes(item),
    )
    if (requiresPrefix && !resolvedRegion.startsWith("us-gov")) return `${regionPrefix}.${modelID}`
    return modelID
  }
  if (regionPrefix === "eu") {
    const regionRequiresPrefix = [
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "eu-north-1",
      "eu-central-1",
      "eu-south-1",
      "eu-south-2",
    ].some((item) => resolvedRegion.includes(item))
    const modelRequiresPrefix = ["claude", "nova-lite", "nova-micro", "llama3", "pixtral"].some((item) =>
      modelID.includes(item),
    )
    return regionRequiresPrefix && modelRequiresPrefix ? `${regionPrefix}.${modelID}` : modelID
  }
  if (regionPrefix !== "ap") return modelID

  const australia = ["ap-southeast-2", "ap-southeast-4"].includes(resolvedRegion)
  if (australia && ["anthropic.claude-sonnet-4-5", "anthropic.claude-haiku"].some((item) => modelID.includes(item))) {
    return `au.${modelID}`
  }

  const prefix = resolvedRegion === "ap-northeast-1" ? "jp" : "apac"
  return ["claude", "nova-lite", "nova-micro", "nova-pro"].some((item) => modelID.includes(item))
    ? `${prefix}.${modelID}`
    : modelID
}

export function inferenceProfileName(modelID: string, name: string) {
  if (modelID === "anthropic.claude-fable-5" && name === "Claude Fable 5")
    return "Claude Fable 5 (Regional Inference Profile)"
  if (modelID === "us.anthropic.claude-fable-5" && (name === "Claude Fable 5" || name === "Claude Fable 5 (US)"))
    return "Claude Fable 5 (US Inference Profile)"
  if (
    modelID === "global.anthropic.claude-fable-5" &&
    (name === "Claude Fable 5" || name === "Claude Fable 5 (Global)")
  )
    return "Claude Fable 5 (Global Inference Profile)"
  if (modelID === "eu.anthropic.claude-fable-5" && (name === "Claude Fable 5" || name === "Claude Fable 5 (EU)"))
    return "Claude Fable 5 (EU Inference Profile)"
  return name
}

export * as Bedrock from "./bedrock"
