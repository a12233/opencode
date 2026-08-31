export const providerRequestId = (headers: Readonly<Record<string, string>>) => {
  const normalized = Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]))
  return (
    normalized["x-request-id"] ??
    normalized["request-id"] ??
    normalized["x-amzn-requestid"] ??
    normalized["x-amz-request-id"] ??
    normalized["x-goog-request-id"] ??
    normalized["cf-ray"]
  )
}
