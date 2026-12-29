// Static checks only. Never evaluate caller expressions or report option values.
const targets = [
  {
    name: "createVulnerabilityIntelligenceWorker",
    from: "@absolutejs/vulnerabilities-worker",
    fields: {
      clock: "function",
      healthMaxAgeMs: "number",
      inventoryAdapters: "function",
      intervalMs: "number",
      leaseTtlMs: "number",
      maxStaleMs: "number",
      onError: "function",
      onEvent: "function",
      retries: "number",
      retryDelayMs: "number",
      remediationDeployments: "function",
      sleep: "function",
      tickMs: "number",
      workerId: "string",
    },
  },
];
function inspectVulnerabilitiesWorker(review, { absent, unknown }) {
  const { call, errors, pending } = review;
  const target = targets.find(
    (entry) => entry.name === call.name && entry.from === call.from,
  );
  for (const [key, kind] of Object.entries(target.fields)) {
    const field = call.argumentField?.(0, key);
    if (!field || field.literal === absent) {
      continue;
    }
    const { literal: value, callback } = field;
    if (value === unknown && callback === unknown) {
      pending.add(key);
      continue;
    }
    const valid = Array.isArray(kind)
      ? kind.includes(value)
      : kind === "function"
        ? callback === true
        : typeof value === kind;
    if (!valid) {
      errors.add(
        "Set " +
          key +
          " to " +
          (Array.isArray(kind) ? "one of " + kind.join(", ") : "a " + kind),
      );
      continue;
    }
    if (["workerId"].includes(key) && !(value.trim().length > 0))
      errors.add("Use nonblank text for " + key);
    if (
      ["intervalMs", "leaseTtlMs"].includes(key) &&
      !(Number.isSafeInteger(value) && value > 0)
    )
      errors.add("Use a positive integer for " + key);
    if (
      ["retries", "retryDelayMs"].includes(key) &&
      !(Number.isSafeInteger(value) && value >= 0)
    )
      errors.add("Use a nonnegative integer for " + key);
  }
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities-worker diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspectVulnerabilitiesWorker);
  },
};
