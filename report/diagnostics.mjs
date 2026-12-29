// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/vulnerabilities-report",
    name: "createVulnerabilitySecurityReport",
  },
];
function inspect(input, { absent, unknown }) {
  function vulnerabilityReport(r) {
    for (const k of ["generatedAt", "source.assessedAt"]) {
      const v = r.get(k);
      if (k === "source.assessedAt" && v === null) continue;
      validate(
        r,
        v,
        "a timestamp for " + k,
        (v) =>
          typeof v === "string" &&
          /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
            v,
          ) &&
          Number.isFinite(Date.parse(v)),
      );
    }
    if (r.get("source.reference") !== null) r.text("source.reference");
    const seen = new Set();
    for (const item of list(r, 0, "issues") ?? []) {
      const id = item.literal("id");
      validate(
        r,
        id,
        "distinct issue IDs",
        (v) => nonblank(v) && !seen.has(String(v)),
      );
      if (typeof id === "string") seen.add(id);
      validate(
        r,
        item.literal("determination"),
        "a report determination",
        (v) =>
          typeof v === "string" &&
          ["real", "false_positive", "informational"].includes(v),
      );
    }
  }
  function validate(r, v, label, valid) {
    if (v === unknown) r.pending.add(label);
    else if (!valid(v)) r.errors.add("Provide " + label);
  }
  function list(r, index, key = "$self") {
    const items = r.call.argumentMembers?.(index, key, "list");
    if (!items) {
      const label = key === "$self" ? "argument " + (index + 1) : key;
      if (
        r.call.argumentLiteral?.(index, key === "$self" ? undefined : key) ===
          unknown &&
        !r.call.argumentMembers?.(index, key, "registry") &&
        r.call.argumentCallback?.(index) !== true
      )
        r.pending.add(label);
      else r.errors.add("Supply an array for " + label);
    }
    return items;
  }
  const nonblank = (v) => typeof v === "string" && !!v.trim();
  vulnerabilityReport(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities-report diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
