// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/vulnerabilities-witness",
    name: "createEvidenceWitnessHttpHandler",
  },
  {
    from: "@absolutejs/vulnerabilities-witness",
    name: "createEvidenceWitnessService",
  },
  {
    from: "@absolutejs/vulnerabilities-witness",
    name: "createMemoryEvidenceWitnessStore",
  },
  {
    from: "@absolutejs/vulnerabilities-witness/postgres",
    name: "createPostgresEvidenceWitnessStore",
  },
];
function inspect(input, { absent, unknown }) {
  function witness({
    api,
    endpoint,
    methods,
    get,
    prod,
    warnings,
    errors,
    pending,
  }) {
    if (api === "createMemoryEvidenceWitnessStore") {
      if (prod)
        warnings.add(
          "Use persistent witness storage to retain observations across restarts",
        );
      if (get("$self") === unknown)
        pending.add("memory store takes no arguments");
      return;
    }
    if (api === "createPostgresEvidenceWitnessStore") {
      if (get("$self") === unknown)
        pending.add("Bun SQL client and initialized witness schema");
      else
        errors.add(
          "Supply the Bun SQL client used to initialize the witness schema",
        );
      return;
    }
    if (api === "createEvidenceWitnessService") {
      endpoint("origin", false, true);
      methods("store", "latest", "observe");
      if (prod && get("loadBackupVerification") === absent)
        warnings.add(
          "Supply loadBackupVerification to monitor witness backup readiness",
        );
    } else if (prod && get("maintenance") === absent)
      warnings.add("Report the last key maintenance outcome on readiness");
  }
  witness(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "vulnerabilities-witness diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
