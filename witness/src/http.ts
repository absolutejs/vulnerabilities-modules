import {
  EVIDENCE_WITNESS_REQUEST_CONTRACT,
  type EvidenceWitnessRequest,
  type createEvidenceWitnessService,
} from "./service";
import {
  EvidenceWitnessEquivocationError,
  EvidenceWitnessRollbackError,
} from "./store";
import { vulnerabilityFailureKind } from "@absolutejs/vulnerabilities/health";

/* Failures that are the witness's own (its database, its secrets), not the
 * caller's request: answered 503 so a client retries instead of giving up. */
const UNAVAILABLE = new Set([
  "busy",
  "configuration",
  "credentials",
  "down",
  "full",
  "permission",
  "readonly",
  "schema",
  "timeout",
]);
const unavailable = (error: unknown) =>
  UNAVAILABLE.has(vulnerabilityFailureKind(error));

/** The last key maintenance run, for `/ready`. */
export type EvidenceWitnessMaintenanceOutcome = {
  at: string;
  error?: string;
  ok: boolean;
};

const json = (value: unknown, status = 200) =>
  Response.json(value, {
    headers: { "cache-control": "no-store" },
    status,
  });

const bearer = (request: Request) => {
  const authorization = request.headers.get("authorization") ?? "";
  return authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length).trim()
    : "";
};

export const createEvidenceWitnessHttpHandler =
  (options: {
    authenticate: (token: string) => Promise<string | null>;
    service: ReturnType<typeof createEvidenceWitnessService>;
    /** The last key maintenance outcome, reported by `/ready`. */
    maintenance?: () => EvidenceWitnessMaintenanceOutcome | null;
  }) =>
  async (request: Request) => {
    const url = new URL(request.url);
    // Liveness: the process answers. `/ready` says whether it can work.
    if (request.method === "GET" && url.pathname === "/health")
      return json({ status: "ok" });
    if (request.method === "GET" && url.pathname === "/ready") {
      const parts = await options.service.readiness();
      const maintenance = options.maintenance?.() ?? null;
      const failing = Object.entries(parts)
        .filter(([, part]) => !part.ok)
        .map(([name]) => name);
      return json(
        {
          failing,
          maintenance,
          parts,
          status: failing.length === 0 ? "ready" : "unavailable",
          // Signing keeps working on the current key while rotation fails.
          warnings: maintenance && !maintenance.ok ? ["key_maintenance"] : [],
        },
        failing.length === 0 ? 200 : 503,
      );
    }
    try {
      return await handle(options, request, url);
    } catch (error) {
      if (!unavailable(error)) throw error;
      console.error("Evidence witness is unavailable", error);
      return json({ error: "unavailable" }, 503);
    }
  };

const handle = async (
  options: {
    authenticate: (token: string) => Promise<string | null>;
    service: ReturnType<typeof createEvidenceWitnessService>;
  },
  request: Request,
  url: URL,
) => {
  if (request.method === "GET" && url.pathname === "/v1/keys")
    return json(await options.service.registry());
  if (request.method === "GET" && url.pathname === "/v1/status") {
    const subject = await options.authenticate(bearer(request));
    if (!subject) return json({ error: "unauthorized" }, 401);
    return json(await options.service.status(subject));
  }
  if (request.method !== "POST" || url.pathname !== "/v1/checkpoints")
    return json({ error: "not_found" }, 404);
  const subject = await options.authenticate(bearer(request));
  if (!subject) return json({ error: "unauthorized" }, 401);
  try {
    const input = (await request.json()) as EvidenceWitnessRequest;
    if (input.contract !== EVIDENCE_WITNESS_REQUEST_CONTRACT)
      return json({ error: "unsupported_contract" }, 400);
    return json(await options.service.checkpoint(subject, input));
  } catch (error) {
    if (error instanceof EvidenceWitnessEquivocationError)
      return json({ error: "equivocation", message: error.message }, 409);
    if (error instanceof EvidenceWitnessRollbackError)
      return json({ error: "rollback", message: error.message }, 409);
    // The witness's own failure is not an invalid request.
    if (unavailable(error)) throw error;
    return json(
      {
        error: "invalid_request",
        message: error instanceof Error ? error.message : "Invalid request",
      },
      400,
    );
  }
};
