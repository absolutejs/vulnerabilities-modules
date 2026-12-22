import {
  createEvidenceSigningIdentity,
  createEvidenceSigningKeyTransition,
  evidenceVerificationKeyFrom,
} from "@absolutejs/vulnerabilities/evidence-bundle";
import {
  appendEvidenceKeyRotation,
  createEvidenceKeyTransparencyLog,
} from "@absolutejs/vulnerabilities/evidence-transparency";
import { describe, expect, test } from "bun:test";
import {
  EVIDENCE_WITNESS_BACKUP_VERIFICATION_CONTRACT,
  EVIDENCE_WITNESS_REQUEST_CONTRACT,
  EvidenceWitnessEquivocationError,
  EvidenceWitnessRollbackError,
  createEvidenceWitnessHttpHandler,
  createEvidenceWitnessService,
  createEvidenceWitnessSigningState,
  createMemoryEvidenceWitnessStore,
  encodeEvidenceWitnessSigningState,
  evidenceWitnessKeyRegistryFrom,
  rotateEvidenceWitnessSigningState,
  verifyEvidenceWitnessKeyRegistry,
  type EvidenceWitnessStore,
} from "../src";

const serviceFixture = () => {
  const signingState = createEvidenceWitnessSigningState(
    "2026-07-19T00:00:00Z",
  );
  let encoded = encodeEvidenceWitnessSigningState(signingState);
  const store = createMemoryEvidenceWitnessStore();
  const service = createEvidenceWitnessService({
    loadSigningState: async () => encoded,
    origin: "https://witness.example",
    signingState,
    store,
    storeSigningState: async (next) => {
      encoded = next;
    },
  });

  return { service, signingState, store };
};

describe("evidence witness service", () => {
  test("cross-signs witness key rotation back to a pinned genesis key", async () => {
    const state = createEvidenceWitnessSigningState("2026-07-19T00:00:00Z");
    const rotated = rotateEvidenceWitnessSigningState(
      state,
      "2026-07-20T00:00:00Z",
    );
    const registry = evidenceWitnessKeyRegistryFrom(rotated);
    const verification = verifyEvidenceWitnessKeyRegistry({
      registry,
      trustedKeys: [evidenceVerificationKeyFrom(state.identity)],
    });

    expect(verification.trust).toBe("trusted");
    expect(verification.activeKey?.keyId).toBe(rotated.identity.keyId);
  });

  test("automatically rotates an expired witness key into durable secret state", async () => {
    const signingState = createEvidenceWitnessSigningState(
      "2026-07-19T00:00:00Z",
    );
    let encoded = encodeEvidenceWitnessSigningState(signingState);
    const service = createEvidenceWitnessService({
      loadSigningState: async () => encoded,
      origin: "https://witness.example",
      signingState,
      store: createMemoryEvidenceWitnessStore(),
      storeSigningState: async (next) => {
        encoded = next;
      },
    });
    const registry = await service.maintain({
      maxKeyAgeMs: 1_000,
      now: new Date("2026-07-19T00:00:02Z"),
    });

    expect(registry.activeKeyId).not.toBe(signingState.identity.keyId);
    expect(registry.transitions).toHaveLength(1);
    expect(JSON.parse(encoded).identity.keyId).toBe(registry.activeKeyId);
  });

  test("verifies a complete log and replays the original durable receipt", async () => {
    const { service } = serviceFixture();
    const evidence = createEvidenceSigningIdentity();
    const log = createEvidenceKeyTransparencyLog({ identity: evidence });
    const request = { contract: EVIDENCE_WITNESS_REQUEST_CONTRACT, log };
    const first = await service.checkpoint("paas-production", request);
    const replay = await service.checkpoint("paas-production", request);

    expect(replay.checkpoint).toEqual(first.checkpoint);
    expect(first.checkpoint.logHead).toBe(log.head);
    expect(first.registry.activeKeyId).toBe(first.checkpoint.witness.keyId);
  });

  test("rejects equivocation at one size and rollback from a larger log", async () => {
    const { service } = serviceFixture();
    const evidence = createEvidenceSigningIdentity();
    const other = createEvidenceSigningIdentity();
    const genesis = createEvidenceKeyTransparencyLog({ identity: evidence });
    const equivocation = createEvidenceKeyTransparencyLog({ identity: other });
    const nextIdentity = createEvidenceSigningIdentity();
    const transition = createEvidenceSigningKeyTransition({
      nextKey: evidenceVerificationKeyFrom(nextIdentity),
      previousIdentity: evidence,
    });
    const larger = appendEvidenceKeyRotation({
      identity: evidence,
      log: genesis,
      transition,
    });

    await service.checkpoint("equivocation-subject", {
      contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
      log: genesis,
    });
    await expect(
      service.checkpoint("equivocation-subject", {
        contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
        log: equivocation,
      }),
    ).rejects.toBeInstanceOf(EvidenceWitnessEquivocationError);

    const otherNextIdentity = createEvidenceSigningIdentity();
    const otherTransition = createEvidenceSigningKeyTransition({
      nextKey: evidenceVerificationKeyFrom(otherNextIdentity),
      previousIdentity: other,
    });
    const fork = appendEvidenceKeyRotation({
      identity: other,
      log: equivocation,
      transition: otherTransition,
    });
    await expect(
      service.checkpoint("equivocation-subject", {
        contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
        log: fork,
      }),
    ).rejects.toBeInstanceOf(EvidenceWitnessEquivocationError);

    await service.checkpoint("rollback-subject", {
      contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
      log: larger,
    });
    await expect(
      service.checkpoint("rollback-subject", {
        contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
        log: genesis,
      }),
    ).rejects.toBeInstanceOf(EvidenceWitnessRollbackError);
  });

  test("authenticates checkpoint writes while publishing witness keys", async () => {
    const signingState = createEvidenceWitnessSigningState(
      "2026-07-19T00:00:00Z",
    );
    let encoded = encodeEvidenceWitnessSigningState(signingState);
    const service = createEvidenceWitnessService({
      loadBackupVerification: async () => ({
        contract: EVIDENCE_WITNESS_BACKUP_VERIFICATION_CONTRACT,
        databaseArtifactDigest: `sha256:${"a".repeat(64)}`,
        databaseRestoredAt: "2026-07-19T01:00:00Z",
        signingStateArtifactDigest: `sha256:${"b".repeat(64)}`,
        signingStateRestoredAt: "2026-07-19T01:01:00Z",
        verifiedAt: "2026-07-19T01:02:00Z",
      }),
      loadSigningState: async () => encoded,
      origin: "https://witness.example",
      signingState,
      store: createMemoryEvidenceWitnessStore(),
      storeSigningState: async (next) => {
        encoded = next;
      },
    });
    const handler = createEvidenceWitnessHttpHandler({
      authenticate: async (token) =>
        token === "valid-token" ? "paas-production" : null,
      service,
    });
    const evidence = createEvidenceSigningIdentity();
    const log = createEvidenceKeyTransparencyLog({ identity: evidence });
    const denied = await handler(
      new Request("https://witness.example/v1/checkpoints", {
        method: "POST",
      }),
    );
    const accepted = await handler(
      new Request("https://witness.example/v1/checkpoints", {
        body: JSON.stringify({
          contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
          log,
        }),
        headers: { authorization: "Bearer valid-token" },
        method: "POST",
      }),
    );
    const keys = await handler(new Request("https://witness.example/v1/keys"));
    const deniedStatus = await handler(
      new Request("https://witness.example/v1/status"),
    );
    const status = await handler(
      new Request("https://witness.example/v1/status", {
        headers: { authorization: "Bearer valid-token" },
      }),
    );

    expect(denied.status).toBe(401);
    expect(accepted.status).toBe(200);
    expect(keys.status).toBe(200);
    expect(deniedStatus.status).toBe(401);
    expect(status.status).toBe(200);
    const statusPayload = await status.json();
    expect(statusPayload.backup.verifiedAt).toBe("2026-07-19T01:02:00Z");
    expect(statusPayload.latestCheckpoint.logHead).toBe(log.head);
    expect((await accepted.json()).checkpoint.logHead).toBe(log.head);
  });
});

describe("evidence witness readiness", () => {
  const setup = (store: EvidenceWitnessStore) => {
    const signingState = createEvidenceWitnessSigningState(
      "2026-07-19T00:00:00Z",
    );
    const encoded = encodeEvidenceWitnessSigningState(signingState);
    const service = createEvidenceWitnessService({
      loadSigningState: async () => encoded,
      origin: "https://witness.example",
      signingState,
      store,
      storeSigningState: async () => {},
    });
    return createEvidenceWitnessHttpHandler({
      authenticate: async (token) =>
        token === "valid-token" ? "paas-production" : null,
      maintenance: () => ({
        at: "2026-12-22T00:00:00.000Z",
        error: "secret store is read-only",
        ok: false,
      }),
      service,
    });
  };
  const down = () =>
    Promise.reject(
      Object.assign(new Error("connect ECONNREFUSED 10.0.0.2:5432"), {
        code: "ECONNREFUSED",
      }),
    );

  test("ready when its signing state and store answer; key maintenance only warns", async () => {
    const response = await setup(createMemoryEvidenceWitnessStore())(
      new Request("https://witness.example/ready"),
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      failing: [],
      status: "ready",
      warnings: ["key_maintenance"],
    });
  });

  test("a database that's down: /ready fails and a checkpoint answers 503, not invalid_request", async () => {
    const handler = setup({ latest: down, observe: down });
    const ready = await handler(new Request("https://witness.example/ready"));
    expect(ready.status).toBe(503);
    expect(await ready.json()).toMatchObject({
      failing: ["store"],
      parts: { store: { kind: "down", ok: false } },
    });
    const evidence = createEvidenceSigningIdentity();
    const log = createEvidenceKeyTransparencyLog({ identity: evidence });
    const checkpoint = await handler(
      new Request("https://witness.example/v1/checkpoints", {
        body: JSON.stringify({
          contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
          log,
        }),
        headers: { authorization: "Bearer valid-token" },
        method: "POST",
      }),
    );
    expect(checkpoint.status).toBe(503);
    expect(await checkpoint.json()).toEqual({ error: "unavailable" });
    const status = await handler(
      new Request("https://witness.example/v1/status", {
        headers: { authorization: "Bearer valid-token" },
      }),
    );
    expect(status.status).toBe(503);
  });
});
