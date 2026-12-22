/* The PostgreSQL cutover rehearsal's real checkpoints.
 *
 *   bun postgres-cutover-checkpoints.ts requests <dir> <count>
 *     writes request-1.json … request-<count>.json: one transparency log
 *     growing by a key rotation each time, as the control plane submits it.
 *   bun postgres-cutover-checkpoints.ts verify <status.json> <request.json>
 *     exits 1 unless the status's latest checkpoint is signed by a key in its
 *     own registry and names exactly that request's log.
 */
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  createEvidenceSigningIdentity,
  createEvidenceSigningKeyTransition,
  evidenceVerificationKeyFrom,
} from "@absolutejs/vulnerabilities/evidence-bundle";
import {
  appendEvidenceKeyRotation,
  createEvidenceKeyTransparencyLog,
} from "@absolutejs/vulnerabilities/evidence-transparency";
import { verifyEvidenceWitnessCheckpoint } from "@absolutejs/vulnerabilities/evidence-witness";
import {
  EVIDENCE_WITNESS_REQUEST_CONTRACT,
  type EvidenceWitnessRequest,
  type EvidenceWitnessStatus,
} from "../src";

const [mode, first, second] = process.argv.slice(2);

if (mode === "requests" && first && second) {
  let identity = createEvidenceSigningIdentity();
  let log = createEvidenceKeyTransparencyLog({ identity });
  for (let size = 1; size <= Number(second); size += 1) {
    const request: EvidenceWitnessRequest = {
      contract: EVIDENCE_WITNESS_REQUEST_CONTRACT,
      log,
    };
    await writeFile(
      join(first, `request-${size}.json`),
      JSON.stringify(request),
    );
    const next = createEvidenceSigningIdentity();
    log = appendEvidenceKeyRotation({
      identity,
      log,
      transition: createEvidenceSigningKeyTransition({
        nextKey: evidenceVerificationKeyFrom(next),
        previousIdentity: identity,
      }),
    });
    identity = next;
  }
} else if (mode === "verify" && first && second) {
  const status = JSON.parse(
    await readFile(first, "utf8"),
  ) as EvidenceWitnessStatus;
  const request = JSON.parse(
    await readFile(second, "utf8"),
  ) as EvidenceWitnessRequest;
  if (!status.latestCheckpoint) throw new Error("no checkpoint was restored");
  const result = verifyEvidenceWitnessCheckpoint({
    checkpoint: status.latestCheckpoint,
    log: request.log,
    trustedWitnesses: status.registry.keys,
  });
  if (result.trust !== "trusted")
    throw new Error(`checkpoint does not verify: ${JSON.stringify(result)}`);
} else {
  throw new Error("usage: requests <dir> <count> | verify <status> <request>");
}
