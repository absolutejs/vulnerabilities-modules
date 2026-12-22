# Witness PostgreSQL 19 migration plan

Status — implemented in witness 0.7.19; host cutover pending operator
approval, one witness at a time. The operator runbook is
[PostgreSQL 19 cutover](../witness/deploy/single-host/README.md#postgresql-19-cutover),
and CI rehearses it end to end (`witness/tests/witness-postgres19-cutover.sh`).
Do not point PostgreSQL 19 at an existing PostgreSQL 18 volume: 0.7.19 uses
a new `postgres19-data` volume and leaves `postgres-data` untouched.

## Prepare the release

1. Select a maintained PostgreSQL 19 image by immutable digest. Record the
   actual server version, architecture, locale, extensions and runtime UID.
   Verify the read-only filesystem, capability limits and temporary mounts
   from [single-host Compose](../witness/deploy/single-host/compose.yml).
2. Update Compose, the restore verifier, backup/restore fixture, persistence
   script and both workflow jobs together. Use a new named volume and a
   consistent PGDATA such as `/var/lib/postgresql/19/docker`. Assert the
   server major by querying `server_version_num` before exercising writes.
   Require the scanned digest to match the deployed support image.
3. Rehearse with an isolated 18.7 database, synthetic observations and an
   encrypted test signing state. Use the existing backup helper to create a
   custom-format logical dump. Provision roles and extensions explicitly.
   Restore with the 19 client into a fresh cluster using the verifier's
   no-owner, no-privileges and exit-on-error options. Check the service role
   can read and write after restore. Never commit dumps or signing state.
4. Compare observation counts, ordered observation content, latest signed
   checkpoint, public key history and backup verification results. Require
   the old signatures to verify. Restart the container with the same new
   volume, append a synthetic observation and verify continuity. Repeat a
   full backup and restore from 19. Include a mismatch fixture that stops
   cutover. Verify the encrypted backup upload to both test destinations.
5. Require both high-severity scan gates, SBOM, provenance, signature and
   digest verification before recommending any image for deployment.

## Cutover and rollback

- Schedule a maintenance window. Record the previous image digests, volume
  identity, configuration and recovery owner. Confirm space for both
  clusters and verify access to the backup and its decryption material.
- Pause ingestion, rotation and scheduled writers. Drain in-flight work.
  Take a final consistent database and encrypted signing-state backup,
  verify both copies, and keep the old volume and matching state intact.
- Restore into the new cluster using the rehearsed procedure. Keep writes
  disabled while checking integrity, service health and the previous
  checkpoint. Obtain operator approval before opening traffic.
- Before new writes, a failed check means stop the candidate and return to
  the original 18 volume and matching signing state under the approved
  recovery policy. Verify the checkpoint again before reopening.
- After any new write or key rotation, stop writers and preserve both
  histories. Reconcile all new observations and signing changes under
  review before recovery. Never silently rewind the witness or serve two
  writers. Retire old material only after verified recovery and retention
  approval.
