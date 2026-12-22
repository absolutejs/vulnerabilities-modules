#!/usr/bin/env bash
# Rehearse the PostgreSQL 18 → 19 cutover end to end with real signed
# checkpoints: the refusals, the move itself, the old signatures afterwards,
# continuity on PostgreSQL 19, and a backup and restore from 19.
set -euo pipefail

if [[ $(id -u) != 0 ]]; then
	echo "witness PostgreSQL cutover integration test must run as root" >&2
	exit 1
fi

candidate=${EVIDENCE_WITNESS_TEST_IMAGE:?candidate witness image is required}
image=$(docker image inspect --format '{{.Id}}' "${candidate}")
# The PostgreSQL 18.7 image witnesses ran before 0.7.19.
source_postgres_image=cgr.dev/chainguard/postgres@sha256:9cc085289d7ef0174f35f2ff1e514624c3305c4a26215d8e89e3e277e3377d03
compose=witness/deploy/single-host/compose.yml
target_postgres_image=$(grep -E '^    image: cgr[.]dev/chainguard/postgres@sha256:[a-f0-9]{64}$' "${compose}")
target_postgres_image=${target_postgres_image#    image: }
target_pgdata=$(grep -E '^      PGDATA: ' "${compose}")
target_pgdata=${target_pgdata#      PGDATA: }
suffix="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
root=$(mktemp -d /run/absolutejs-witness-cutover-integration.XXXXXX)
network="absolutejs-witness-cutover-${suffix}"
source_container="absolutejs-witness-cutover-pg18-${suffix}"
decoy_container="absolutejs-witness-cutover-decoy-${suffix}"
target_container="absolutejs-witness-cutover-pg19-${suffix}"
witness_container="absolutejs-witness-cutover-service-${suffix}"
source_volume="absolutejs-witness-cutover-pg18-${suffix}"
decoy_volume="absolutejs-witness-cutover-decoy-${suffix}"
target_volume="absolutejs-witness-cutover-pg19-${suffix}"
secrets_volume="absolutejs-witness-cutover-secrets-${suffix}"
token=synthetic-backup-token

cleanup() {
	docker rm --force "${witness_container}" "${source_container}" \
		"${decoy_container}" "${target_container}" >/dev/null 2>&1 || true
	docker volume rm "${source_volume}" "${decoy_volume}" "${target_volume}" \
		"${secrets_volume}" >/dev/null 2>&1 || true
	docker network rm "${network}" >/dev/null 2>&1 || true
	rm -rf "${root}"
}
trap cleanup EXIT HUP INT TERM

bun witness/tests/create-backup-restore-fixture.ts "${root}"
bun witness/tests/postgres-cutover-checkpoints.ts requests "${root}" 4
chown 0:0 "${root}" "${root}/witness.env"
chmod 0711 "${root}"
chmod 0600 "${root}/witness.env"
cat >"${root}/deployment.env" <<EOF
EVIDENCE_WITNESS_IMAGE=${image}
WITNESS_RUNTIME_ENV_FILE=${root}/witness.env
EOF
chmod 0600 "${root}/deployment.env"

for postgres_image in "${source_postgres_image}" "${target_postgres_image}"; do
	docker image inspect "${postgres_image}" >/dev/null 2>&1 ||
		docker pull "${postgres_image}" >/dev/null
done

ready() {
	local container=$1
	for _ in {1..60}; do
		if docker exec "${container}" sh -ceu \
			'PGPASSWORD="$POSTGRES_PASSWORD" exec psql --host 127.0.0.1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --tuples-only --no-align --set ON_ERROR_STOP=1 --command "SELECT 1;"' \
			>/dev/null 2>&1; then
			return
		fi
		sleep 1
	done
	docker logs "${container}" >&2
	return 1
}
healthy() {
	for _ in {1..60}; do
		if docker exec "${witness_container}" wget --quiet --output-document=/dev/null \
			http://127.0.0.1:3443/health >/dev/null 2>&1; then
			return
		fi
		sleep 1
	done
	docker logs "${witness_container}" >&2
	return 1
}
checkpoint() {
	docker cp "${root}/request-$1.json" "${witness_container}:/tmp/request.json" >/dev/null
	docker exec "${witness_container}" wget --quiet --output-document=/dev/null \
		--header "authorization: Bearer ${token}" \
		--header 'content-type: application/json' \
		--post-file /tmp/request.json \
		http://127.0.0.1:3443/v1/checkpoints
}
status() {
	docker exec "${witness_container}" wget --quiet --output-document=- \
		--header "authorization: Bearer ${token}" \
		http://127.0.0.1:3443/v1/status >"$1"
}
start_postgres() {
	local container=$1 volume=$2 postgres_image=$3 pgdata=$4 alias=${5:-}
	docker run --detach --name "${container}" --pull never \
		--network "${network}" ${alias:+--network-alias "${alias}"} \
		--env-file "${root}/witness.env" --env PGDATA="${pgdata}" \
		--mount "type=volume,source=${volume},target=/var/lib/postgresql" \
		"${postgres_image}" >/dev/null
	ready "${container}"
}
cutover() {
	EVIDENCE_WITNESS_DEPLOYMENT_ENVIRONMENT=${root}/deployment.env \
	EVIDENCE_WITNESS_COMPOSE_FILE=${compose} \
	EVIDENCE_WITNESS_CONTAINER=${witness_container} \
	EVIDENCE_WITNESS_SOURCE_POSTGRES_CONTAINER=$1 \
	EVIDENCE_WITNESS_TARGET_VOLUME=${target_volume} \
		bash witness/deploy/single-host/absolutejs-evidence-witness-postgres-cutover \
		"${root}/backup.tar"
}
backup() {
	EVIDENCE_WITNESS_DEPLOYMENT_ENVIRONMENT=${root}/deployment.env \
	EVIDENCE_WITNESS_CONTAINER=${witness_container} \
	EVIDENCE_WITNESS_POSTGRES_CONTAINER=$1 \
		bash witness/deploy/single-host/absolutejs-evidence-witness-backup-create "$2"
}

docker network create --internal "${network}" >/dev/null
docker volume create "${secrets_volume}" >/dev/null
docker run --rm --network none --user 0:0 --entrypoint sh \
	--mount "type=volume,source=${secrets_volume},target=/var/lib/absolutejs" \
	"${image}" -ceu 'install -d -o 65532 -g 65532 -m 0700 /var/lib/absolutejs'

# A PostgreSQL 18 witness with three real checkpoints.
docker volume create "${source_volume}" >/dev/null
start_postgres "${source_container}" "${source_volume}" \
	"${source_postgres_image}" /var/lib/postgresql/18/docker postgres
docker run --detach --name "${witness_container}" --pull never \
	--user 65532:65532 --network "${network}" \
	--env-file "${root}/witness.env" --env PORT=3443 \
	--mount "type=volume,source=${secrets_volume},target=/var/lib/absolutejs" \
	"${image}" >/dev/null
healthy
for size in 1 2 3; do checkpoint "${size}"; done
status "${root}/status-18.json"
bun witness/tests/postgres-cutover-checkpoints.ts verify "${root}/status-18.json" "${root}/request-3.json"
backup "${source_container}" "${root}/backup.tar"

# Refusals: the witness still running, then the wrong database.
if cutover "${source_container}" 2>"${root}/refusal.log"; then
	echo "cutover ran while the witness could still write" >&2
	exit 1
fi
grep -q "stop the witness container" "${root}/refusal.log"
docker stop "${witness_container}" >/dev/null
docker volume create "${decoy_volume}" >/dev/null
start_postgres "${decoy_container}" "${decoy_volume}" \
	"${source_postgres_image}" /var/lib/postgresql/18/docker
docker exec "${decoy_container}" sh -ceu \
	'exec psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 --command "CREATE TABLE absolute_vulnerability_evidence_witness_observations (subject TEXT NOT NULL, log_size INTEGER NOT NULL, log_head VARCHAR(71) NOT NULL, observed_at TIMESTAMPTZ NOT NULL, receipt JSONB NOT NULL, witness_key_id TEXT NOT NULL, PRIMARY KEY (subject, log_size));"' \
	>/dev/null
if cutover "${decoy_container}" 2>"${root}/refusal.log"; then
	echo "cutover accepted a database with fewer observations than its backup" >&2
	exit 1
fi
grep -q "fewer than the verified backup" "${root}/refusal.log"
if docker volume inspect "${target_volume}" >/dev/null 2>&1; then
	echo "a refused cutover left its target volume behind" >&2
	exit 1
fi
docker rm --force "${decoy_container}" >/dev/null

# The cutover, then the witness on PostgreSQL 19.
cutover "${source_container}" >"${root}/cutover.json"
grep -q '"sourceMajor":18,"targetMajor":19,"observations":3,' "${root}/cutover.json"
if cutover "${source_container}" 2>"${root}/refusal.log"; then
	echo "cutover overwrote a target volume that already exists" >&2
	exit 1
fi
grep -q "already exists" "${root}/refusal.log"
docker rm --force "${source_container}" >/dev/null
start_postgres "${target_container}" "${target_volume}" \
	"${target_postgres_image}" "${target_pgdata}" postgres
docker start "${witness_container}" >/dev/null
healthy
status "${root}/status-19.json"
bun witness/tests/postgres-cutover-checkpoints.ts verify "${root}/status-19.json" "${root}/request-3.json"
diff <(jq -S .latestCheckpoint "${root}/status-18.json") \
	<(jq -S .latestCheckpoint "${root}/status-19.json")
diff <(jq -S .registry "${root}/status-18.json") \
	<(jq -S .registry "${root}/status-19.json")

# Continuity: a new checkpoint, kept across a PostgreSQL restart.
checkpoint 4
docker restart "${target_container}" >/dev/null
ready "${target_container}"
docker restart "${witness_container}" >/dev/null
healthy
status "${root}/status-restarted.json"
bun witness/tests/postgres-cutover-checkpoints.ts verify "${root}/status-restarted.json" "${root}/request-4.json"

# A full backup and restore from PostgreSQL 19.
backup "${target_container}" "${root}/backup-19.tar"
EVIDENCE_WITNESS_DEPLOYMENT_ENVIRONMENT=${root}/deployment.env \
EVIDENCE_WITNESS_COMPOSE_FILE=${compose} \
	bash witness/deploy/single-host/absolutejs-evidence-witness-restore-verify \
	"${root}/backup-19.tar" >"${root}/verification-19.json"
grep -q '"contract":"absolutejs.vulnerability-evidence-witness-backup-verification/v1"' \
	"${root}/verification-19.json"

echo witness-postgres19-cutover-ok
