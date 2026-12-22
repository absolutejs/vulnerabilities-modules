#!/usr/bin/env bash
set -euo pipefail

image="cgr.dev/chainguard/postgres@sha256:a30f02b4f5377021cdc8c6a1f312d214afb51e90c63d1cd73c8462b33eaf3622"
suffix="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
container="absolutejs-witness-postgres19-${suffix}"
volume="absolutejs-witness-postgres19-${suffix}"

cleanup() {
  docker rm --force "$container" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker pull "$image" >/dev/null
fi
docker volume create "$volume" >/dev/null

start_postgres() {
  docker run --detach \
    --name "$container" \
    --pull never \
    --env POSTGRES_DB=witness_persistence_test \
    --env POSTGRES_USER=witness_test \
    --env POSTGRES_PASSWORD=synthetic-regression-only \
    --env PGDATA=/var/lib/postgresql/19/docker --mount "type=volume,source=${volume},target=/var/lib/postgresql" \
    "$image" >/dev/null

  # Ready means the final server answers over TCP: the socket-only server
  # that initializes a fresh volume stops again right after.
  for _ in {1..30}; do
    if docker exec --env PGPASSWORD=synthetic-regression-only "$container" psql \
      --host 127.0.0.1 \
      --username witness_test \
      --dbname witness_persistence_test \
      --tuples-only \
      --no-align \
      --set ON_ERROR_STOP=1 \
      --command "SELECT 1;" >/dev/null 2>&1; then
      return
    fi
    sleep 1
  done

  docker logs "$container"
  return 1
}

start_postgres
major="$({
  docker exec "$container" psql \
    --username witness_test \
    --dbname witness_persistence_test \
    --tuples-only \
    --no-align \
    --set ON_ERROR_STOP=1 \
    --command "SELECT current_setting('server_version_num')::int / 10000;"
} | tr -d '[:space:]')"
test "$major" = "19"
docker exec "$container" psql \
  --username witness_test \
  --dbname witness_persistence_test \
  --set ON_ERROR_STOP=1 \
  --command "CREATE TABLE persistence_canary (value text NOT NULL); INSERT INTO persistence_canary VALUES ('synthetic-canary');" \
  >/dev/null
docker rm --force "$container" >/dev/null

start_postgres
count="$({
  docker exec "$container" psql \
    --username witness_test \
    --dbname witness_persistence_test \
    --tuples-only \
    --no-align \
    --set ON_ERROR_STOP=1 \
    --command "SELECT count(*) FROM persistence_canary WHERE value = 'synthetic-canary';"
} | tr -d '[:space:]')"

test "$count" = "1"
