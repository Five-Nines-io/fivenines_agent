#!/bin/sh
# Real MySQL and PostgreSQL servers for the tests that need one
# (tests/test_mysql_integration.py, tests/test_postgresql_integration.py).
#
#   test-databases.sh start DIR            starts both and returns at once
#   test-databases.sh run DIR COMMAND...   waits for both, then runs COMMAND
#                                          with what the tests read
#
# DIR is new, and holds the servers' logs and the passwords, made here for one
# run: no secret of the repository is needed, a fork's pull request runs this.
# A server that is not there is a failure that says why, never a skipped test.
# Nothing stops the servers, for the machine is thrown away after the job. On
# yours: docker rm -f test-mysql test-postgresql
set -u

# mysql:8.4 and postgres:16 on 2026-12-23, the same digests in both registries.
MYSQL=mysql@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea
POSTGRES=postgres@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084
MIRROR=public.ecr.aws/docker/library
# Below 32768: Linux lends the ports above to outgoing connections.
MYSQL_TCP=13306
POSTGRES_TCP=15432
# Seconds, for each of an image's two downloads, for its container to start and
# for the server in it to answer.
LIMIT=60

usage() {
  echo "usage: test-databases.sh start DIR | run DIR COMMAND..." >&2
  exit 2
}
[ "$#" -ge 2 ] || usage
MODE=$1
DIR=$2
shift 2

# Prints the name the image came under. The digest says it is the same one.
pull() {
  for ref in "$1" "$MIRROR/$1"; do
    if timeout -k 10 "$LIMIT" docker pull -q "$ref" >&2; then
      echo "$ref"
      return 0
    fi
    echo "$ref: not downloaded" >&2
  done
  return 1
}

# $1 name, $2 image, $3 the command that says the server answers, then the
# options of `docker run`. Leaves "ready" or "failed" in DIR.
serve() {
  name=$1
  image=$2
  ready=$3
  shift 3
  verdict=failed
  began=$(date +%s)
  if ! ref=$(pull "$image"); then
    echo "::error::$name: its image could not be downloaded, from Docker Hub nor from Amazon's mirror. The agent is not at fault: run the job again."
  elif ! timeout -k 5 "$LIMIT" docker run -d --pull=never --name "test-$name" "$@" "$ref"; then
    echo "::error::$name: its container could not be started, or not within ${LIMIT}s"
  else
    echo "$name: image here after $(($(date +%s) - began))s"
    began=$(date +%s)
    # shellcheck disable=SC2086
    while ! timeout -k 5 10 docker exec "test-$name" $ready > /dev/null 2>&1; do
      # Only a plain "false" is a server that stopped: docker may fail to say.
      why=
      if [ "$(timeout -k 5 10 docker inspect -f '{{.State.Running}}' "test-$name" 2>/dev/null)" = false ]; then
        why=stopped
      elif [ "$(($(date +%s) - began))" -ge "$LIMIT" ]; then
        why="did not answer within ${LIMIT}s"
      fi
      if [ -n "$why" ]; then
        echo "::error::$name: the server $why. Its log:"
        timeout -k 5 10 docker logs --tail 60 "test-$name" 2>&1
        began=
        break
      fi
      sleep 1
    done
    if [ -n "$began" ]; then
      echo "$name: answers after $(($(date +%s) - began))s"
      verdict=ready
    fi
  fi
  echo "$verdict" > "$DIR/$name.verdict"
}

case $MODE in
  start)
    mkdir -m 755 "$DIR" "$DIR/init" || exit 1
    # The server's own user writes its socket there.
    mkdir "$DIR/socket" && chmod 777 "$DIR/socket" || exit 1
    password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#password}" = 32 ] || { echo "no password could be made" >&2; exit 1; }
    # GitHub shows *** instead of it from here on, whatever prints it.
    echo "::add-mask::$password"
    (umask 077 && printf '%s' "$password" > "$DIR/password") || exit 1
    # An e and an o with an accent, in UTF-8: the collector must send them so.
    cat > "$DIR/init/accent.sql" << SQL
SET NAMES utf8mb4;
CREATE USER 'accent'@'%' IDENTIFIED BY '$(printf '\303\251\303\266')$password';
SQL
    # During its set-up each server answers on its socket only, so TCP is asked.
    MYSQL_ROOT_PASSWORD=$password
    POSTGRES_PASSWORD=$password
    export MYSQL_ROOT_PASSWORD POSTGRES_PASSWORD
    # `exec`, for dash keeps the output it had when a function is redirected, and
    # GitHub waits for a step until nothing holds its output.
    (exec > "$DIR/mysql.log" 2>&1 < /dev/null
      serve mysql "$MYSQL" "mysqladmin ping -h 127.0.0.1 --protocol=tcp" \
        -e MYSQL_ROOT_PASSWORD -p "127.0.0.1:$MYSQL_TCP:3306" \
        -v "$DIR/socket:/var/run/mysqld" -v "$DIR/init:/docker-entrypoint-initdb.d:ro") &
    (exec > "$DIR/postgresql.log" 2>&1 < /dev/null
      serve postgresql "$POSTGRES" "pg_isready -h 127.0.0.1" \
        -e POSTGRES_PASSWORD -p "127.0.0.1:$POSTGRES_TCP:5432") &
    ;;
  run)
    [ "$#" -gt 0 ] || usage
    # Two downloads, a start and an answer, and the time each takes to be stopped.
    waited=0
    while [ ! -s "$DIR/mysql.verdict" ] || [ ! -s "$DIR/postgresql.verdict" ]; do
      [ "$waited" -lt "$((LIMIT * 4 + 90))" ] || break
      sleep 1
      waited=$((waited + 1))
    done
    echo "waited ${waited}s for the servers"
    status=0
    for name in mysql postgresql; do
      cat "$DIR/$name.log"
      if [ "$(cat "$DIR/$name.verdict" 2>/dev/null)" != ready ]; then
        echo "::error::$name is not there: its tests did not run"
        status=1
      fi
    done
    [ "$status" = 0 ] || exit 1
    password=$(cat "$DIR/password") || exit 1
    RUN_MYSQL_INTEGRATION=1 MYSQL_HOST=127.0.0.1 MYSQL_PORT=$MYSQL_TCP \
      MYSQL_USER=root MYSQL_PASSWORD=$password MYSQL_SOCKET=$DIR/socket/mysqld.sock \
      MYSQL_UTF8_USER=accent MYSQL_UTF8_PASSWORD=$(printf '\303\251\303\266')$password \
      RUN_PG_INTEGRATION=1 PG_HOST=127.0.0.1 PG_PORT=$POSTGRES_TCP \
      PG_USER=postgres PG_PASSWORD=$password \
      "$@"
    ;;
  *)
    usage
    ;;
esac
