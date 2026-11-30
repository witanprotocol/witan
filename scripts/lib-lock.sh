#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# An exclusive, non-blocking host lock for the scripts that own fixed docker names and ports (two runs on one host
# would tear down each other's network and read each other's logs). The lock is a Docker network named
# witan-<name>-lock: `docker network create` is atomic per daemon, so the lock lives where the containers live, with
# no file path and no pid. A second run fails at once; it never waits. A lock left by a run that died is reported with
# the command that removes it and is never taken over automatically: only a person can tell it is stale.
# The lock relies on network names being unique, which Docker Engine enforces from 25.0.3 (older engines allow
# several networks with one name), so older engines are refused.
#   source scripts/lib-lock.sh; acquire_lock <name>; trap release_lock EXIT; ...
# Set the trap on the line right after acquire_lock, so no failure between the two can leave the lock behind.
WITAN_MIN_DOCKER="25.0.3"
WITAN_HELD_LOCKS="${WITAN_HELD_LOCKS:-}"

acquire_lock() {
  local net="witan-$1-lock" err ver
  # Fail closed: the lock is only safe on an engine known to enforce unique network names, so a version that cannot be
  # read or parsed refuses the lock too.
  ver="$(docker version --format '{{.Server.Version}}' 2>&1)" || { echo "could not read the Docker Engine version (docker version failed): $ver" >&2; return 1; }
  ver="${ver%%-*}"
  if ! [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "could not read or parse the Docker Engine version (got '${ver}'): refusing the host lock, which needs Docker Engine $WITAN_MIN_DOCKER or newer." >&2
    return 1
  fi
  if [ "$(printf '%s\n%s\n' "$WITAN_MIN_DOCKER" "$ver" | sort -V | head -n1)" != "$WITAN_MIN_DOCKER" ]; then
    echo "Docker Engine $ver is older than $WITAN_MIN_DOCKER: the host lock relies on unique network names, which older engines do not enforce. Upgrade Docker." >&2
    return 1
  fi
  if err="$(docker network create "$net" 2>&1 >/dev/null)"; then
    WITAN_HELD_LOCKS="$WITAN_HELD_LOCKS $net"
    return 0
  fi
  if docker network inspect "$net" >/dev/null 2>&1; then
    echo "another $1 run is in progress on this host, or an earlier one died without releasing the lock (docker network $net)." >&2
    echo "If no run is in progress, remove the lock yourself: docker network rm $net" >&2
  else
    echo "could not take the $1 lock (docker network create $net failed): $err" >&2
  fi
  return 1
}

release_lock() {
  local net
  for net in $WITAN_HELD_LOCKS; do docker network rm "$net" >/dev/null 2>&1 || true; done
  WITAN_HELD_LOCKS=""
}
