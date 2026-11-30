#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# An exclusive, non-blocking host lock for the scripts that own fixed docker names and ports (two runs on one host
# would tear down each other's network and read each other's logs). `mkdir` is atomic; the owner's pid is kept inside
# so a lock left by a dead process is taken over. A second run fails at once with a message; it never waits.
#   source scripts/lib-lock.sh; acquire_lock <name>; ...; release_lock   (call release_lock from the EXIT trap)
WITAN_HELD_LOCKS="${WITAN_HELD_LOCKS:-}"

acquire_lock() {
  local dir="${WITAN_LOCK_DIR:-${TMPDIR:-/tmp}}/witan-$1.lock" pid
  if mkdir "$dir" 2>/dev/null; then
    echo "$$" >"$dir/pid"
    WITAN_HELD_LOCKS="$WITAN_HELD_LOCKS $dir"
    return 0
  fi
  pid="$(cat "$dir/pid" 2>/dev/null || true)"
  if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then # the owner is gone: take the lock over
    rm -rf "$dir"
    if mkdir "$dir" 2>/dev/null; then
      echo "$$" >"$dir/pid"
      WITAN_HELD_LOCKS="$WITAN_HELD_LOCKS $dir"
      return 0
    fi
    pid="another process that took it first"
  fi
  echo "another $1 run is in progress on this host (owner: ${pid:-unknown}, lock $dir); wait for it to finish" >&2
  return 1
}

release_lock() {
  local dir
  for dir in $WITAN_HELD_LOCKS; do
    if [ "$(cat "$dir/pid" 2>/dev/null || true)" = "$$" ]; then rm -rf "$dir"; fi
  done
  WITAN_HELD_LOCKS=""
}
