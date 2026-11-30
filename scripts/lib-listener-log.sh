#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Counts the lines of the harness listener's container log ($LST) that match an extended regular expression.
# A log that cannot be read is an error (status 2, nothing on stdout), never a count of zero: zero would read as
# "nothing connected". grep's own "no match" status (1) is a legitimate zero.
listener_count() {
  local log
  if ! log="$(docker logs "$LST" 2>&1)"; then
    echo "FAIL: cannot read the harness listener log ($LST)" >&2
    return 2
  fi
  printf '%s\n' "$log" | grep -cE "$1" || [ "$?" = 1 ]
}
