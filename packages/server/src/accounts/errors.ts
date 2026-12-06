// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/** The key service is not serving, or the keyring did not answer: an outage, not an integrity problem (REQ-CRYPT-034). No integrity alert. */
export class KeyServiceDown extends Error {
  constructor() {
    super("the key service is not serving");
  }
}

/** A person record that fails to open, is of an unknown format, has the wrong generation or fails shape validation. Carries no value of the record. */
export class RecordUnreadable extends Error {
  constructor() {
    super("the person record cannot be opened");
  }
}
