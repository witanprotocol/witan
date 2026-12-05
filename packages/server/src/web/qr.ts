// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The QR code of an `otpauth://` URI, made in this process (REQ-CRYPT-111 item 6, REQ-SEC-073 item 4): the encoder is `uqr` (MIT, no dependencies), and the
// picture is an inline SVG built from the modules by `moduleSvg`. No outside service, no script, no `data:` image.
import { encode } from "uqr";
import { moduleSvg, type Html } from "./html.js";

/** The URI's QR code as markup. Error correction M; two modules of quiet zone. */
export function qrSvg(text: string, label: string): Html {
  return moduleSvg(encode(text, { ecc: "M", border: 2 }).data, label);
}
