// SPDX-License-Identifier: Apache-2.0
//
// A QR code as the app gives it (setup/flow.rs `QrView`: rows of `1` for a dark module and `0` for a light one), drawn
// as one SVG path inside the quiet zone of 4 modules that a scanner needs. Dark on white in both colour schemes: a
// phone's camera reads it either way. The colours are SVG attributes, which the CSP's `style-src 'self'` allows.

import type { JSX } from "preact";

import type { QrView } from "../views";

/** The light border around the code, in modules (ISO/IEC 18004). */
const QUIET_ZONE = 4;

/** The path of the dark modules: one unit square for each `1`. */
export function qrPath(qr: QrView): string {
  let path = "";
  qr.rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (row[x] === "1") path += `M${x + QUIET_ZONE} ${y + QUIET_ZONE}h1v1h-1z`;
    }
  });
  return path;
}

export function Qr({ qr, label }: { qr: QrView; label: string }): JSX.Element {
  const size = qr.size + 2 * QUIET_ZONE;
  return (
    <svg class="pc-qr" role="img" aria-label={label} viewBox={`0 0 ${size} ${size}`}>
      <rect width={size} height={size} fill="#ffffff" />
      <path d={qrPath(qr)} fill="#000000" />
    </svg>
  );
}
