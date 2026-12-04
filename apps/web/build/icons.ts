// SPDX-License-Identifier: Apache-2.0
//
// The web app's icons, drawn by the build so that the repository holds no image files: two peers joined by a link,
// white on blue. An `any` icon is a rounded square on transparency. A `full` icon (maskable, Apple touch icon) fills
// its square, since the system cuts its own shape, and keeps the mark inside the maskable safe zone (a centred circle
// of 40% of the size).

import { crc32, deflateSync } from "node:zlib";

export type IconShape = "any" | "full";

const BACKGROUND = [0x1f, 0x4f, 0x8f] as const;
const FOREGROUND = [0xff, 0xff, 0xff] as const;
/** Samples per pixel along each axis, for smooth edges. */
const SAMPLES = 4;
const CORNER = 0.22;
const PEER_RADIUS = 0.115;
const PEERS: ReadonlyArray<readonly [number, number]> = [
  [0.32, 0.5],
  [0.68, 0.5],
];
const LINK_HALF_WIDTH = 0.035;

const SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

/** Whether (x, y), in units of the icon's size, is on the icon's background. */
function onBackground(x: number, y: number, shape: IconShape): boolean {
  if (shape === "full") return true;
  const cx = Math.min(Math.max(x, CORNER), 1 - CORNER);
  const cy = Math.min(Math.max(y, CORNER), 1 - CORNER);
  return (x - cx) ** 2 + (y - cy) ** 2 <= CORNER * CORNER;
}

function onMark(x: number, y: number): boolean {
  for (const [px, py] of PEERS) {
    if ((x - px) ** 2 + (y - py) ** 2 <= PEER_RADIUS * PEER_RADIUS) return true;
  }
  const [left, right] = [PEERS[0]?.[0] ?? 0, PEERS[1]?.[0] ?? 0];
  return x >= left && x <= right && Math.abs(y - 0.5) <= LINK_HALF_WIDTH;
}

function chunk(type: string, data: Uint8Array): Buffer {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(type, 4, "latin1");
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
  return Buffer.concat([head, data, crc]);
}

/** The icon as an 8-bit RGBA PNG of `size` × `size` pixels. */
export function iconPng(size: number, shape: IconShape): Uint8Array {
  const stride = size * 4 + 1;
  const raw = Buffer.alloc(size * stride);
  const total = SAMPLES * SAMPLES;
  for (let py = 0; py < size; py++) {
    raw[py * stride] = 0; // filter: none
    for (let px = 0; px < size; px++) {
      let background = 0;
      let mark = 0;
      for (let sy = 0; sy < SAMPLES; sy++) {
        for (let sx = 0; sx < SAMPLES; sx++) {
          const x = (px + (sx + 0.5) / SAMPLES) / size;
          const y = (py + (sy + 0.5) / SAMPLES) / size;
          if (!onBackground(x, y, shape)) continue;
          background++;
          if (onMark(x, y)) mark++;
        }
      }
      const at = py * stride + 1 + px * 4;
      if (background === 0) continue; // transparent black
      for (let c = 0; c < 3; c++) {
        const value = (mark * (FOREGROUND[c] ?? 0) + (background - mark) * (BACKGROUND[c] ?? 0)) / background;
        raw[at + c] = Math.round(value);
      }
      raw[at + 3] = Math.round((background / total) * 255);
    }
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header.set([8, 6, 0, 0, 0], 8); // 8 bits, RGBA, deflate, no filter method, no interlace
  return new Uint8Array(
    Buffer.concat([
      SIGNATURE,
      chunk("IHDR", header),
      chunk("IDAT", deflateSync(raw, { level: 9 })),
      chunk("IEND", new Uint8Array()),
    ]),
  );
}
