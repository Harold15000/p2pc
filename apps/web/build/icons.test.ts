// SPDX-License-Identifier: Apache-2.0

import { crc32, inflateSync } from "node:zlib";

import { describe, expect, it } from "vitest";

import { iconPng } from "./icons";

/** Reads an 8-bit RGBA PNG without filters, checking every chunk's CRC. */
function decode(png: Uint8Array): { width: number; height: number; pixel(x: number, y: number): number[] } {
  const bytes = Buffer.from(png);
  expect([...bytes.subarray(0, 8)]).toEqual([137, 80, 78, 71, 13, 10, 26, 10]);
  let at = 8;
  let width = 0;
  let height = 0;
  const idat: Buffer[] = [];
  while (at < bytes.length) {
    const length = bytes.readUInt32BE(at);
    const type = bytes.toString("latin1", at + 4, at + 8);
    const data = bytes.subarray(at + 8, at + 8 + length);
    expect(bytes.readUInt32BE(at + 8 + length), type).toBe(crc32(bytes.subarray(at + 4, at + 8 + length)));
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      expect([...data.subarray(8)]).toEqual([8, 6, 0, 0, 0]);
    }
    if (type === "IDAT") idat.push(data);
    at += 12 + length;
  }
  const raw = inflateSync(Buffer.concat(idat));
  expect(raw.length).toBe(height * (width * 4 + 1));
  return {
    width,
    height,
    pixel(x, y) {
      const row = y * (width * 4 + 1);
      expect(raw[row]).toBe(0);
      return [...raw.subarray(row + 1 + x * 4, row + 5 + x * 4)];
    },
  };
}

describe("iconPng", () => {
  it("draws the icon at its size, with the mark in the middle and transparent corners", () => {
    const icon = decode(iconPng(192, "any"));
    expect([icon.width, icon.height]).toEqual([192, 192]);
    expect(icon.pixel(0, 0)[3]).toBe(0);
    expect(icon.pixel(96, 96)).toEqual([255, 255, 255, 255]);
  });

  it("fills a maskable or home screen icon to its edges, which the system rounds itself", () => {
    const icon = decode(iconPng(180, "full"));
    expect([icon.width, icon.height]).toEqual([180, 180]);
    expect(icon.pixel(0, 0)[3]).toBe(255);
    expect(icon.pixel(179, 179)[3]).toBe(255);
    expect(icon.pixel(90, 90)).toEqual([255, 255, 255, 255]);
  });

  it("is the same bytes in every build", () => {
    expect(iconPng(48, "any")).toEqual(iconPng(48, "any"));
  });
});
