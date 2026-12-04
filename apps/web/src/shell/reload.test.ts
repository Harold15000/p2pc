// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { reloadForUpdate } from "./reload";

function memoryStorage(): Pick<Storage, "getItem" | "setItem"> {
  const items = new Map<string, string>();
  return {
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => void items.set(key, value),
  };
}

describe("reloadForUpdate (§14.3: a web app too old reloads to update)", () => {
  it("reloads once for a minimum version", () => {
    const storage = memoryStorage();
    let reloads = 0;
    expect(reloadForUpdate(storage, "0.3.0", () => reloads++)).toBe(true);
    expect(reloadForUpdate(storage, "0.3.0", () => reloads++)).toBe(false);
    expect(reloads).toBe(1);
  });

  it("reloads again for a higher minimum", () => {
    const storage = memoryStorage();
    let reloads = 0;
    reloadForUpdate(storage, "0.3.0", () => reloads++);
    expect(reloadForUpdate(storage, "0.4.0", () => reloads++)).toBe(true);
    expect(reloads).toBe(2);
  });

  it("does not reload when it cannot remember having done so", () => {
    const broken = {
      getItem: () => null,
      setItem: () => {
        throw new Error("storage disabled");
      },
    };
    let reloads = 0;
    expect(reloadForUpdate(broken, "0.3.0", () => reloads++)).toBe(false);
    expect(reloads).toBe(0);
  });
});
