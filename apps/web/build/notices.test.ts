// SPDX-License-Identifier: Apache-2.0

import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { type Disk, type Notice, NoticeError, cargoNotices, noticesText, npmNotices, standardTexts } from "./notices";

const REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";
const STANDARD = new Map([
  ["MIT", "MIT License\n\nPermission is hereby granted, free of charge\n"],
  ["Apache-2.0", "Apache License\nVersion 2.0, January 2004\n"],
]);

/** Files on a pretend disk, by their path; a directory exists when a file is in it. */
function disk(files: Record<string, string>): Disk {
  return {
    list(dir) {
      const prefix = `${dir}/`;
      const names = Object.keys(files).filter((path) => path.startsWith(prefix));
      if (names.length === 0) throw new Error(`no directory ${dir}`);
      return names.map((path) => path.slice(prefix.length)).filter((name) => !name.includes("/"));
    },
    read(path) {
      const text = files[path];
      if (text === undefined) throw new Error(`no file ${path}`);
      return text;
    },
  };
}

function lockWith(packages: Record<string, Record<string, unknown>>): unknown {
  return { lockfileVersion: 3, packages: { "": { name: "p2pc-web", version: "0.1.0" }, ...packages } };
}

interface Crate {
  name: string;
  version: string;
  license?: string | null;
  authors?: string[];
  source?: string | null;
  deps?: Array<[string, Array<string | null>]>;
}

/** `cargo metadata` of the crates given, each a dependency of the kinds given (`null`: a normal one). */
function metadata(crates: Crate[]): unknown {
  const id = (name: string) => `${name}-id`;
  return {
    packages: crates.map((c) => ({
      id: id(c.name),
      name: c.name,
      version: c.version,
      license: c.license === undefined ? "MIT" : c.license,
      authors: c.authors ?? [],
      source: c.source === undefined ? REGISTRY : c.source,
      manifest_path: `/registry/${c.name}-${c.version}/Cargo.toml`,
    })),
    resolve: {
      nodes: crates.map((c) => ({
        id: id(c.name),
        deps: (c.deps ?? []).map(([name, kinds]) => ({
          pkg: id(name),
          dep_kinds: kinds.map((kind) => ({ kind, target: null })),
        })),
      })),
    },
  };
}

describe("npmNotices", () => {
  it("lists the packages the app ships, each with its license files, and not the dev tools", () => {
    const lock = lockWith({
      "node_modules/preact": { version: "11.2.0", license: "MIT" },
      "node_modules/@scope/lib": { version: "1.0.0", license: "ISC" },
      "node_modules/vite": { version: "8.0.0", license: "MIT", dev: true },
    });
    const files = disk({
      "/app/node_modules/preact/LICENSE": "﻿The MIT License (MIT)\r\n\r\nCopyright\r\n",
      "/app/node_modules/preact/README.md": "not a license",
      "/app/node_modules/@scope/lib/LICENSE.md": "ISC License\n",
      "/app/node_modules/vite/LICENSE.md": "MIT\n",
    });
    expect(npmNotices(lock, "/app", files, STANDARD)).toEqual([
      { name: "@scope/lib", version: "1.0.0", license: "ISC", authors: [], texts: [{ title: "LICENSE.md", text: "ISC License\n" }] },
      {
        name: "preact",
        version: "11.2.0",
        license: "MIT",
        authors: [],
        texts: [{ title: "LICENSE", text: "The MIT License (MIT)\n\nCopyright\n" }],
      },
    ]);
  });

  it("gives a package that ships no license file the standard text of each of its licenses", () => {
    const lock = lockWith({ "node_modules/bare": { version: "2.0.0", license: "MIT OR Apache-2.0" } });
    const [notice] = npmNotices(lock, "/app", disk({ "/app/node_modules/bare/index.js": "" }), STANDARD);
    expect(notice?.texts).toEqual([
      { title: "the standard text of MIT (the package ships no license file)", text: STANDARD.get("MIT") },
      { title: "the standard text of Apache-2.0 (the package ships no license file)", text: STANDARD.get("Apache-2.0") },
    ]);
  });

  it("fails on a package that ships no license file under a license with no standard text here", () => {
    const lock = lockWith({ "node_modules/odd": { version: "1.0.0", license: "WTFPL" } });
    const files = disk({ "/app/node_modules/odd/index.js": "" });
    expect(() => npmNotices(lock, "/app", files, STANDARD)).toThrow(NoticeError);
    expect(() => npmNotices(lock, "/app", files, STANDARD)).toThrow(/odd 1\.0\.0.*WTFPL/);
  });

  it("fails on a package without a license, or that is not installed", () => {
    const files = disk({ "/app/node_modules/none/LICENSE": "x" });
    const unlicensed = lockWith({ "node_modules/none": { version: "1.0.0" } });
    expect(() => npmNotices(unlicensed, "/app", files, STANDARD)).toThrow(/none 1\.0\.0/);
    const missing = lockWith({ "node_modules/gone": { version: "1.0.0", license: "MIT" } });
    expect(() => npmNotices(missing, "/app", files, STANDARD)).toThrow(/gone 1\.0\.0/);
  });
});

describe("cargoNotices", () => {
  const crates: Crate[] = [
    {
      name: "p2pc-device-wasm",
      version: "0.1.0",
      source: null,
      deps: [
        ["p2pc-device", [null]],
        ["iroh", [null]],
        ["cc", ["build"]],
        ["time", ["dev"]],
      ],
    },
    { name: "p2pc-device", version: "0.1.0", source: null, deps: [["bytes", [null]]] },
    { name: "iroh", version: "1.4.1", license: "MIT OR Apache-2.0", deps: [["bytes", ["build", null]]] },
    { name: "bytes", version: "1.10.0" },
    { name: "cc", version: "1.2.0" },
    { name: "time", version: "0.3.41" },
    { name: "unrelated", version: "1.0.0" },
  ];
  const files = disk({
    "/registry/iroh-1.4.1/LICENSE-MIT": "MIT text of iroh\n",
    "/registry/iroh-1.4.1/LICENSE-APACHE": "Apache text of iroh\n",
    "/registry/iroh-1.4.1/src/lib.rs": "",
    "/registry/bytes-1.10.0/LICENSE": "MIT text of bytes\n",
  });

  it("lists the crates the module is built from: normal dependencies, not build or dev ones, nor the workspace's", () => {
    expect(cargoNotices(metadata(crates), "p2pc-device-wasm", files, STANDARD)).toEqual([
      { name: "bytes", version: "1.10.0", license: "MIT", authors: [], texts: [{ title: "LICENSE", text: "MIT text of bytes\n" }] },
      {
        name: "iroh",
        version: "1.4.1",
        license: "MIT OR Apache-2.0",
        authors: [],
        texts: [
          { title: "LICENSE-APACHE", text: "Apache text of iroh\n" },
          { title: "LICENSE-MIT", text: "MIT text of iroh\n" },
        ],
      },
    ]);
  });

  it("names the authors of a crate that ships no license file, without their addresses", () => {
    const bare: Crate[] = [
      { name: "root", version: "0.1.0", source: null, deps: [["bare", [null]]] },
      { name: "bare", version: "2.0.0", license: "MIT/Apache-2.0", authors: ["A Team <team@example.invalid>", "B"] },
    ];
    const [notice] = cargoNotices(metadata(bare), "root", disk({ "/registry/bare-2.0.0/Cargo.toml": "" }), STANDARD);
    expect(notice).toMatchObject({ license: "MIT OR Apache-2.0", authors: ["A Team", "B"] });
    expect(notice?.texts.map((t) => t.text)).toEqual([STANDARD.get("MIT"), STANDARD.get("Apache-2.0")]);
  });

  it("fails when the module's crate is not in the metadata", () => {
    expect(() => cargoNotices(metadata(crates), "elsewhere", files, STANDARD)).toThrow(NoticeError);
  });
});

describe("noticesText", () => {
  const preact: Notice = {
    name: "preact",
    version: "11.2.0",
    license: "MIT",
    authors: [],
    texts: [{ title: "LICENSE", text: "The MIT License (MIT)\n" }],
  };
  const bare: Notice = {
    name: "bare",
    version: "2.0.0",
    license: "MIT",
    authors: ["A Team"],
    texts: [{ title: "the standard text of MIT (the package ships no license file)", text: "MIT License\n" }],
  };

  it("gives each package's name, version, SPDX license and license texts", () => {
    const text = noticesText({ npm: [preact], cargo: [bare] });
    expect(text).toContain("preact 11.2.0\nLicense: MIT\n");
    expect(text).toContain("--- LICENSE ---\n\nThe MIT License (MIT)\n");
    expect(text).toContain("bare 2.0.0\nLicense: MIT\nAuthors: A Team\n");
    expect(text).toContain("--- the standard text of MIT (the package ships no license file) ---\n\nMIT License\n");
    expect(text.indexOf("npm packages (1)")).toBeLessThan(text.indexOf("preact 11.2.0"));
    expect(text.indexOf("Rust crates (1)")).toBeLessThan(text.indexOf("bare 2.0.0"));
  });

  it("says so when the build has no WebAssembly module", () => {
    expect(noticesText({ npm: [preact], cargo: null })).toContain("This build has no WebAssembly module.");
  });
});

describe("standardTexts", () => {
  it("are SPDX's texts of the licenses a package without a license file may need here", () => {
    const texts = standardTexts(fileURLToPath(new URL("./licenses", import.meta.url)));
    expect([...texts.keys()].sort()).toEqual(["Apache-2.0", "MIT", "Unlicense"]);
    expect(texts.get("MIT")).toMatch(/^MIT License\n/);
    expect(texts.get("Apache-2.0")).toMatch(/Apache License\s+Version 2\.0, January 2004/);
    expect(texts.get("Unlicense")).toMatch(/^This is free and unencumbered software released into the public domain\./);
  });
});
