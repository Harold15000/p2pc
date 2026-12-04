// SPDX-License-Identifier: Apache-2.0
//
// Build of the web app (H2 spec §9). See README.md for the build-time settings.

import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.ts", "src/**/*.test.tsx", "build/**/*.test.ts", "scripts/**/*.test.ts", "test/**/*.test.ts"],
    environment: "node",
  },
});
