// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { readFileSync } from "node:fs";
import { defineConfig } from "vite";

export default defineConfig({
  define: {
    EQUIPMENT_READER_BASE64: JSON.stringify(
      readFileSync(
        "node_modules/zxing-wasm/dist/reader/zxing_reader.wasm",
        "base64",
      ),
    ),
  },
  plugins: [
    {
      name: "equipment-reader-notices",
      generateBundle() {
        const license = readFileSync("node_modules/zxing-wasm/LICENSE", "utf8");
        const apache = readFileSync("../LICENSES/Apache-2.0.txt", "utf8");
        this.emitFile({
          type: "asset",
          fileName: "licenses/equipment-reader.txt",
          source:
            "zxing-wasm reader\n" +
            license +
            "\nZXing-C++ and ZXingWasm.cpp (Apache-2.0)\n" +
            apache,
        });
      },
    },
  ],
  build: {
    target: "es2023",
    // The browser-only application has no React Server Component boundary.
    rolldownOptions: { checks: { moduleLevelDirective: false } },
  },
});
