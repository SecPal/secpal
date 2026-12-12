// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

export default {
  secpal: {
    input: {
      target: "../src/SecPal/obj/SecPal.json",
      filters: {
        operationIds: ["GetInstallation"],
        includeUnreferencedSchemas: true,
      },
    },
    output: {
      target: "./src/api.installation.ts",
      client: "fetch",
      schemas: { path: "./src/api.schema.ts", mode: "single" },
      override: { useTypeOverInterfaces: true },
    },
  },
};
