// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  use: {
    baseURL: process.env.SECPAL_TEST_URL ?? "http://127.0.0.1:8080",
    ...devices["Desktop Chrome"],
    ignoreHTTPSErrors:
      process.env.SECPAL_TEST_URL?.startsWith("https://") ?? false,
  },
  projects: [
    { name: "desktop" },
    {
      name: "mobile",
      use: { ...devices["Pixel 7"], viewport: { width: 360, height: 800 } },
    },
  ],
});
