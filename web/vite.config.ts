// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { defineConfig } from "vite";

export default defineConfig({
  build: {
    target: "es2023",
    // The browser-only application has no React Server Component boundary.
    rolldownOptions: { checks: { moduleLevelDirective: false } },
  },
});
