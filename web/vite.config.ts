// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

import { defineConfig } from "vite";

export default defineConfig({
  build: {
    target: "es2023",
    // The browser-only application has no React Server Component boundary.
    rolldownOptions: { checks: { moduleLevelDirective: false } },
  },
});
