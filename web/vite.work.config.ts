// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

import { defineConfig, mergeConfig } from "vite";
import shared from "./vite.config.ts";

export default mergeConfig(
  shared,
  defineConfig({
    root: "work",
    publicDir: false,
    build: { outDir: "../dist-work", emptyOutDir: true },
    base: "./",
  }),
);
