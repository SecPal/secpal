// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, createTheme } from "@mantine/core";

export const theme = createTheme({
  primaryColor: "secpal",
  primaryShade: 7,
  autoContrast: true,
  components: {
    Alert: Alert.extend({
      // autoContrast only applies to filled alerts. The orange label on
      // the default tinted background falls below 4.5:1 in light mode.
      styles: (_, { color, variant = "light" }) =>
        color === "orange" && variant === "light"
          ? {
              label: {
                color:
                  "light-dark(var(--mantine-color-text), var(--alert-color))",
              },
            }
          : {},
    }),
  },
  colors: {
    secpal: [
      "#eff8ff",
      "#d8eeff",
      "#b9e2f9",
      "#86c8ee",
      "#6bb6e8",
      "#4c9ee0",
      "#398ed9",
      "#1d6fa5",
      "#175785",
      "#123f63",
    ],
    dark: [
      "#fafafa",
      "#d4d4d8",
      "#a1a1aa",
      "#71717a",
      "#52525b",
      "#3f3f46",
      "#18181b",
      "#09090b",
      "#060608",
      "#000000",
    ],
  },
  defaultRadius: "md",
  focusRing: "auto",
  fontFamily: "system-ui, sans-serif",
  headings: { fontFamily: "system-ui, sans-serif" },
});
