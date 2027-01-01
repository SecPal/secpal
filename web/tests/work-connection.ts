// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Page } from "@playwright/test";

// Model the WebView's network indicator separately from Android's default
// network. Clearing Playwright's offline mode alone restores the runner's
// own indicator, which is still offline in a network-isolated test build.
export async function webViewConnection(page: Page) {
  const devtools = await page.context().newCDPSession(page);
  return (offline: boolean) =>
    devtools.send("Network.overrideNetworkState", {
      offline,
      latency: 5,
      downloadThroughput: 5_000_000,
      uploadThroughput: 5_000_000,
      connectionType: offline ? "none" : "wifi",
    });
}
