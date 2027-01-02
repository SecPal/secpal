// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import "@mantine/core/styles.css";
import { MantineProvider } from "@mantine/core";
import { createRoot } from "react-dom/client";
import { StrictMode } from "react";
import { translations } from "../src/i18n";
import { DocumentViewer } from "../src/document-viewer";

const authority = new AbortController();
const fixture = {
  authority,
  buffers: [] as Uint8Array[],
  copies: [] as string[],
  denied: false,
  holdCheck: false,
  hold: 0,
  release: undefined as (() => void) | undefined,
};
declare global {
  interface Window {
    viewerFixture: typeof fixture;
  }
}
window.viewerFixture = fixture;
Object.defineProperty(navigator, "clipboard", {
  value: { writeText: async (value: string) => fixture.copies.push(value) },
});
function raster(first: string) {
  const canvas = document.createElement("canvas");
  canvas.width = 200;
  canvas.height = 100;
  const context = canvas.getContext("2d")!;
  context.fillStyle = "white";
  context.fillRect(0, 0, 200, 100);
  context.fillStyle = "black";
  context.fillText(first, 10, 32, 40);
  context.fillText("<img>", 60, 32, 40);
  const image = context.getImageData(0, 0, 200, 100);
  return new Uint8Array(image.data.filter((_, i) => i % 4 !== 3));
}

const mode = location.hash;
const root = createRoot(document.getElementById("root")!);
void translations.then(() =>
  root.render(
    <StrictMode>
      <MantineProvider>
        <DocumentViewer
          name="Fixture"
          authority={authority.signal}
          close={() => {}}
          textAccess={
            mode === "#raster"
              ? undefined
              : {
                  read: true,
                  search: mode !== "#read",
                  select: mode !== "#read",
                  copy: mode === "#all",
                }
          }
          checkAccess={async () => {
            if (fixture.holdCheck)
              await new Promise<void>((resolve) => {
                fixture.release = resolve;
              });
            if (fixture.denied) throw new Error("denied");
          }}
          load={async (page) => {
            const first = page === 2 ? "Tür" : "Hof";
            const rgb = raster(first);
            fixture.buffers.push(rgb);
            if (fixture.hold === page)
              await new Promise<void>((resolve) => {
                fixture.release = resolve;
              });
            return {
              page,
              pageCount: 5,
              width: 200,
              height: 100,
              rgb,
              text:
                page === 1
                  ? undefined
                  : {
                      status: page === 2 ? "uncertain" : "recognized",
                      words: [
                        {
                          text: first,
                          order: 0,
                          left: 10,
                          top: 20,
                          width: 40,
                          height: 15,
                        },
                        {
                          text: "<img>",
                          order: 1,
                          left: 60,
                          top: 20,
                          width: 40,
                          height: 15,
                        },
                      ],
                    },
            };
          }}
        />
      </MantineProvider>
    </StrictMode>,
  ),
);
