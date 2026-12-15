// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Button, Group, Stack, Text } from "@mantine/core";
import { useLayoutEffect, useRef, useState } from "react";
import type { EquipmentLabel } from "./api.schema";
import { guardCan } from "./guard-client";
import { type View, useLanguage } from "./equipment";

export type EquipmentNfc = {
  read: (
    request: string,
    siteId: string,
    enrollment?: string,
  ) => Promise<{ digest: string }>;
  cancel: (request: string) => Promise<void>;
};

async function camera(video: HTMLVideoElement, signal: AbortSignal) {
  const stream = await navigator.mediaDevices.getUserMedia({
    video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 } },
    audio: false,
  });
  const stop = () => {
    stream.getTracks().forEach((t) => t.stop());
    if (video.srcObject === stream) video.srcObject = null;
  };
  if (signal.aborted) {
    stop();
    throw Error();
  }
  signal.addEventListener("abort", stop, { once: true });
  video.srcObject = stream;
  await video.play();
  const reader = await import("./equipment-reader");
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
  try {
    while (!signal.aborted) {
      const scale = Math.min(
        1,
        1440 / Math.max(video.videoWidth, video.videoHeight),
      );
      canvas.width = Math.floor(video.videoWidth * scale);
      canvas.height = Math.floor(video.videoHeight * scale);
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const result = await reader.decodeLabel(
        ctx.getImageData(0, 0, canvas.width, canvas.height),
      );
      if (result) return result;
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    throw Error();
  } finally {
    canvas.width = 0;
    reader.disposeReader();
  }
}

export function EquipmentScan({
  view,
  nfc,
  select,
  reload,
}: {
  view: View;
  nfc?: EquipmentNfc;
  select: (label?: EquipmentLabel) => void;
  reload: () => Promise<View | undefined>;
}) {
  const l = useLanguage();
  const [mode, setMode] = useState<"camera" | "nfc">();
  const [repeat, compare] = useState<string>();
  const [failed, fail] = useState(false);
  const video = useRef<HTMLVideoElement>(null);
  const active = useRef<AbortController | null>(null);
  function cancel() {
    compare(undefined);
    active.current?.abort();
    active.current = null;
    setMode(undefined);
  }
  useLayoutEffect(() => {
    function hide() {
      if (document.hidden) cancel();
    }
    document.addEventListener("visibilitychange", hide);
    window.addEventListener("pagehide", cancel);
    return () => {
      document.removeEventListener("visibilitychange", hide);
      window.removeEventListener("pagehide", cancel);
      active.current?.abort();
    };
  }, []);
  async function start(method: "camera" | "nfc" | "register") {
    if (active.current || !view.labelScope) return;
    select();
    fail(false);
    compare(undefined);
    setMode(method === "register" ? "nfc" : method);
    const attempt = new AbortController();
    active.current = attempt;
    const { signal } = attempt;
    let firstRead: string | undefined;
    const timeout = setTimeout(() => {
      if (!signal.aborted) {
        cancel();
        fail(true);
      }
    }, 20000);
    try {
      let kind: string, digest: string;
      if (method === "camera") {
        const result = await camera(video.current!, signal);
        kind = result.kind;
        const hash = await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(
            view.labelScope + "/" + kind + "/" + result.value,
          ),
        );
        digest = Array.from(new Uint8Array(hash), (b) =>
          b.toString(16).padStart(2, "0"),
        ).join("");
      } else {
        const request = crypto.randomUUID();
        signal.addEventListener(
          "abort",
          () => void nfc!.cancel(request).catch(() => {}),
          { once: true },
        );
        kind = "nfc";
        digest = (
          await nfc!.read(
            request,
            view.labelScope,
            method === "register" ? (repeat ?? "initial") : undefined,
          )
        ).digest;
        if (method === "register") {
          signal.throwIfAborted();
          if (!digest || (repeat && digest !== repeat)) throw Error();
          if (!repeat) firstRead = digest;
          return;
        }
      }
      signal.throwIfAborted();
      const current = await reload();
      signal.throwIfAborted();
      if (document.hidden || !current || current.labelScope !== view.labelScope)
        throw Error();
      const hits = current.labels?.filter(
        (x) => x.kind === kind && x.digest === digest,
      );
      const match = hits?.[0];
      if (
        !match ||
        hits!.length !== 1 ||
        match.ends != null ||
        Number(match.starts) > Number(current.now) ||
        !current.items.some((i) => i.id === match.item) ||
        !view.labels?.some(
          (x) =>
            x.id === match.id &&
            x.item === match.item &&
            x.digest === digest &&
            x.kind === kind,
        )
      )
        throw Error();
      select(match);
    } catch {
      if (!signal.aborted) fail(true);
    } finally {
      clearTimeout(timeout);
      if (!signal.aborted) {
        cancel();
        compare(firstRead);
      }
    }
  }
  return (
    <Stack gap="xs">
      <Group>
        {mode ? (
          <Button variant="default" onClick={cancel}>
            {l("Scan abbrechen", "Cancel scan")}
          </Button>
        ) : (
          <>
            <Button variant="light" onClick={() => void start("camera")}>
              {l("QR / Barcode scannen", "Scan QR / barcode")}
            </Button>
            {nfc &&
              view.validForMillis == null &&
              guardCan(view.permissions, 45) && (
                <Button
                  variant="default"
                  onClick={() => void start("register")}
                >
                  {repeat
                    ? l("UID erneut lesen", "Read UID again")
                    : l("UID für Verwaltung lesen", "Read UID for setup")}
                </Button>
              )}
            {nfc && (
              <Button variant="light" onClick={() => void start("nfc")}>
                {l("NFC lesen", "Read NFC")}
              </Button>
            )}
          </>
        )}
      </Group>
      <video
        hidden={mode !== "camera"}
        ref={video}
        playsInline
        muted
        style={{ width: "100%", maxHeight: "40vh" }}
      />
      {mode && (
        <Text role="status">
          {mode === "nfc"
            ? l(
                "Ein statisches NFC-Etikett anhalten.",
                "Present one static NFC tag.",
              )
            : l(
                "Nur ein Kennzeichen ins Bild halten.",
                "Show one label at a time.",
              )}
        </Text>
      )}
      {repeat && (
        <Alert>
          {l(
            "Etikett entfernen, dann erneut lesen. Bei Übereinstimmung die UID in der Online-Verwaltung eintragen.",
            "Remove tag, then read it again. If it matches, enter the UID in online administration.",
          )}
        </Alert>
      )}
      {failed && (
        <Alert role="alert">
          {l(
            "Kennzeichen nicht eindeutig lesbar oder nicht zugeordnet. Erneut versuchen oder manuell wählen.",
            "Label unreadable, ambiguous or unassigned. Retry or select manually.",
          )}
        </Alert>
      )}
      <Text size="sm">
        {l(
          "Gegenstand vor der Buchung prüfen. Kennzeichen sind kopierbar.",
          "Check the item before recording. Labels can be copied.",
        )}
      </Text>
      {view.validForMillis != null && (
        <Text size="sm">
          {l(
            "Offline-Bestand. Ein Austausch kann noch fehlen.",
            "Offline stock. Recent replacements may be missing.",
          )}
        </Text>
      )}
    </Stack>
  );
}
