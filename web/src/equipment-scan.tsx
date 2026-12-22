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

// Wait for a newly presented frame. Polling a stalled video must never
// turn a single observation into a stable reading.
function nextFrame(video: HTMLVideoElement, signal: AbortSignal) {
  signal.throwIfAborted();
  return new Promise<void>((resolve, reject) => {
    const id = video.requestVideoFrameCallback(() => {
      signal.removeEventListener("abort", cancel);
      resolve();
    });
    function cancel() {
      video.cancelVideoFrameCallback(id);
      reject(signal.reason);
    }
    signal.addEventListener("abort", cancel, { once: true });
  });
}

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
  // Retain only the first candidate for this attempt. Loss of focus
  // restarts the stability check without forgetting conflicting evidence.
  let candidate: { kind: string; value: string } | undefined;
  let consecutive = 0;
  let since = 0;
  try {
    while (!signal.aborted) {
      const now = performance.now();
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
      signal.throwIfAborted();
      if (result) {
        if (
          candidate &&
          (candidate.kind !== result.kind || candidate.value !== result.value)
        )
          throw Error();
        candidate = result;
        if (!consecutive) since = now;
        if (++consecutive >= 4 && now - since >= 600) return result;
      } else {
        consecutive = 0;
      }
      await nextFrame(video, signal);
    }
    throw Error();
  } finally {
    canvas.width = 0;
    reader.disposeReader();
  }
}

async function digestFor(scope: string, kind: string, value: string) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(scope + "/" + kind + "/" + value),
  );
  return Array.from(new Uint8Array(hash), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

type Scan = {
  view: View;
  nfc?: EquipmentNfc;
} & (
  | {
      select: (label?: EquipmentLabel) => void;
      picking?: boolean;
      reload: () => Promise<View | undefined>;
      seal?: never;
    }
  | {
      seal: {
        kind: string;
        digest?: string;
        uid?: string;
        readTwice?: boolean;
        capture?: (value: string) => void;
        block: (reading: boolean) => void;
      };
    }
);

export function EquipmentScan(props: Scan) {
  const { view, nfc, seal } = props;
  const l = useLanguage();
  const [mode, setMode] = useState<"camera" | "nfc">();
  const [repeat, compare] = useState<string>();
  const [failed, fail] = useState<"camera" | "nfc">();
  const [matched, setMatched] = useState(false);
  const video = useRef<HTMLVideoElement>(null);
  const active = useRef<AbortController | null>(null);
  function finish(readFailed?: "camera" | "nfc") {
    if (active.current) {
      seal?.block(!!readFailed);
      fail(readFailed);
    }
    compare(undefined);
    active.current?.abort();
    active.current = null;
    setMode(undefined);
  }
  function cancel() {
    finish();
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
    if (seal) seal.block(true);
    else props.select();
    fail(undefined);
    setMatched(false);
    compare(undefined);
    const source = method === "register" ? "nfc" : method;
    setMode(source);
    const attempt = new AbortController();
    active.current = attempt;
    const { signal } = attempt;
    let firstRead: string | undefined;
    const timeout = setTimeout(() => {
      if (!signal.aborted) finish(source);
    }, 20000);
    try {
      let kind: string, digest: string, value: string | undefined;
      if (method === "camera") {
        const result = await camera(video.current!, signal);
        kind = result.kind;
        value = result.value;
        digest = await digestFor(view.labelScope, kind, value);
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
      if (seal) {
        const expected =
          seal.digest ??
          (seal.uid
            ? await digestFor(view.labelScope, "nfc", seal.uid)
            : undefined);
        signal.throwIfAborted();
        if (
          document.hidden ||
          kind !== seal.kind ||
          !digest ||
          (expected && expected !== digest) ||
          (!expected && kind === "nfc" && !seal.readTwice)
        )
          throw Error();
        if (
          seal.capture &&
          (view.labels?.some((x) => x.digest === digest) ||
            view.items.some((i) => i.seal?.digest === digest))
        )
          throw Error();
        if (seal.readTwice) {
          if (
            kind !== "nfc" ||
            !/^[0-9a-f]{64}$/.test(digest) ||
            (repeat && digest !== repeat)
          )
            throw Error();
          if (!repeat) {
            firstRead = digest;
            return;
          }
          seal.capture?.(digest);
          setMatched(true);
        } else if (value && seal.capture) seal.capture(value);
        else setMatched(true);
        return;
      }
      const current = await props.reload();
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
      props.select(match);
    } catch {
      if (!signal.aborted) finish(source);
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
            {seal?.kind !== "nfc" && (
              <Button variant="light" onClick={() => void start("camera")}>
                {l("QR / Barcode scannen", "Scan QR / barcode")}
              </Button>
            )}
            {!seal &&
              !props.picking &&
              nfc &&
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
            {nfc && (!seal || seal.kind === "nfc") && (
              <Button
                variant="light"
                disabled={
                  !!seal && !seal.digest && !seal.uid && !seal.readTwice
                }
                onClick={() => void start("nfc")}
              >
                {repeat && seal?.readTwice
                  ? l("NFC erneut lesen", "Read NFC again")
                  : l("NFC lesen", "Read NFC")}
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
                "Ein Kennzeichen vollständig zeigen. Andere Kennzeichen und Streifen abdecken. Kamera ruhig halten.",
                "Show one complete label. Cover other labels and stripes. Hold the camera steady.",
              )}
        </Text>
      )}
      {repeat && (
        <Alert>
          {seal?.readTwice
            ? l(
                "Plombe entfernen und für die zweite Lesung erneut anhalten.",
                "Remove the seal and present it again for a second read.",
              )
            : l(
                "Etikett entfernen, dann erneut lesen. Bei Übereinstimmung die UID in der Online-Verwaltung eintragen.",
                "Remove tag, then read it again. If it matches, enter the UID in online administration.",
              )}
        </Alert>
      )}
      {matched && (
        <Text role="status">
          {l(
            "Kennzeichen stimmt überein. Sichtprüfung separat durchführen.",
            "Label matches. Check the physical seal separately.",
          )}
        </Text>
      )}
      {failed && (
        <Alert role="alert">
          {seal
            ? l(
                "Lesefehler, falsche Plombe oder Kennzeichen bereits vergeben. Typ und Zuordnung prüfen.",
                "Read failed or seal does not match. Check the format and any existing label assignment.",
              )
            : l(
                "Kennzeichen nicht eindeutig lesbar oder nicht zugeordnet. Erneut versuchen oder manuell wählen.",
                "Label unreadable, ambiguous or unassigned. Retry or select manually.",
              )}
          {failed === "camera" && (
            <Text size="sm">
              {l(
                "Andere Kennzeichen und gestreifte Flächen im Bild abdecken.",
                "Cover other labels and striped surfaces in view.",
              )}
            </Text>
          )}
        </Alert>
      )}
      {failed && seal && !seal.readTwice && (
        <Button
          variant="default"
          onClick={() => {
            fail(undefined);
            seal.block(false);
          }}
        >
          {l("Manuell fortfahren", "Continue manually")}
        </Button>
      )}
      {!seal && (
        <Text size="sm">
          {l(
            "Gegenstand vor der Buchung prüfen. Kennzeichen sind kopierbar.",
            "Check the item before recording. Labels can be copied.",
          )}
        </Text>
      )}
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
