// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Button, Group, Text } from "@mantine/core";
import { useEffectEvent, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  checkDocument,
  type PersonalDocument,
} from "./personal-document-client";

// Only the JPEG created by this camera may be previewed locally. Imported
// originals (including images) never enter a browser renderer here.
export function CapturedPhoto({ photo }: { photo: Blob }) {
  const { t } = useTranslation();
  const image = useRef<HTMLImageElement>(null);
  useLayoutEffect(() => {
    const element = image.current!;
    const url = URL.createObjectURL(photo);
    element.src = url;
    return () => {
      element.removeAttribute("src");
      URL.revokeObjectURL(url);
    };
  }, [photo]);
  return (
    <img
      ref={image}
      alt={t("personalDocumentsPhoto")}
      draggable={false}
      style={{ maxWidth: "100%", maxHeight: "40dvh", objectFit: "contain" }}
    />
  );
}

export function PersonalCamera({
  item,
  authority,
  captured,
  close,
  fail,
}: {
  item: PersonalDocument;
  authority: AbortSignal;
  captured: (photo: Blob) => void;
  close: () => void;
  fail: (error: unknown) => void;
}) {
  const { t } = useTranslation();
  const video = useRef<HTMLVideoElement>(null);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState(false);
  const live = useRef<AbortController>(undefined);
  const report = useEffectEvent(fail);
  useLayoutEffect(() => {
    const lifetime = new AbortController();
    live.current = lifetime;
    const signal = AbortSignal.any([authority, lifetime.signal]);
    const element = video.current!;
    let stream: MediaStream | undefined;
    function stop() {
      stream?.getTracks().forEach((track) => track.stop());
      element.srcObject = null;
    }
    signal.addEventListener("abort", stop, { once: true });
    async function start() {
      if (signal.aborted) return;
      try {
        await checkDocument(item, signal);
        try {
          stream = await navigator.mediaDevices.getUserMedia({
            audio: false,
            video: {
              facingMode: { ideal: "environment" },
              width: { ideal: 1920 },
              height: { ideal: 1080 },
            },
          });
        } catch {
          if (!signal.aborted) setError(true);
          return;
        }
        if (signal.aborted) return stop();
        await checkDocument(item, signal);
        if (signal.aborted) return stop();
        element.srcObject = stream;
      } catch (error) {
        stop();
        if (!signal.aborted) report(error);
      }
    }
    queueMicrotask(start);
    return () => lifetime.abort();
  }, [authority, item]);

  function capture() {
    const element = video.current;
    const signal = live.current?.signal;
    if (
      !element ||
      !signal ||
      signal.aborted ||
      authority.aborted ||
      !ready ||
      !element.srcObject
    )
      return;
    setReady(false);
    const canvas = document.createElement("canvas");
    try {
      if (
        !element.videoWidth ||
        !element.videoHeight ||
        element.videoWidth * element.videoHeight > 16000000
      )
        throw new Error();
      canvas.width = element.videoWidth;
      canvas.height = element.videoHeight;
      canvas.getContext("2d")!.drawImage(element, 0, 0);
      canvas.toBlob(
        (photo) => {
          if (signal.aborted || authority.aborted) return;
          if (photo?.type === "image/jpeg") captured(photo);
          else setError(true);
        },
        "image/jpeg",
        0.95,
      );
    } catch {
      setError(true);
    } finally {
      canvas.width = canvas.height = 0;
      (element.srcObject as MediaStream)
        .getTracks()
        .forEach((track) => track.stop());
      element.srcObject = null;
    }
  }
  return (
    <>
      <video
        muted
        autoPlay
        playsInline
        ref={video}
        aria-label={t("personalDocumentsCamera")}
        style={{ maxWidth: "100%", maxHeight: "45dvh" }}
        onLoadedData={() => setReady(true)}
      />
      {error && <Text role="alert">{t("guardAttachmentCameraError")}</Text>}
      <Group>
        <Button disabled={!ready || error} onClick={capture}>
          {t("personalDocumentsCapture")}
        </Button>
        <Button variant="default" onClick={close}>
          {t("userCancel")}
        </Button>
      </Group>
    </>
  );
}
