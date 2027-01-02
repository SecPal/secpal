// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Button, Group, Text } from "@mantine/core";
import { useEffectEvent, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  checkDocument,
  type PersonalDocument,
} from "./personal-document-client";
import { maxPages, type CapturePage } from "./personal-capture";

export type CaptureDraft = {
  pages: CapturePage[];
  index: number;
  limited?: boolean;
};

// Only the visible page needs a decoded image and an object URL.
export function CapturedPages({
  draft,
  edit,
  camera,
  fail,
}: {
  draft: CaptureDraft;
  edit: (draft: CaptureDraft) => void;
  camera: (index: number) => void;
  fail: (error: unknown) => void;
}) {
  const { t } = useTranslation();
  const { pages, index } = draft;
  const page = pages[index]!;
  const photo = page.jpeg;
  const first = index === 0;
  const last = index === pages.length - 1;
  const image = useRef<HTMLImageElement>(null);
  useLayoutEffect(() => image.current?.focus(), []);
  useLayoutEffect(() => {
    const element = image.current!;
    const url = URL.createObjectURL(photo);
    element.src = url;
    return () => {
      element.removeAttribute("src");
      URL.revokeObjectURL(url);
    };
  }, [photo]);
  function move(to: number) {
    const reordered = pages.slice();
    reordered.splice(index, 1);
    reordered.splice(to, 0, page);
    edit({ pages: reordered, index: to });
  }
  return (
    <>
      <Text role="status" aria-atomic="true">
        {t("documentPage", { page: index + 1, total: pages.length })} ·{" "}
        {page.turns * 90}°
      </Text>
      <img
        ref={image}
        tabIndex={-1}
        alt={t("personalDocumentsPhoto")}
        aria-description={t("documentPage", {
          page: index + 1,
          total: pages.length,
        })}
        draggable={false}
        onError={fail}
        style={{
          alignSelf: "center",
          width: "min(100%, 48dvh)",
          aspectRatio: "1",
          objectFit: "contain",
          transform: `rotate(${page.turns * 90}deg)`,
        }}
      />
      {draft.limited && <Text role="alert">{t("personalDocumentsLimit")}</Text>}
      {pages.length > 1 && (
        <Group gap="xs">
          <Button
            variant="default"
            disabled={first}
            onClick={() => edit({ ...draft, index: index - 1 })}
          >
            {t("guardPrevious")}
          </Button>
          <Button
            variant="default"
            disabled={last}
            onClick={() => edit({ ...draft, index: index + 1 })}
          >
            {t("guardNext")}
          </Button>
        </Group>
      )}
      <Group gap="xs">
        <Button
          variant="default"
          onClick={() =>
            edit({
              pages: pages.with(index, {
                ...page,
                turns: (page.turns + 1) % 4,
              }),
              index,
            })
          }
        >
          {t("documentRotate")}
        </Button>
        {pages.length > 1 && (
          <>
            <Button
              variant="default"
              disabled={first}
              onClick={() => move(index - 1)}
            >
              {t("personalDocumentsEarlier")}
            </Button>
            <Button
              variant="default"
              disabled={last}
              onClick={() => move(index + 1)}
            >
              {t("personalDocumentsLater")}
            </Button>
          </>
        )}
        <Button variant="default" onClick={() => camera(index)}>
          {t("personalDocumentsRetake")}
        </Button>
        <Button
          variant="default"
          onClick={() =>
            edit({
              pages: pages.toSpliced(index, 1),
              index: last && !first ? index - 1 : index,
            })
          }
        >
          {t("personalDocumentsRemove")}
        </Button>
        <Button
          variant="default"
          disabled={pages.length >= maxPages}
          onClick={() => camera(pages.length)}
        >
          {t("personalDocumentsAdd")}
        </Button>
      </Group>
    </>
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
  captured: (photo: CapturePage) => void;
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
        element.focus();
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
      const { width, height } = canvas;
      canvas.getContext("2d")!.drawImage(element, 0, 0);
      canvas.toBlob(
        (photo) => {
          if (signal.aborted || authority.aborted) return;
          if (photo?.type === "image/jpeg" && photo.size)
            captured({ jpeg: photo, width, height, turns: 0 });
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
        tabIndex={-1}
        aria-label={t("personalDocumentsCamera")}
        style={{ maxWidth: "100%", maxHeight: "45dvh" }}
        // At loadeddata Chromium can still draw a black placeholder for a stream.
        onPlaying={() => setReady(true)}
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
