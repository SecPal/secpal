// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Button, Group, Stack, Text } from "@mantine/core";
import { useEffectEvent, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { drawDocumentPage, type DocumentPage } from "./document-page";
import styles from "./document-viewer.module.css";

export function DocumentViewer({
  authority,
  name,
  load,
  checkAccess,
  close,
}: {
  authority: AbortSignal;
  name: string;
  load: (
    page: number,
    count: number | undefined,
    signal: AbortSignal,
  ) => Promise<DocumentPage>;
  checkAccess: (signal: AbortSignal) => Promise<void>;
  close: () => void;
}) {
  const { t } = useTranslation();
  const dialog = useRef<HTMLDialogElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const current = useRef<DocumentPage>(undefined);
  const [selection, select] = useState<{ page: number; count?: number }>({
    page: 1,
  });
  const [status, setStatus] = useState<"loading" | "ready" | "failed">(
    "loading",
  );
  const [zoom, setZoom] = useState(100);
  const [turns, setTurns] = useState(0);
  const read = useEffectEvent(load);
  const verify = useEffectEvent(checkAccess);

  useLayoutEffect(() => {
    const modal = dialog.current!;
    modal.showModal();
    return () => modal.close();
  }, []);

  useLayoutEffect(() => {
    const surface = canvas.current!;
    const attempt = new AbortController();
    const signal = AbortSignal.any([authority, attempt.signal]);
    let timer: number;
    function erase() {
      clearTimeout(timer);
      surface.width = surface.height = 0;
      current.current?.rgb.fill(0);
      current.current = undefined;
    }
    function fail() {
      if (signal.aborted) return;
      attempt.abort();
      setStatus("failed");
    }
    async function revalidate() {
      if (signal.aborted) return;
      timer = window.setTimeout(fail, 10_000);
      try {
        await verify(signal);
        if (signal.aborted) return;
        clearTimeout(timer);
        timer = window.setTimeout(revalidate, 15_000);
      } catch {
        fail();
      }
    }
    async function display() {
      if (signal.aborted) return;
      timer = window.setTimeout(fail, 30_000);
      try {
        const page = await read(selection.page, selection.count, signal);
        if (signal.aborted) {
          page.rgb.fill(0);
          return;
        }
        current.current = page;
        drawDocumentPage(surface, page, 0);
        surface.parentElement?.scrollTo(0, 0);
        setStatus("ready");
        clearTimeout(timer);
        timer = window.setTimeout(revalidate, 15_000);
      } catch {
        fail();
      }
    }
    setZoom(100);
    setTurns(0);
    setStatus("loading");
    signal.addEventListener("abort", erase, { once: true });
    queueMicrotask(display);
    return () => attempt.abort();
  }, [selection, authority]);

  const page = status === "ready" ? current.current : undefined;
  const label =
    page && t("documentPage", { page: page.page, total: page.pageCount });
  return (
    <dialog
      ref={dialog}
      className={styles.dialog}
      aria-label={t("documentPreview")}
      onCancel={close}
    >
      <Stack gap="xs">
        <Group justify="space-between" gap="xs">
          <Text fw={600}>{t("documentPreview")}</Text>
          <Button variant="default" onClick={close}>
            {t("guardAttachmentClose")}
          </Button>
        </Group>
        <Text size="sm">{name}</Text>
        {status === "loading" && <Text role="status">{t("loading")}</Text>}
        {status === "failed" && (
          <Alert color="orange" role="alert">
            <Stack gap="xs">
              {t("documentUnavailable")}
              <Button onClick={() => select({ ...selection })}>
                {t("documentRetry")}
              </Button>
            </Stack>
          </Alert>
        )}
        {page && (
          <>
            <Group gap="xs" justify="center">
              {page.pageCount > 1 && (
                <Button
                  variant="default"
                  disabled={page.page === 1}
                  onClick={() =>
                    select({ page: page.page - 1, count: page.pageCount })
                  }
                >
                  {t("guardPrevious")}
                </Button>
              )}
              <Text role="status">{label}</Text>
              {page.pageCount > 1 && (
                <Button
                  variant="default"
                  disabled={page.page === page.pageCount}
                  onClick={() =>
                    select({ page: page.page + 1, count: page.pageCount })
                  }
                >
                  {t("guardNext")}
                </Button>
              )}
            </Group>
            <Group gap="xs" justify="center">
              <Button
                variant="default"
                aria-label={t("documentZoomOut")}
                disabled={zoom <= 50}
                onClick={() => setZoom(zoom - 50)}
              >
                −
              </Button>
              <Text aria-live="polite">{zoom}%</Text>
              <Button
                variant="default"
                aria-label={t("documentZoomIn")}
                disabled={zoom >= 400}
                onClick={() => setZoom(zoom + 50)}
              >
                +
              </Button>
              <Button
                variant="default"
                onClick={() => {
                  if (!current.current) return;
                  const next = (turns + 1) % 4;
                  drawDocumentPage(canvas.current!, current.current, next);
                  setTurns(next);
                }}
              >
                {t("documentRotate")}
              </Button>
            </Group>
          </>
        )}
        <div
          hidden={!page}
          className={styles.viewport}
          tabIndex={0}
          role="region"
          aria-label={t("documentPreview")}
        >
          <canvas
            ref={canvas}
            role="img"
            aria-label={`${t("documentPreview")} · ${label}`}
            style={{ width: `${zoom}%`, height: `${zoom}%` }}
          />
        </div>
      </Stack>
    </dialog>
  );
}
