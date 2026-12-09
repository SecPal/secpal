// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  FileButton,
  Group,
  Image,
  Stack,
  Text,
} from "@mantine/core";
import {
  createContext,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import { GuardFeedback } from "./guard-admin";
import {
  currentGuardTime,
  guardTime,
  type GuardRequest,
  type GuardSchema,
} from "./guard-client";

type Target = GuardSchema["GuardAttachmentTarget"];
type Original = GuardSchema["GuardAttachmentView"];
export type GuardDraftFile = {
  file: File | Blob;
  source: "captured" | "imported";
  capturedAt?: string;
};
export type GuardNativeDownload = (
  target: Target,
  type: string,
) => Promise<void>;
export const GuardAttachmentDevice = createContext<
  GuardNativeDownload | undefined
>(undefined);

const countLimit = 3;
const fileLimit = 4 * 1024 ** 2;
const totalLimit = 8 * 1024 ** 2;

export function useCurrentGuardView() {
  const active = useRef(false);
  useLayoutEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  return () => active.current && navigator.onLine;
}

export async function encodeGuardDraft(
  files: GuardDraftFile[],
  current: () => boolean,
) {
  const result = await Promise.all(
    files.map(async ({ file, source, capturedAt }) => ({
      source,
      capturedAt,
      bytes: await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const bytes = String(reader.result).split(",", 2)[1];
          if (bytes) resolve(bytes);
          else reject(new Error("File could not be read"));
        };
        reader.onerror = () => reject(new Error("File could not be read"));
        reader.readAsDataURL(file);
      }),
    })),
  );
  if (!current()) throw new Error("Guard view is unavailable");
  return result;
}

export function GuardFilePicker({
  files,
  onChange,
  required,
}: {
  files: GuardDraftFile[];
  onChange: (files: GuardDraftFile[]) => void;
  required?: boolean;
}) {
  const { t } = useTranslation();
  const nativeDownload = useContext(GuardAttachmentDevice);
  const current = useCurrentGuardView();
  const [error, setError] = useState(false);
  const [camera, setCamera] = useState<MediaStream | null>(null);
  const [cameraError, setCameraError] = useState(false);
  const [starting, setStarting] = useState(false);
  const [ready, setReady] = useState(false);
  const video = useRef<HTMLVideoElement>(null);
  const reset = useRef<() => void>(null);
  const latestFiles = useRef(files);
  latestFiles.current = files;

  useEffect(() => {
    if (!camera || !video.current) return;
    const element = video.current;
    element.srcObject = camera;
    const hide = () => {
      if (document.hidden) setCamera(null);
    };
    document.addEventListener("visibilitychange", hide);
    return () => {
      camera.getTracks().forEach((track) => track.stop());
      element.srcObject = null;
      document.removeEventListener("visibilitychange", hide);
    };
  }, [camera]);

  function add(selected: GuardDraftFile[]) {
    const next = [...latestFiles.current, ...selected];
    const rejected =
      next.length > countLimit ||
      next.some(({ file }) => file.size === 0 || file.size > fileLimit) ||
      next.reduce((total, { file }) => total + file.size, 0) > totalLimit;
    setError(rejected);
    if (!rejected) onChange(next);
  }

  async function startCamera() {
    setCameraError(false);
    setStarting(true);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: {
          facingMode: { ideal: "environment" },
          width: { ideal: 1920 },
          height: { ideal: 1080 },
        },
      });
      if (current() && !document.hidden) {
        setReady(false);
        setCamera(stream);
      } else {
        stream.getTracks().forEach((track) => track.stop());
      }
    } catch {
      if (current()) setCameraError(true);
    } finally {
      if (current()) setStarting(false);
    }
  }

  function capture() {
    const frame = video.current;
    if (!frame?.videoWidth || !frame.videoHeight) return;
    const capturedAt = guardTime(currentGuardTime())!;
    const canvas = document.createElement("canvas");
    const scale = Math.min(
      1,
      2048 / Math.max(frame.videoWidth, frame.videoHeight),
    );
    canvas.width = Math.round(frame.videoWidth * scale);
    canvas.height = Math.round(frame.videoHeight * scale);
    const context = canvas.getContext("2d");
    if (!context) {
      setCameraError(true);
      return;
    }
    context.drawImage(frame, 0, 0, canvas.width, canvas.height);
    setCamera(null);
    canvas.toBlob(
      (file) => {
        canvas.width = canvas.height = 0;
        if (!current()) return;
        if (file) add([{ file, source: "captured", capturedAt }]);
        else setCameraError(true);
      },
      "image/jpeg",
      0.9,
    );
  }

  return (
    <Stack gap="xs">
      <Text fw={600}>
        {t(required ? "guardAttachmentRequired" : "guardAttachments")}
      </Text>
      <Text size="sm">{t("guardAttachmentLimits")}</Text>
      <Group>
        <FileButton
          resetRef={reset}
          multiple
          accept="image/jpeg,application/pdf,.jpg,.jpeg,.pdf"
          onChange={(picked) => {
            reset.current?.();
            if (current() && picked.length)
              add(picked.map((file) => ({ file, source: "imported" })));
          }}
        >
          {(props) => (
            <Button
              {...props}
              type="button"
              variant="light"
              disabled={files.length >= countLimit}
            >
              {t("guardAttachmentChoose")}
            </Button>
          )}
        </FileButton>
        {nativeDownload && !camera && (
          <Button
            type="button"
            variant="light"
            loading={starting}
            disabled={files.length >= countLimit}
            onClick={startCamera}
          >
            {t("guardAttachmentCamera")}
          </Button>
        )}
      </Group>
      {camera && (
        <>
          <video
            ref={video}
            muted
            playsInline
            autoPlay
            aria-label={t("guardAttachmentCamera")}
            style={{ width: "100%", maxWidth: "28rem" }}
            onLoadedData={() => setReady(true)}
          />
          <Group>
            <Button type="button" onClick={capture} disabled={!ready}>
              {t("guardAttachmentCapture")}
            </Button>
            <Button
              type="button"
              variant="default"
              onClick={() => setCamera(null)}
            >
              {t("guardAttachmentClose")}
            </Button>
          </Group>
        </>
      )}
      {files.map(({ file, source }, index) => (
        <Group key={index}>
          <Text size="sm" style={{ overflowWrap: "anywhere" }}>
            {source === "imported" && file instanceof File
              ? file.name
              : t("guardAttachmentCaptured")}
          </Text>
          <Button
            type="button"
            size="compact-xs"
            variant="default"
            onClick={() => {
              onChange(files.filter((_, position) => position !== index));
              setError(false);
            }}
          >
            {t("guardAttachmentRemove", { count: index + 1 })}
          </Button>
        </Group>
      ))}
      {error && (
        <Alert color="red" role="alert">
          {t("guardAttachmentTooLarge")}
        </Alert>
      )}
      {cameraError && (
        <Alert color="red" role="alert">
          {t("guardAttachmentCameraError")}
        </Alert>
      )}
      {files.some((file) => file.source === "imported") && (
        <Text size="sm">{t("guardAttachmentImportedPrivacy")}</Text>
      )}
    </Stack>
  );
}

export function GuardOriginalView({
  original,
  entryId,
  version,
  request,
}: {
  original: Original;
  entryId: string;
  version: string;
  request: GuardRequest;
}) {
  const { t } = useTranslation();
  const nativeDownload = useContext(GuardAttachmentDevice);
  const current = useCurrentGuardView();
  const [preview, setPreview] = useState<string>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useEffect(
    () => () => {
      if (preview) URL.revokeObjectURL(preview);
    },
    [preview],
  );
  const image = original.type === "image/jpeg";
  const name = t(
    original.source === "captured"
      ? "guardAttachmentCaptured"
      : image
        ? "guardAttachmentPhoto"
        : "guardAttachmentPdf",
  );

  async function open(inline: boolean) {
    setPending(true);
    setError(null);
    const target = { entryId, version, attachmentId: original.id };
    try {
      if (!inline && nativeDownload) {
        await nativeDownload(target, original.type);
        return;
      }
      const response = await request<GuardSchema["GuardAttachmentContent"]>(
        "attachment",
        target,
      );
      if (!current()) return;
      if (response.type !== original.type) throw new Error("Unexpected format");
      const bytes = Uint8Array.from(atob(response.bytes), (byte) =>
        byte.charCodeAt(0),
      );
      const url = URL.createObjectURL(
        new Blob([bytes], { type: response.type }),
      );
      bytes.fill(0);
      if (inline) {
        setPreview(url);
      } else {
        const link = document.createElement("a");
        link.href = url;
        link.download = `secpal-guard-original.${image ? "jpg" : "pdf"}`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    } catch (failure) {
      if (current())
        setError(
          failure instanceof Error
            ? failure
            : new Error("Attachment unavailable"),
        );
    } finally {
      if (current()) setPending(false);
    }
  }

  return (
    <Stack gap="xs">
      <Text size="sm">{name}</Text>
      {original.capturedAt && (
        <Text size="sm">
          {t("guardCaptured")}{" "}
          <time dateTime={original.capturedAt}>{original.capturedAt}</time>
        </Text>
      )}
      {preview && (
        <Image src={preview} alt={name} fit="contain" maw={480} mah={360} />
      )}
      <Group>
        {image && (
          <Button
            size="xs"
            variant="light"
            disabled={pending}
            onClick={() => (preview ? setPreview(undefined) : void open(true))}
          >
            {t(preview ? "guardAttachmentClose" : "guardAttachmentPreview")}
          </Button>
        )}
        <Button
          size="xs"
          variant="light"
          loading={pending}
          onClick={() => open(false)}
        >
          {t("guardAttachmentDownload")}
        </Button>
      </Group>
      <GuardFeedback error={error} />
    </Stack>
  );
}
