// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import type * as ApiModels from "./api.schema";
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
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import { boundedBase64, decodeDocumentPage } from "./document-page";
import { DocumentViewer } from "./document-viewer";
import { GuardFeedback } from "./guard-admin";
import { currentGuardTime, guardTime, type GuardRequest } from "./guard-client";

type Target = ApiModels.GuardAttachmentTarget;
type Original = ApiModels.GuardAttachmentView;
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
const formats = new Map<string, { extension: string; label: string }>([
  ["image/jpeg", { extension: "jpg", label: "guardAttachmentPhoto" }],
  ["image/png", { extension: "png", label: "guardAttachmentPng" }],
  ["application/pdf", { extension: "pdf", label: "guardAttachmentPdf" }],
]);

// Historical PDFs remain viewable, never selectable for a new event.
const photoTypes = ["image/jpeg", "image/png"];

function photoType(base64: string) {
  if (base64.startsWith("/9j/")) return "image/jpeg";
  if (base64.startsWith("iVBORw0KGgo")) return "image/png";
}

export function offlineOriginal(type: string, value: string) {
  if (photoType(value) !== type) throw new Error("Unsupported original");
  const bytes = boundedBase64(value, fileLimit);
  const file = new Blob([bytes], { type });
  bytes.fill(0);
  return file;
}

export function useGuardAttachmentAuthority(
  available = true,
  foreground = true,
  offline = false,
) {
  const [authority, setAuthority] = useState<AbortSignal>();
  useLayoutEffect(() => {
    let generation: AbortController | undefined;
    function invalidate() {
      generation?.abort();
      generation = undefined;
      setAuthority(undefined);
    }
    function revalidate() {
      generation?.abort();
      generation =
        available &&
        (offline || navigator.onLine) &&
        (!foreground || !document.hidden)
          ? new AbortController()
          : undefined;
      setAuthority(generation?.signal);
    }
    revalidate();
    // Native document selection may leave the foreground. Camera, encoding
    // and preview completions belong to the foreground that started them.
    if (foreground) document.addEventListener("visibilitychange", revalidate);
    window.addEventListener("pagehide", invalidate);
    window.addEventListener("pageshow", revalidate);
    window.addEventListener("offline", offline ? revalidate : invalidate);
    window.addEventListener("online", revalidate);
    return () => {
      generation?.abort();
      if (foreground)
        document.removeEventListener("visibilitychange", revalidate);
      window.removeEventListener("pagehide", invalidate);
      window.removeEventListener("pageshow", revalidate);
      window.removeEventListener("offline", offline ? revalidate : invalidate);
      window.removeEventListener("online", revalidate);
    };
  }, [available, foreground, offline]);
  return available ? authority : undefined;
}

export async function encodeGuardDraft(
  files: GuardDraftFile[],
  authority: AbortSignal,
) {
  authority.throwIfAborted();
  const result = await Promise.all(
    files.map(async ({ file, source, capturedAt }) => ({
      source,
      capturedAt,
      bytes: await readGuardDraftFile(file, authority),
    })),
  );
  authority.throwIfAborted();
  return result;
}

export async function sendGuardAttachments(
  request: GuardRequest,
  operation: string,
  payload: object,
  files: GuardDraftFile[],
  authority?: AbortSignal,
) {
  if (!authority) throw new Error("Guard view is unavailable");
  const attachments = await encodeGuardDraft(files, authority);
  authority.throwIfAborted();
  const receipt = await request<ApiModels.GuardReceipt>(operation, {
    ...payload,
    attachments,
  });
  authority.throwIfAborted();
  return receipt;
}

function readGuardDraftFile(file: Blob, authority: AbortSignal) {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    const abort = () => {
      reject(authority.reason);
      reader.abort();
    };
    reader.onloadend = () => authority.removeEventListener("abort", abort);
    reader.onload = () => {
      const bytes = String(reader.result).split(",", 2)[1];
      if (bytes && photoType(bytes) === file.type) resolve(bytes);
      else reject(new Error("File could not be read"));
    };
    reader.onabort = () => reject(authority.reason);
    reader.onerror = () => reject(new Error("File could not be read"));
    authority.addEventListener("abort", abort, { once: true });
    reader.readAsDataURL(file);
  });
}

export function CapturedGuardPhoto({
  file,
  authority,
}: {
  file: Blob;
  authority?: AbortSignal;
}) {
  const { t } = useTranslation();
  const [url, setUrl] = useState<string>();
  useLayoutEffect(() => {
    if (!authority || authority.aborted) return;
    const objectUrl = URL.createObjectURL(file);
    setUrl(objectUrl);
    const release = () => {
      URL.revokeObjectURL(objectUrl);
      setUrl(undefined);
    };
    authority.addEventListener("abort", release, { once: true });
    return () => {
      authority.removeEventListener("abort", release);
      release();
    };
  }, [authority, file]);
  return authority && !authority.aborted && url ? (
    <Image
      src={url}
      alt={t("guardAttachmentCaptured")}
      fit="contain"
      maw={480}
      mah={360}
    />
  ) : null;
}

export function DutyPhotoPicker(
  props: React.ComponentProps<typeof GuardFilePicker>,
) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        {t("dutyPhotos")} ({props.files.length})
      </summary>
      {open && <GuardFilePicker {...props} />}
    </details>
  );
}

export function GuardFilePicker({
  files,
  onChange,
  required,
  offlineImport,
  offlinePng,
  onlineFormats,
  photoMode,
  disabled = false,
}: {
  files: GuardDraftFile[];
  onChange: (files: GuardDraftFile[]) => void;
  required?: boolean;
  offlineImport?: () => Promise<Blob | undefined>;
  offlinePng?: boolean;
  onlineFormats?: string[];
  photoMode?: "offline" | "android" | "browser";
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const nativeDownload = useContext(GuardAttachmentDevice);
  const offline = !!offlineImport || photoMode === "offline";
  // Online hints never change the signed offline grant or remove a draft.
  const allowed = photoTypes.filter(
    (type) =>
      (!photoMode || type === "image/jpeg") &&
      (offline || !onlineFormats || onlineFormats.includes(type)),
  );
  const limited =
    !offline && allowed.length < (photoMode ? 1 : photoTypes.length);
  const accept = allowed
    .flatMap((type) =>
      type === "image/jpeg"
        ? [type, ".jpg", ".jpeg"]
        : [type, "." + formats.get(type)!.extension],
    )
    .join(",");
  const authority = useGuardAttachmentAuthority(!disabled, true, offline);
  const pickerAuthority = useGuardAttachmentAuthority(
    !disabled,
    false,
    offline,
  );
  const picking = useRef<AbortSignal>(undefined);
  const [error, setError] = useState(false);
  const [camera, setCamera] = useState<MediaStream | null>(null);
  const [cameraError, setCameraError] = useState(false);
  const [starting, setStarting] = useState(false);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<
    "offlineAttachmentImportFailed" | "offlinePngUnsupported"
  >();
  const [encoding, setEncoding] = useState(false);
  const [ready, setReady] = useState(false);
  const video = useRef<HTMLVideoElement>(null);
  const reset = useRef<() => void>(null);
  const latestAllowed = useRef(allowed);
  latestAllowed.current = allowed;
  const latestFiles = useRef(files);
  latestFiles.current = files;

  useLayoutEffect(() => {
    if (!authority) return;
    const invalidate = () => {
      setCamera(null);
      setStarting(false);
      setEncoding(false);
    };
    authority.addEventListener("abort", invalidate, { once: true });
    return () => authority.removeEventListener("abort", invalidate);
  }, [authority]);

  useLayoutEffect(() => {
    if (!camera || !video.current) return;
    const element = video.current;
    element.srcObject = camera;
    return () => {
      camera.getTracks().forEach((track) => track.stop());
      element.srcObject = null;
    };
  }, [camera]);

  function add(selected: GuardDraftFile[]) {
    const next = [...latestFiles.current, ...selected];
    const rejected =
      next.length > countLimit ||
      selected.some(({ file }) => !latestAllowed.current.includes(file.type)) ||
      next.some(({ file }) => file.size === 0 || file.size > fileLimit) ||
      next.reduce((total, { file }) => total + file.size, 0) > totalLimit;
    setError(rejected);
    if (!rejected) onChange(next);
  }

  async function pickPhotos(picked: File[], selectedIn: AbortSignal) {
    if (picked.length + latestFiles.current.length > countLimit) {
      setError(true);
      return;
    }
    try {
      // File providers may omit or mislabel the MIME type. Inspect only the
      // signature here; the server validates the complete unchanged original.
      const selected = await Promise.all(
        picked.map(async (file): Promise<GuardDraftFile> => {
          const header = new Uint8Array(await file.slice(0, 8).arrayBuffer());
          const type = photoType(btoa(String.fromCharCode(...header)));
          if (!type) throw new Error("Unsupported photo");
          return {
            file: new File([file], file.name, { type }),
            source: "imported",
          };
        }),
      );
      if (!selectedIn.aborted) add(selected);
    } catch {
      if (!selectedIn.aborted) setError(true);
    }
  }

  async function startCamera() {
    if (!authority || authority.aborted) return;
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
      if (!authority.aborted) {
        setReady(false);
        setCamera(stream);
      } else {
        stream.getTracks().forEach((track) => track.stop());
      }
    } catch {
      if (!authority.aborted) setCameraError(true);
    } finally {
      if (!authority.aborted) setStarting(false);
    }
  }

  function capture() {
    const frame = video.current;
    if (
      !authority ||
      authority.aborted ||
      !frame?.videoWidth ||
      !frame.videoHeight
    )
      return;
    const capturedAt = guardTime(currentGuardTime())!;
    const canvas = document.createElement("canvas");
    const scale = Math.min(
      1,
      2048 / Math.max(frame.videoWidth, frame.videoHeight),
    );
    canvas.width = Math.round(frame.videoWidth * scale);
    canvas.height = Math.round(frame.videoHeight * scale);
    const context = canvas.getContext("2d", { colorSpace: "srgb" });
    if (!context) {
      setCameraError(true);
      return;
    }
    context.drawImage(frame, 0, 0, canvas.width, canvas.height);
    setCamera(null);
    setEncoding(true);
    canvas.toBlob(
      (file) => {
        canvas.width = canvas.height = 0;
        if (authority.aborted) return;
        setEncoding(false);
        if (file) add([{ file, source: "captured", capturedAt }]);
        else setCameraError(true);
      },
      "image/jpeg",
      0.9,
    );
  }

  async function importOriginal() {
    const selectedIn = pickerAuthority;
    if (!selectedIn || selectedIn.aborted || !offlineImport) return;
    setImportError(undefined);
    setImporting(true);
    try {
      const file = await offlineImport();
      if (file?.type === "image/png" && offlinePng !== true)
        throw new Error("PNG import not granted");
      if (!selectedIn.aborted && file) add([{ file, source: "imported" }]);
    } catch (failure) {
      if (!selectedIn.aborted)
        setImportError(
          failure instanceof Error &&
            "code" in failure &&
            failure.code === "offline_png_profile"
            ? "offlinePngUnsupported"
            : "offlineAttachmentImportFailed",
        );
    } finally {
      setImporting(false);
    }
  }

  return (
    <Stack gap="xs">
      <Text fw={600}>
        {t(required ? "guardAttachmentRequired" : "guardAttachments")}
      </Text>
      <Text size="sm">
        {limited
          ? allowed.length
            ? t("guardFormatsLimited", {
                formats: allowed
                  .map((type) => formats.get(type)!.extension.toUpperCase())
                  .join(", "),
              })
            : t("guardFormatsUnavailable")
          : t(
              photoMode
                ? "dutyPhotoLimits"
                : offline && offlinePng !== true
                  ? "guardAttachmentLimits"
                  : "guardAttachmentPngLimits",
            )}
      </Text>
      <Group>
        {photoMode && photoMode !== "browser" ? null : offline ? (
          <Button
            type="button"
            variant="light"
            loading={importing}
            disabled={!authority || files.length >= countLimit}
            onClick={() => void importOriginal()}
          >
            {t("guardAttachmentChoose")}
          </Button>
        ) : (
          <FileButton
            resetRef={reset}
            multiple
            accept={accept}
            onChange={(picked) => {
              reset.current?.();
              const selectedIn = picking.current;
              picking.current = undefined;
              if (
                pickerAuthority &&
                !pickerAuthority.aborted &&
                selectedIn === pickerAuthority &&
                picked.length
              )
                void pickPhotos(picked, selectedIn);
            }}
          >
            {(props) => (
              <Button
                {...props}
                type="button"
                variant="light"
                disabled={
                  !authority || !allowed.length || files.length >= countLimit
                }
                onClick={() => {
                  picking.current = pickerAuthority;
                  props.onClick();
                }}
              >
                {t("guardAttachmentChoose")}
              </Button>
            )}
          </FileButton>
        )}
        {(nativeDownload || offline || photoMode === "android") && !camera && (
          <Button
            type="button"
            variant="light"
            loading={starting || encoding}
            disabled={
              !authority ||
              !allowed.includes("image/jpeg") ||
              importing ||
              files.length >= countLimit
            }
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
        <Stack key={index} gap="xs">
          {source === "captured" && (
            <CapturedGuardPhoto file={file} authority={authority} />
          )}
          <Group>
            <Text size="sm" style={{ overflowWrap: "anywhere" }}>
              {source === "imported"
                ? file instanceof File
                  ? file.name
                  : t(formats.get(file.type)!.label)
                : t("guardAttachmentCaptured")}
            </Text>
            <Button
              type="button"
              size="compact-xs"
              variant="default"
              disabled={disabled}
              onClick={() => {
                onChange(files.filter((_, position) => position !== index));
                setError(false);
              }}
            >
              {t("guardAttachmentRemove", { count: index + 1 })}
            </Button>
          </Group>
        </Stack>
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
      {importError && (
        <Alert color="red" role="alert">
          {t(importError)}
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
  offlineReview = false,
}: {
  original: Original;
  entryId: string;
  version: string;
  request: GuardRequest;
  offlineReview?: boolean;
}) {
  const { t } = useTranslation();
  const nativeDownload = useContext(GuardAttachmentDevice);
  const authority = useGuardAttachmentAuthority();
  const [preview, setPreview] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useLayoutEffect(() => {
    if (!authority) return;
    const invalidate = () => {
      setPreview(false);
      setPending(false);
      setError(null);
    };
    authority.addEventListener("abort", invalidate, { once: true });
    return () => authority.removeEventListener("abort", invalidate);
  }, [authority]);

  const format = formats.get(original.type);
  if (!format) return <Alert role="alert">{t("guardUnavailable")}</Alert>;
  const name = t(
    original.source === "captured" ? "guardAttachmentCaptured" : format.label,
  );
  const target: Target = {
    entryId,
    version,
    attachmentId: original.id,
    offlineReview,
  };

  async function download() {
    if (!authority || authority.aborted || !format) return;
    setPending(true);
    setError(null);
    try {
      if (nativeDownload) {
        await nativeDownload(target, original.type);
        return;
      }
      const response = await request<ApiModels.GuardAttachmentContent>(
        "attachment",
        target,
        authority,
      );
      if (authority.aborted) return;
      if (response.type !== original.type) throw new Error("Unexpected format");
      const bytes = boundedBase64(response.bytes, fileLimit);
      const url = URL.createObjectURL(
        new Blob([bytes], { type: "application/octet-stream" }),
      );
      bytes.fill(0);
      const link = document.createElement("a");
      link.href = url;
      link.download = `secpal-guard-original.${format.extension}`;
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      link.click();
    } catch (failure) {
      if (!authority.aborted)
        setError(
          failure instanceof Error
            ? failure
            : new Error("Attachment unavailable"),
        );
    } finally {
      if (!authority.aborted) setPending(false);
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
      <Group>
        <Button
          size="xs"
          variant="light"
          disabled={!authority || pending}
          onClick={() => setPreview(true)}
        >
          {t("guardAttachmentPreview")}
        </Button>
        <Button
          size="xs"
          variant="light"
          loading={pending}
          disabled={!authority || preview}
          onClick={download}
        >
          {t("guardAttachmentDownload")}
        </Button>
      </Group>
      {authority && !authority.aborted && preview && (
        <DocumentViewer
          authority={authority}
          name={name}
          close={() => setPreview(false)}
          checkAccess={(signal) => request("attachment-access", target, signal)}
          load={async (page, count, signal) =>
            decodeDocumentPage(
              await request("attachment-page", { ...target, page }, signal),
              page,
              original.type === "application/pdf" ? count : 1,
              signal,
            )
          }
        />
      )}
      <GuardFeedback error={error} />
    </Stack>
  );
}
