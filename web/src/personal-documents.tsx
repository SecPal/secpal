// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Button,
  Checkbox,
  Group,
  Paper,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { useEffectEvent, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { DocumentReview } from "./document-review";
import { DocumentSearch, PersonalPreview } from "./personal-document-tools";
import type { Location } from "./personal-document-use";
import { IdentityError } from "./identity-client";
import {
  checkDocument,
  checkOriginal,
  decideDocument,
  listDocuments,
  processDocument,
  sameRequest,
  type PersonalDocument,
} from "./personal-document-client";
import {
  PersonalCamera,
  CapturedPages,
  type CaptureDraft,
} from "./personal-camera";
import { captureSize, type CapturePage } from "./personal-capture";
import styles from "./tenants.module.css";

type Selection = { item: PersonalDocument } & ({ file: File } | CaptureDraft);
type Camera = { item: PersonalDocument; index: number };
type Notice =
  | ReturnType<typeof failureMessage>
  | "personalDocumentsCancelled"
  | "personalDocumentsRemoved";
function failureMessage(error: unknown, writing = false) {
  const status = error instanceof IdentityError ? error.status : 0;
  if (status === 401) return "userSignInRequired";
  if (status === 403 || status === 404) return "personalDocumentsUnavailable";
  if (status === 409) return "personalDocumentsChanged";
  if (status === 422) return "personalDocumentsRejected";
  if ([400, 413, 415].includes(status)) return "personalDocumentsInvalid";
  return writing ? "personalDocumentsUnknown" : "personalDocumentsTemporary";
}

type Panel =
  | { kind: "loading" | "writing" | "disabled" }
  | { kind: "failed"; message: Notice }
  | { kind: "paused"; selection: CaptureDraft & { item: PersonalDocument } }
  | {
      kind: "ready";
      items: PersonalDocument[];
      selection?: Selection;
      preview?: { item: PersonalDocument; location?: Location; query?: string };
      signal: AbortSignal;
      message?: Notice;
    };

export function PersonalDocuments({ limited }: { limited: boolean }) {
  const { t } = useTranslation();
  const [panel, setPanel] = useState<Panel>({ kind: "loading" });
  const [available, setAvailable] = useState(false);
  const disabled = panel.kind === "disabled";
  const current = useRef<AbortController>(undefined);
  const [camera, setCamera] = useState<Camera>();
  const input = useRef<HTMLInputElement>(null);
  // System selection can temporarily hide the page. Only the binding may
  // survive that trip, never an old draft or the user's previous confirmation.
  const picking = useRef<PersonalDocument>(undefined);
  const interrupted = useRef(false);

  function clear() {
    current.current?.abort();
    current.current = undefined;
  }
  function fail(error: unknown, selection?: Selection) {
    clear();
    setCamera(undefined);
    picking.current = undefined;
    const writing = interrupted.current;
    const message = failureMessage(error, writing);
    interrupted.current = false;
    // Only an explicit refusal can pause a camera draft. A timeout or
    // interrupted POST still has unknown outcome and must never be replayed.
    if (
      error instanceof IdentityError &&
      error.status === 429 &&
      selection &&
      "pages" in selection &&
      !document.hidden &&
      selection.item.validUntil > Date.now()
    ) {
      setPanel({ kind: "paused", selection });
      return;
    }
    if (writing && message === "personalDocumentsRejected")
      void refresh(undefined, message);
    else setPanel({ kind: "failed", message });
  }
  function cancel() {
    if (interrupted.current) return fail(null);
    clear();
    picking.current = undefined;
    setPanel({ kind: "failed", message: "personalDocumentsCancelled" });
  }
  function begin(writing: boolean, selection?: Selection) {
    clear();
    const controller = new AbortController();
    current.current = controller;
    setCamera(undefined);
    interrupted.current = writing;
    setPanel({ kind: writing ? "writing" : "loading" });
    const deadline = window.setTimeout(
      () => fail(null),
      Math.min(
        writing ? 90000 : 15000,
        (selection?.item.validUntil ?? Infinity) - Date.now(),
      ),
    );
    controller.signal.addEventListener("abort", () => clearTimeout(deadline), {
      once: true,
    });
    return { signal: controller.signal, deadline };
  }
  async function refresh(selection?: Selection, message?: Notice) {
    const { signal, deadline } = begin(false, selection);
    try {
      if (document.hidden) throw new Error();
      if (selection && "file" in selection) checkOriginal(selection.file);
      const items = await listDocuments(signal);
      if (signal.aborted) return;
      if (
        selection &&
        !items.some((candidate) => sameRequest(selection.item, candidate))
      )
        throw new IdentityError(409);
      // A list can look identical after login. Validate the original proof
      // last, before restoring any private preview or confirmation controls.
      if (selection) await checkDocument(selection.item, signal);
      if (signal.aborted || document.hidden) return;
      setAvailable(true);
      setPanel({
        kind: "ready",
        items: selection ? [selection.item] : items,
        signal,
        selection,
        message,
      });
    } catch (error) {
      if (signal.aborted) return;
      // Only discovery of the optional collection can mean an ordinary
      // build without document routes. Never hide a later loss of access.
      if (
        !available &&
        !selection &&
        error instanceof IdentityError &&
        error.status === 404
      ) {
        clear();
        setPanel({ kind: "disabled" });
      } else fail(error, selection);
    } finally {
      clearTimeout(deadline);
    }
  }
  async function submit(
    item: PersonalDocument,
    original?: File | CapturePage[],
  ) {
    if (panel.kind !== "ready" || panel.signal.aborted) return;
    const { signal } = begin(true, panel.selection);
    try {
      await processDocument(item, signal, original);
      if (!signal.aborted) void refresh();
    } catch (error) {
      if (!signal.aborted) fail(error, panel.selection);
    }
  }

  async function decide(item: PersonalDocument, pages?: string[]) {
    if (panel.kind !== "ready" || panel.signal.aborted || document.hidden)
      return;
    const { signal } = begin(true);
    try {
      await decideDocument(item, signal, pages);
      if (!signal.aborted)
        void refresh(undefined, pages ? undefined : "personalDocumentsRemoved");
    } catch (error) {
      if (!signal.aborted) fail(error);
    }
  }

  const invalidate = useEffectEvent((error: unknown) =>
    fail(error, panel.kind === "ready" ? panel.selection : undefined),
  );
  useLayoutEffect(() => {
    if (limited && panel.kind === "ready") invalidate(new IdentityError(429));
  }, [limited, panel.kind]);
  const leave = useEffectEvent((discardPicker: boolean) => {
    if (discardPicker) {
      picking.current = undefined;
      if (input.current) input.current.value = "";
    }
    clear();
    setCamera(undefined);
    setPanel({ kind: "loading" });
  });
  const enter = useEffectEvent(() => {
    if (document.hidden) return;
    if (interrupted.current) fail(null);
    else void refresh();
  });
  useLayoutEffect(() => {
    if (disabled) return;
    const picker = input.current!;
    function cancelled() {
      picking.current = undefined;
      enter();
    }
    function visibility() {
      if (document.hidden) leave(false);
      else enter();
    }
    function hide() {
      leave(true);
    }
    function restore(event: PageTransitionEvent) {
      if (event.persisted) enter();
    }
    function offline() {
      hide();
      invalidate(null);
    }
    picker.addEventListener("cancel", cancelled);
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", restore);
    window.addEventListener("offline", offline);
    enter();
    return () => {
      picker.removeEventListener("cancel", cancelled);
      picker.value = "";
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", restore);
      window.removeEventListener("offline", offline);
      clear();
    };
  }, [disabled]);

  // Rotate short-lived proofs for future selections only. A draft, open
  // picker or camera must keep the proof from before the user left.
  const updateIdle = useEffectEvent((items: PersonalDocument[]) => {
    if (
      panel.kind === "ready" &&
      !panel.selection &&
      panel.preview?.item.status !== "legibilityUnclear" &&
      !camera &&
      !picking.current
    )
      setPanel({ ...panel, items });
  });
  // Opening or closing a viewer must not restart the session check or
  // leave a second polling loop behind if a list read is still in flight.
  const items = panel.kind === "ready" ? panel.items : undefined;
  const signal = panel.kind === "ready" ? panel.signal : undefined;
  const focused =
    panel.kind === "ready"
      ? (panel.selection?.item ??
        camera?.item ??
        (panel.preview?.item.status === "legibilityUnclear"
          ? panel.preview.item
          : undefined))
      : undefined;
  const proof = focused ?? items?.[0];
  const selection = "selection" in panel ? panel.selection : undefined;
  const paused = panel.kind === "paused" ? panel.selection : undefined;
  useLayoutEffect(() => {
    if (!paused) return;
    const expiry = window.setTimeout(
      () => invalidate(new IdentityError(409)),
      paused.item.validUntil - Date.now(),
    );
    return () => clearTimeout(expiry);
  }, [paused]);
  useLayoutEffect(() => {
    if (!items || !signal) return;
    const checks = new AbortController();
    const active = AbortSignal.any([signal, checks.signal]);
    let timer: number;
    const verify = async () => {
      if (active.aborted) return;
      timer = window.setTimeout(() => invalidate(null), 10000);
      try {
        // A camera or selection shows one request only. Changes at another
        // employer cannot revoke it or select a different recipient.
        const latest = await listDocuments(active);
        const byId = new Map(latest.map((item) => [item.id, item]));
        if (
          focused
            ? !sameRequest(focused, byId.get(focused.id))
            : items.length !== latest.length ||
              items.some((item) => !sameRequest(item, byId.get(item.id)))
        )
          throw new IdentityError(409);
        // A re-login can return identical UUIDs and metadata.
        if (proof) await checkDocument(proof, active);
        if (active.aborted) return;
        clearTimeout(timer);
        timer = window.setTimeout(verify, 15000);
        updateIdle(latest);
      } catch (error) {
        if (!active.aborted) invalidate(error);
      }
    };
    timer = window.setTimeout(verify, 15000);
    const expiry =
      focused?.validUntil ??
      items.reduce(
        (end, item) => Math.min(end, Date.parse(item.deleteAt)),
        Infinity,
      );
    const delay = expiry - Date.now();
    const expires =
      delay <= 2147483647
        ? window.setTimeout(
            () => invalidate(new IdentityError(404)),
            Math.max(delay, 0),
          )
        : undefined;
    const stop = () => {
      clearTimeout(timer);
      clearTimeout(expires);
    };
    signal.addEventListener("abort", stop, { once: true });
    return () => {
      checks.abort();
      stop();
      signal.removeEventListener("abort", stop);
    };
  }, [items, signal, proof, focused]);

  if (disabled) return null;
  return (
    <section
      aria-label={t("personalDocuments")}
      className={styles.item}
      hidden={!available && panel.kind === "loading"}
    >
      <Stack gap="sm">
        <Title order={2} size="h3">
          {t("personalDocuments")}
        </Title>
        <input
          hidden
          ref={input}
          type="file"
          autoComplete="off"
          accept="application/pdf,image/jpeg,image/png"
          onChange={(event) => {
            const item = picking.current;
            picking.current = undefined;
            const file = event.currentTarget.files?.[0];
            event.currentTarget.value = "";
            if (item && file && !document.hidden) void refresh({ item, file });
          }}
        />
        {"message" in panel && panel.message && (
          <Text role="alert">{t(panel.message)}</Text>
        )}
        {paused && <Text role="alert">{t("personalDocumentsPaused")}</Text>}
        {panel.kind === "loading" && <Text role="status">{t("loading")}</Text>}
        {panel.kind === "writing" && (
          <Text role="status">{t("personalDocumentsSending")}</Text>
        )}
        {!limited && panel.kind === "ready" && (
          <>
            {!panel.items.length && <Text>{t("personalDocumentsEmpty")}</Text>}
            {panel.preview?.item.status === "legibilityUnclear" ? (
              <DocumentReview
                item={panel.preview.item}
                authority={panel.signal}
                fail={fail}
                close={() => {
                  // Other employers were hidden, not revalidated, during review.
                  if (!panel.signal.aborted) void refresh();
                }}
                decide={decide}
              />
            ) : (
              panel.preview && (
                <PersonalPreview
                  {...panel.preview}
                  authority={panel.signal}
                  fail={fail}
                  close={() => {
                    if (!panel.signal.aborted)
                      setPanel({ ...panel, preview: undefined });
                  }}
                />
              )
            )}
            {!panel.preview &&
              !camera &&
              !panel.selection &&
              panel.items.some((item) => item.status === "accepted") && (
                <DocumentSearch
                  open={(location, query) =>
                    setPanel({
                      ...panel,
                      preview: { item: location.grant.item, location, query },
                    })
                  }
                  items={panel.items.filter(
                    (item) => item.status === "accepted",
                  )}
                  authority={panel.signal}
                  fail={fail}
                />
              )}
            {panel.items
              .filter(
                (item) =>
                  !panel.preview && (!focused || item.id === focused.id),
              )
              .map((item) => (
                <DocumentCard
                  key={item.id}
                  item={item}
                  authority={panel.signal}
                  camera={camera?.index}
                  startCamera={(index) => setCamera({ item, index })}
                  selection={panel.selection}
                  edit={(selection) => {
                    if (!panel.signal.aborted)
                      setPanel({ ...panel, selection });
                  }}
                  fail={(error) => fail(error, panel.selection)}
                  open={() => setPanel({ ...panel, preview: { item } })}
                  submit={submit}
                  review={refresh}
                  choose={() => {
                    picking.current = item;
                    input.current?.click();
                  }}
                />
              ))}
          </>
        )}
        <Group>
          {panel.kind === "writing" || panel.kind === "loading" ? (
            <Button variant="default" onClick={cancel}>
              {t("userCancel")}
            </Button>
          ) : (
            <>
              <Button
                variant="default"
                disabled={limited}
                onClick={() => void refresh(selection)}
              >
                {t("personalDocumentsRefresh")}
              </Button>
              {paused && (
                <Button variant="default" onClick={() => void refresh()}>
                  {t("personalDocumentsDiscard")}
                </Button>
              )}
            </>
          )}
        </Group>
      </Stack>
    </section>
  );
}

function DocumentCard({
  item,
  authority,
  selection,
  fail,
  submit,
  review,
  open,
  choose,
  camera,
  startCamera,
  edit,
}: {
  camera?: number;
  startCamera: (index: number) => void;
  edit: (selection: Selection) => void;
  item: PersonalDocument;
  authority: AbortSignal;
  selection?: Selection;
  fail: (error: unknown) => void;
  submit: (item: PersonalDocument, original?: File | CapturePage[]) => void;
  review: (selection?: Selection) => void;
  open: () => void;
  choose: () => void;
}) {
  const { t, i18n } = useTranslation();
  const [confirmed, setConfirmed] = useState(false);
  const draft = selection && "pages" in selection ? selection : undefined;
  const file = selection && "file" in selection ? selection.file : undefined;
  const original = file ?? draft?.pages;
  const bytes = draft ? captureSize(draft.pages) : file?.size;
  // Never replace the proof from before the first capture with one from
  // a later list read, even when the request looks identical.
  const binding = selection?.item ?? item;
  const expires = new Date(item.deleteAt).toLocaleString(i18n.language);

  function changePages(next: CaptureDraft) {
    if (!draft) return;
    if (next.pages !== draft.pages) setConfirmed(false);
    if (!next.pages.length) return review();
    if (captureSize(next.pages) === null) edit({ ...draft, limited: true });
    else edit({ item: binding, ...next });
  }

  function captured(photo: CapturePage) {
    if (camera === undefined || authority.aborted) return;
    const pages = (draft?.pages ?? []).toSpliced(camera, 1, photo);
    if (captureSize(pages) === null) {
      if (draft) review({ ...draft, limited: true });
      else fail(new IdentityError(413));
      return;
    }
    review({ item: binding, pages, index: camera });
  }

  return (
    <Paper withBorder p="sm" className={`${styles.item} ${styles.actions}`}>
      <Stack gap="xs">
        <Title order={3} size="h4">
          {t("personalDocumentsPurpose")}
        </Title>
        <Text fw={600}>
          <bdi>{item.qualification}</bdi>
        </Text>
        <Text>
          {t("personalDocumentsEmployer")} <bdi>{item.employer}</bdi>
        </Text>
        <Text>
          {t("personalDocumentsRequest")} {item.id}
        </Text>
        {item.status === "open" || item.status === "accepted" ? (
          <Text size="sm">
            {t("personalDocumentsDelete", { date: expires })}
          </Text>
        ) : (
          <>
            <Text size="sm">
              {t("personalDocumentsIntake", { date: expires })}
            </Text>
            <Text size="sm">
              {t("personalDocumentsRetention", {
                date: new Date(item.retentionUntil).toLocaleString(
                  i18n.language,
                ),
              })}
            </Text>
          </>
        )}
        <Text role="status">{t(`personalDocuments_${item.status}`)}</Text>
        {camera !== undefined && draft && (
          <Text role="status">
            {t(
              camera === draft.pages.length
                ? "personalDocumentsAdd"
                : "personalDocumentsRetake",
            )}{" "}
            · {camera + 1}
          </Text>
        )}
        {camera !== undefined ? (
          <PersonalCamera
            item={binding}
            authority={authority}
            captured={captured}
            close={() => review(draft)}
            fail={fail}
          />
        ) : item.status === "open" && !selection ? (
          <>
            <Text size="sm">{t("personalDocumentsHint")}</Text>
            <Group>
              <Button variant="default" onClick={choose}>
                {t("personalDocumentsChoose")}
              </Button>
              <Button variant="default" onClick={() => startCamera(0)}>
                {t("personalDocumentsCamera")}
              </Button>
            </Group>
          </>
        ) : null}
        {original && camera === undefined && (
          <>
            {draft && (
              <CapturedPages
                draft={draft}
                fail={fail}
                camera={(index) => {
                  setConfirmed(false);
                  startCamera(index);
                }}
                edit={changePages}
              />
            )}
            <Text>
              {file ? (
                <>
                  <bdi>{file.name}</bdi> · {file.type}
                </>
              ) : (
                "JPEG"
              )}{" "}
              · {bytes?.toLocaleString(i18n.language)} Bytes
            </Text>
            <Checkbox
              checked={confirmed}
              onChange={(event) => setConfirmed(event.currentTarget.checked)}
              label={t(
                draft
                  ? "personalDocumentsConfirmPages"
                  : "personalDocumentsConfirm",
              )}
            />
            <Group>
              <Button
                disabled={!confirmed}
                onClick={() => {
                  if (confirmed) submit(binding, original);
                }}
              >
                {t("personalDocumentsSubmit")}
              </Button>
              <Button variant="default" onClick={() => review()}>
                {t("personalDocumentsDiscard")}
              </Button>
            </Group>
          </>
        )}
        {!selection &&
          (item.status === "queued" || item.status === "retry") && (
            <Button onClick={() => submit(item)}>
              {t("personalDocumentsResume")}
            </Button>
          )}
        {!selection && item.status === "legibilityUnclear" && (
          <Button onClick={open}>{t("personalDocumentsReview")}</Button>
        )}
        {!selection && item.status === "accepted" && (
          <Button variant="default" onClick={open}>
            {t("guardAttachmentPreview")}
          </Button>
        )}
      </Stack>
    </Paper>
  );
}
