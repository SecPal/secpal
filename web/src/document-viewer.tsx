// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Button, Group, Stack, Text } from "@mantine/core";
import {
  type ReactNode,
  useEffectEvent,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import {
  drawDocumentPage,
  type DocumentMatch,
  type DocumentPage,
} from "./document-page";
import {
  groupSize,
  loadView,
  type DocumentView,
  type PageLoader,
  type PageSearch,
  type ViewRequest,
} from "./document-view";
import styles from "./document-viewer.module.css";

// The caller binds one viewer to one authorized document version and session.
// Abort before changing either. Load and checkAccess must enforce the current
// rights, including every enabled text operation; pixels alone grant none.
type TextAccess = {
  read: true;
  search?: boolean;
  select?: boolean;
  copy?: boolean;
};
type Props = {
  authority: AbortSignal;
  name: string;
  load: PageLoader;
  searchPages?: PageSearch;
  checkAccess: (signal: AbortSignal) => Promise<void>;
  close: () => void;
  textAccess?: TextAccess;
  initial?: Pick<ViewRequest, "page" | "search">;
  actions?: (signal: AbortSignal, page: number) => ReactNode;
};

type ActiveView = {
  view: DocumentView;
  signal: AbortSignal;
  verify: () => Promise<void>;
  fail: () => void;
};

export function DocumentViewer(props: Props) {
  const { authority, textAccess } = props;
  const [binding] = useState(() => {
    const lifetime = new AbortController();
    return {
      authority,
      rights: { ...textAccess },
      lifetime,
      signal: AbortSignal.any([authority, lifetime.signal]),
    };
  });
  const [closed, setClosed] = useState(false);
  const changed =
    binding.authority !== authority ||
    binding.rights.read !== textAccess?.read ||
    binding.rights.select !== textAccess?.select ||
    binding.rights.search !== textAccess?.search ||
    binding.rights.copy !== textAccess?.copy;
  function close() {
    binding.lifetime.abort();
    setClosed(true);
    props.close();
  }
  const dismiss = useEffectEvent(close);
  useLayoutEffect(() => {
    if (closed) return;
    if (changed || authority.aborted || document.hidden) {
      dismiss();
      return;
    }
    function invalidate() {
      dismiss();
    }
    function visibility() {
      if (document.hidden) invalidate();
    }
    authority.addEventListener("abort", invalidate, { once: true });
    window.addEventListener("pagehide", invalidate);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      authority.removeEventListener("abort", invalidate);
      window.removeEventListener("pagehide", invalidate);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [authority, changed, closed]);
  return closed || changed || authority.aborted ? null : (
    <ViewerSession {...props} authority={binding.signal} close={close} />
  );
}

function ViewerSession({
  authority,
  name,
  load,
  searchPages,
  checkAccess,
  close,
  textAccess,
  initial,
  actions,
}: Props) {
  const { t } = useTranslation();
  const dialog = useRef<HTMLDialogElement>(null);
  const [request, select] = useState<ViewRequest & { failed?: boolean }>(
    initial ?? { page: 1 },
  );
  const [active, setActive] = useState<ActiveView>();
  const readText = textAccess?.read === true;
  const read = useEffectEvent((request: ViewRequest, signal: AbortSignal) =>
    loadView(
      load,
      request,
      readText,
      signal,
      textAccess?.search ? searchPages : undefined,
    ),
  );
  const verifyAccess = useEffectEvent(checkAccess);

  useLayoutEffect(() => {
    const modal = dialog.current!;
    modal.showModal();
    return () => modal.close();
  }, []);

  useLayoutEffect(() => {
    if (request.failed) return;
    const attempt = new AbortController();
    const signal = AbortSignal.any([authority, attempt.signal]);
    let timer: number;
    function fail() {
      if (signal.aborted) return;
      attempt.abort();
      setActive(undefined);
      select({ page: request.page, count: request.count, failed: true });
    }
    async function verify() {
      signal.throwIfAborted();
      const deadline = window.setTimeout(fail, 10_000);
      const clear = () => clearTimeout(deadline);
      signal.addEventListener("abort", clear, { once: true });
      try {
        await verifyAccess(signal);
        signal.throwIfAborted();
      } catch (error) {
        fail();
        throw error;
      } finally {
        clear();
        signal.removeEventListener("abort", clear);
      }
    }
    async function revalidate() {
      try {
        await verify();
        if (!signal.aborted) timer = window.setTimeout(revalidate, 15_000);
      } catch {
        fail();
      }
    }
    async function display() {
      if (signal.aborted) return;
      timer = window.setTimeout(fail, request.resume ? 90_000 : 30_000);
      try {
        const view = await read(request, signal);
        await verify();
        if (signal.aborted) return;
        clearTimeout(timer);
        timer = window.setTimeout(revalidate, 15_000);
        setActive({ view, signal, verify, fail });
      } catch {
        fail();
      }
    }
    setActive(undefined);
    signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    queueMicrotask(display);
    return () => attempt.abort();
  }, [request, authority, readText]);

  const view = active?.view;
  return (
    <dialog
      ref={dialog}
      className={styles.dialog}
      aria-label={t("documentPreview")}
      onCancel={close}
      onCopy={(event) => {
        // Also block native copies of a range spanning multiple controls.
        if (!(event.target instanceof HTMLInputElement)) event.preventDefault();
      }}
    >
      <Stack gap="xs">
        <Group justify="space-between" gap="xs">
          <Text fw={600}>{t("documentPreview")}</Text>
          <Button variant="default" onClick={close}>
            {t("guardAttachmentClose")}
          </Button>
        </Group>
        <Text size="sm">{name}</Text>
        {request.failed ? (
          <Alert color="orange" role="alert">
            <Stack gap="xs">
              {t("documentUnavailable")}
              <Button
                variant="default"
                onClick={() =>
                  select({ page: request.page, count: request.count })
                }
              >
                {t("documentRetry")}
              </Button>
            </Stack>
          </Alert>
        ) : !active ? (
          <Text role="status">{t("loading")}</Text>
        ) : view?.kind === "overview" ? (
          <Overview
            pages={view.pages}
            active={active}
            request={request}
            select={select}
          />
        ) : (
          view?.kind === "page" && (
            <>
              <Page
                page={view.page}
                match={view.match}
                search={request.search}
                active={active}
                select={select}
                access={readText ? textAccess : undefined}
              />
              {actions?.(active.signal, view.page.page)}
            </>
          )
        )}
      </Stack>
    </dialog>
  );
}

function Raster({
  page,
  active,
  label,
  turns = 0,
  zoom,
  match,
}: {
  page: DocumentPage;
  active: ActiveView;
  label?: string;
  turns?: number;
  zoom?: number;
  match?: DocumentMatch;
}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useLayoutEffect(() => {
    const surface = canvas.current!;
    const erase = () => {
      surface.width = surface.height = 0;
    };
    if (active.signal.aborted) return;
    active.signal.addEventListener("abort", erase, { once: true });
    try {
      drawDocumentPage(surface, page, turns, match);
    } catch {
      active.fail();
    }
    return () => {
      active.signal.removeEventListener("abort", erase);
      erase();
    };
  }, [page, turns, match, active]);
  return (
    <canvas
      ref={canvas}
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={!label}
      style={zoom ? { width: `${zoom}%`, height: `${zoom}%` } : undefined}
    />
  );
}

type Navigation = {
  active: ActiveView;
  select: (request: ViewRequest) => void;
};

function Overview({
  pages,
  active,
  request,
  select,
}: Navigation & { pages: DocumentPage[]; request: ViewRequest }) {
  const { t } = useTranslation();
  const first = request.overview!;
  return (
    <>
      <Group gap="xs" justify="center">
        <Button
          variant="default"
          onClick={() => select({ page: request.page, count: request.count })}
        >
          {t("documentBack")}
        </Button>
        <Button
          variant="default"
          disabled={first === 1}
          onClick={() => select({ ...request, overview: first - groupSize })}
        >
          {t("documentPreviousPages")}
        </Button>
        <Button
          variant="default"
          disabled={first + groupSize > request.count!}
          onClick={() => select({ ...request, overview: first + groupSize })}
        >
          {t("documentNextPages")}
        </Button>
      </Group>
      <div
        className={styles.overview}
        role="group"
        aria-label={t("documentOverview")}
      >
        {pages.map((item) => (
          <button
            key={item.page}
            type="button"
            aria-current={item.page === request.page ? "page" : undefined}
            onClick={() => select({ page: item.page, count: item.pageCount })}
          >
            <Raster page={item} active={active} />
            {t("documentPage", { page: item.page, total: item.pageCount })}
          </button>
        ))}
      </div>
    </>
  );
}

function Page({
  page,
  match,
  search,
  active,
  select,
  access,
}: Navigation & {
  page: DocumentPage;
  match?: DocumentMatch;
  search?: ViewRequest["search"];
  access?: TextAccess;
}) {
  const { t } = useTranslation();
  const [zoom, setZoom] = useState(100);
  const [turns, setTurns] = useState(0);
  const [query, setQuery] = useState(search?.query ?? "");
  const [show, setShow] = useState(false);
  const count = page.pageCount;
  const number = page.page;
  const label = t("documentPage", { page: number, total: count });
  const current = search?.query === query;
  const go = (page: number) => select({ page, count });
  const searchBox = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => {
    const field = searchBox.current;
    if (!field) return;
    if (search) field.focus();
    return () => {
      field.value = "";
    };
  }, [search]);
  function find() {
    if (query.trim())
      select({
        page: number,
        count,
        search: { query, start: current && match ? match.last + 1 : 0 },
      });
  }
  return (
    <>
      <Group gap="xs" justify="center">
        {count > 1 && (
          <Button
            variant="default"
            disabled={number === 1}
            onClick={() => go(number - 1)}
          >
            {t("guardPrevious")}
          </Button>
        )}
        <Text role="status">{label}</Text>
        {count > 1 && (
          <>
            <Button
              variant="default"
              disabled={number === count}
              onClick={() => go(number + 1)}
            >
              {t("guardNext")}
            </Button>
            <select
              className={styles.control}
              aria-label={t("documentChoose")}
              value={number}
              onChange={(event) => go(Number(event.currentTarget.value))}
            >
              {Array.from({ length: count }, (_, i) => (
                <option key={i} value={i + 1}>
                  {i + 1}
                </option>
              ))}
            </select>
            <Button
              variant="default"
              onClick={() =>
                select({
                  page: number,
                  count,
                  overview: number - ((number - 1) % groupSize),
                })
              }
            >
              {t("documentOverview")}
            </Button>
          </>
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
        <Button variant="default" onClick={() => setTurns((turns + 1) % 4)}>
          {t("documentRotate")}
        </Button>
      </Group>
      {access?.search === true && (
        <>
          <Group gap="xs" justify="center" role="search">
            <input
              ref={searchBox}
              type="search"
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  find();
                }
              }}
              aria-label={t("documentSearch")}
              placeholder={t("documentSearch")}
              className={styles.control}
              maxLength={128}
              value={query}
              autoComplete="off"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="off"
              onChange={(event) => setQuery(event.currentTarget.value)}
            />
            <Button variant="default" onClick={find} disabled={!query.trim()}>
              {t("documentFind")}
            </Button>
          </Group>
          {current && (
            <Text role="status" size="sm">
              {t(match ? "documentFound" : "documentNoMatch")}
            </Text>
          )}
        </>
      )}
      <div
        className={styles.viewport}
        tabIndex={0}
        role="region"
        aria-label={t("documentPreview")}
      >
        <Raster
          page={page}
          active={active}
          turns={turns}
          zoom={zoom}
          match={current ? match : undefined}
          label={`${t("documentPreview")} · ${label}`}
        />
      </div>
      {access && (
        <>
          <Text role="status" size="sm">
            {t(
              page.text?.status === "recognized"
                ? "documentRecognized"
                : page.text?.status === "uncertain"
                  ? "documentUncertain"
                  : "documentMissing",
            )}
          </Text>
          {page.text?.retry && (
            <Button
              variant="default"
              onClick={() => select({ page: number, count, resume: true })}
            >
              {t("documentRunOcr")}
            </Button>
          )}
          {!!page.text?.words.length && (
            <>
              <Button
                variant="default"
                aria-expanded={show}
                onClick={() => setShow(!show)}
              >
                {t(show ? "documentHide" : "documentShow")}
              </Button>
              {show && (
                <Reading
                  value={page.text.words.map((word) => word.text).join(" ")}
                  active={active}
                  access={access}
                />
              )}
            </>
          )}
        </>
      )}
    </>
  );
}

function Reading({
  value,
  active,
  access,
}: {
  value: string;
  active: ActiveView;
  access: TextAccess;
}) {
  const { t } = useTranslation();
  const area = useRef<HTMLTextAreaElement>(null);
  const [status, setStatus] = useState<"busy" | "done" | "error" | "empty">();
  const allowed = access.select === true && access.copy === true;
  useLayoutEffect(() => {
    const input = area.current;
    if (!input) return;
    return () => {
      input.value = input.defaultValue = "";
    };
  }, []);
  async function copy() {
    const input = area.current;
    if (!input || !allowed || status === "busy") return;
    const { selectionStart, selectionEnd } = input;
    if (selectionStart === selectionEnd) return setStatus("empty");
    setStatus("busy");
    try {
      await active.verify();
      if (active.signal.aborted || area.current !== input) return;
      await navigator.clipboard.writeText(
        value.slice(selectionStart, selectionEnd),
      );
      if (!active.signal.aborted) setStatus("done");
    } catch {
      if (!active.signal.aborted) setStatus("error");
    }
  }
  return (
    <Stack
      gap="xs"
      onDragStart={(event) => event.preventDefault()}
      onCut={(event) => event.preventDefault()}
      onCopy={(event) => {
        event.preventDefault();
        void copy();
      }}
    >
      {access.select === true ? (
        <textarea
          ref={area}
          className={styles.control}
          rows={5}
          readOnly
          aria-label={t("documentText")}
          value={value}
          spellCheck={false}
          autoComplete="off"
        />
      ) : (
        <Text className={styles.readOnly}>{value}</Text>
      )}
      {allowed && (
        <Button variant="default" disabled={status === "busy"} onClick={copy}>
          {t("documentCopy")}
        </Button>
      )}
      {status && status !== "busy" && (
        <Text role="status">
          {t(
            status === "done"
              ? "documentCopied"
              : status === "empty"
                ? "documentSelect"
                : "documentCopyFailed",
          )}
        </Text>
      )}
    </Stack>
  );
}
