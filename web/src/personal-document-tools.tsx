// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Button,
  Checkbox,
  Group,
  Paper,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useEffectEvent, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { DocumentViewer } from "./document-viewer";
import { IdentityError } from "./identity-client";
import {
  checkDocument,
  loadPersonalPage,
  type PersonalDocument,
} from "./personal-document-client";
import {
  downloadPdf,
  loadReleasedPage,
  permission,
  searchDocuments,
  searchLimit,
  verify,
  type Grant,
  type Location,
} from "./personal-document-use";
import styles from "./tenants.module.css";

type Session = { authority: AbortSignal; fail: (error: unknown) => void };

export function PersonalPreview({
  item,
  authority,
  fail,
  close,
  location,
  query,
}: Session & {
  item: PersonalDocument;
  close: () => void;
  location?: Location;
  query?: string;
}) {
  const { t } = useTranslation();
  // Pin the original proof. Idle list refreshes never renew an open viewer.
  const [original] = useState(item);
  const [grant, setGrant] = useState<Grant | null>();
  const onFailure = useEffectEvent(fail);
  useLayoutEffect(() => {
    const attempt = new AbortController();
    const signal = AbortSignal.any([authority, attempt.signal]);
    const deadline = window.setTimeout(() => onFailure(null), 15000);
    async function open() {
      try {
        if (location) await verify(location.grant, signal);
        const current = location?.grant ?? (await permission(original, signal));
        if (!signal.aborted) setGrant(current);
      } catch (error) {
        if (signal.aborted) return;
        // Only initial discovery may fall back to the separately checked
        // raster. An established grant or search result must never downgrade.
        if (
          !location &&
          error instanceof IdentityError &&
          [404, 429, 503].includes(error.status)
        )
          setGrant(null);
        else onFailure(error);
      } finally {
        clearTimeout(deadline);
      }
    }
    void open();
    return () => {
      clearTimeout(deadline);
      attempt.abort();
    };
  }, [authority, original, location]);
  if (grant === undefined) return <Text role="status">{t("loading")}</Text>;
  function onAccessError(error: unknown, signal: AbortSignal): never {
    if (
      !signal.aborted &&
      error instanceof IdentityError &&
      [401, 403, 404, 409].includes(error.status)
    )
      fail(error);
    throw error;
  }
  return (
    <DocumentViewer
      name={`${original.employer} · ${original.id}`}
      authority={authority}
      close={close}
      initial={
        location && {
          page: location.page,
          search:
            location.match && query
              ? { query, start: location.match.first, expected: location.match }
              : undefined,
        }
      }
      textAccess={
        grant
          ? { read: true, search: true, select: true, copy: true }
          : undefined
      }
      actions={(signal) =>
        grant?.export ? (
          <PdfCopy grant={grant} authority={signal} fail={fail} />
        ) : !grant ? (
          <Text size="sm">{t("documentsRasterOnly")}</Text>
        ) : null
      }
      checkAccess={async (signal) => {
        try {
          if (grant) await verify(grant, signal);
          else await checkDocument(original, signal);
        } catch (error) {
          if (!signal.aborted) fail(error);
          throw error;
        }
      }}
      searchPages={
        grant
          ? async (query, signal) => {
              try {
                const { locations } = await searchDocuments(
                  [grant],
                  query,
                  signal,
                );
                return new Map(
                  locations.flatMap(({ page, match }) =>
                    match ? [[page, match] as const] : [],
                  ),
                );
              } catch (error) {
                return onAccessError(error, signal);
              }
            }
          : undefined
      }
      load={async (page, _count, signal, mode) => {
        try {
          if (grant && mode !== "overview")
            return await loadReleasedPage(
              grant,
              page,
              signal,
              mode === "resume",
            );
          return await loadPersonalPage(original, page, signal, grant?.viewId);
        } catch (error) {
          return onAccessError(error, signal);
        }
      }}
    />
  );
}

function PdfCopy({ grant, authority, fail }: Session & { grant: Grant }) {
  const { t } = useTranslation();
  const [message, setMessage] = useState<
    | "loading"
    | "documentsPdfMissing"
    | "documentsPdfUncertain"
    | "documentsPdfLimit"
    | "documentsPdfFailed"
  >();
  async function save() {
    const timeout = AbortSignal.timeout(90000);
    const signal = AbortSignal.any([authority, timeout]);
    setMessage("loading");
    try {
      const status = await downloadPdf(grant, signal);
      if (!signal.aborted)
        setMessage(
          status === "incomplete"
            ? "documentsPdfMissing"
            : "documentsPdfUncertain",
        );
    } catch (error) {
      if (authority.aborted) return;
      if (
        error instanceof IdentityError &&
        [401, 403, 404, 409].includes(error.status)
      )
        return fail(error);
      setMessage(
        error instanceof IdentityError && error.status === 422
          ? "documentsPdfLimit"
          : "documentsPdfFailed",
      );
    }
  }
  return (
    <>
      <Text size="sm">{t("documentsPdfHint")}</Text>
      <Button variant="default" disabled={message === "loading"} onClick={save}>
        {t("documentsPdf")}
      </Button>
      {message && <Text role="status">{t(message)}</Text>}
    </>
  );
}

type Results = Awaited<ReturnType<typeof searchDocuments>>;

export function DocumentSearch({
  items,
  authority,
  fail,
  open,
}: Session & {
  items: PersonalDocument[];
  open: (row: Location, query: string) => void;
}) {
  const { t } = useTranslation();
  const [selected, setSelected] = useState<Grant[]>([]);
  const [checking, setChecking] = useState<string>();
  const [denied, setDenied] = useState(false);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<Results>();
  const [busy, setBusy] = useState(false);
  const active = useRef<AbortController>(undefined);
  const input = useRef<HTMLInputElement>(null);

  useLayoutEffect(() => {
    const field = input.current;
    return () => {
      active.current?.abort();
      if (field) field.value = "";
    };
  }, [authority]);

  function clear() {
    active.current?.abort();
    active.current = undefined;
    setResults(undefined);
    setBusy(false);
  }
  async function toggle(item: PersonalDocument, checked: boolean) {
    clear();
    setDenied(false);
    if (checked) {
      setSelected(selected.filter((row) => row.item.id !== item.id));
      return;
    }
    // Pin the chosen rendition before the query is submitted. A denied
    // selection must not silently turn into a search of the remaining rows.
    setChecking(item.id);
    const attempt = new AbortController();
    active.current = attempt;
    const signal = AbortSignal.any([
      authority,
      attempt.signal,
      AbortSignal.timeout(10000),
    ]);
    try {
      const grant = await permission(item, signal);
      signal.throwIfAborted();
      setSelected([...selected, grant]);
    } catch (error) {
      if (authority.aborted || attempt.signal.aborted) return;
      if (error instanceof IdentityError && error.status === 404) {
        setSelected([]);
        setQuery("");
        setDenied(true);
      } else fail(error);
    } finally {
      if (!authority.aborted && !attempt.signal.aborted) setChecking(undefined);
    }
  }
  async function find() {
    if (!query.trim() || !selected.length || busy || checking) return;
    clear();
    const attempt = new AbortController();
    active.current = attempt;
    const signal = AbortSignal.any([authority, attempt.signal]);
    // Never show even a count until every selected view has been checked,
    // including the views with no hits. Revalidate while results are visible.
    let timer = window.setTimeout(() => fail(null), 30000);
    signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    async function revalidate(data: Results) {
      try {
        for (const grant of data.grants.values()) await verify(grant, signal);
        if (signal.aborted) return;
        clearTimeout(timer);
        timer = window.setTimeout(() => {
          timer = window.setTimeout(() => fail(null), 10000);
          void revalidate(data);
        }, 15000);
        setResults(data);
        setBusy(false);
      } catch (error) {
        if (!signal.aborted) fail(error);
      }
    }
    try {
      const data = await searchDocuments(selected, query.trim(), signal);
      if (!signal.aborted) await revalidate(data);
    } catch (error) {
      if (!signal.aborted) fail(error);
    }
  }

  return (
    <Paper p="sm" withBorder className={styles.item}>
      <Stack gap="xs">
        <Title order={3} size="h4">
          {t("documentsSearch")}
        </Title>
        <Text size="sm">{t("documentsScope", { limit: searchLimit })}</Text>
        {items.map((item) => {
          const checked = selected.some((row) => row.item.id === item.id);
          return (
            <Checkbox
              key={item.id}
              checked={checked || checking === item.id}
              disabled={
                !!checking || (!checked && selected.length >= searchLimit)
              }
              label={
                <bdi>
                  {item.employer} · {item.id}
                </bdi>
              }
              onChange={() => void toggle(item, checked)}
            />
          );
        })}
        {denied && <Text role="alert">{t("documentsDenied")}</Text>}
        <TextInput
          disabled={!!checking}
          type="search"
          ref={input}
          label={t("documentsSearch")}
          maxLength={128}
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          spellCheck={false}
          value={query}
          onChange={(event) => {
            clear();
            setQuery(event.currentTarget.value);
          }}
          onKeyDown={(event) => {
            if (event.key === "Enter" && !event.nativeEvent.isComposing) {
              event.preventDefault();
              void find();
            }
          }}
        />
        <Group>
          <Button
            onClick={find}
            disabled={busy || !!checking || !selected.length || !query.trim()}
          >
            {t("documentsSearch")}
          </Button>
          {busy && (
            <Button variant="default" onClick={clear}>
              {t("userCancel")}
            </Button>
          )}
        </Group>
        {(busy || checking) && <Text role="status">{t("loading")}</Text>}
        {results && (
          <>
            <Text role="status">
              {t(
                results.locations.some((row) => row.match)
                  ? "documentsResults"
                  : "documentNoMatch",
              )}
            </Text>
            {results.locations.map((row) => (
              <Stack key={row.grant.item.id + ":" + row.page} gap="xs">
                <Text>
                  <bdi>
                    {row.grant.item.employer} · {row.grant.item.id}
                  </bdi>
                </Text>
                <Button
                  variant="default"
                  onClick={() => {
                    clear();
                    open(row, query.trim());
                  }}
                >
                  {t(
                    row.match
                      ? "documentsHit"
                      : row.retry
                        ? "documentsMissingRetry"
                        : "documentsMissing",
                    { page: row.page },
                  )}
                </Button>
              </Stack>
            ))}
          </>
        )}
      </Stack>
    </Paper>
  );
}
