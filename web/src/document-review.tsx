// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Button, Group, Text } from "@mantine/core";
import { useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { DocumentViewer } from "./document-viewer";
import {
  checkDocument,
  loadReviewPage,
  type PersonalDocument,
} from "./personal-document-client";

type Review = {
  item: PersonalDocument;
  authority: AbortSignal;
  close: () => void;
  fail: (error: unknown) => void;
  decide: (item: PersonalDocument, pages?: string[]) => void;
};

export function DocumentReview({
  item,
  authority,
  close,
  fail,
  decide,
}: Review) {
  const { t, i18n } = useTranslation();
  const receipts = useRef(new Map<number, string>());
  const [shown, setShown] = useState(new Set<number>());
  const date = (value: string | number) =>
    new Date(value).toLocaleString(i18n.language);
  const title = [
    t("personalDocumentsPurpose"),
    item.qualification,
    item.employer,
    item.id,
    t("personalDocumentsDecision", { date: date(item.validUntil) }),
    t("personalDocumentsIntake", { date: date(item.deleteAt) }),
    t("personalDocumentsRetention", { date: date(item.retentionUntil) }),
  ].join(" · ");
  return (
    <DocumentViewer
      name={title}
      authority={authority}
      close={close}
      checkAccess={async (signal) => {
        try {
          await checkDocument(item, signal);
        } catch (error) {
          if (!signal.aborted) fail(error);
          throw error;
        }
      }}
      load={async (number, _count, signal) => {
        try {
          const { raster, receipt } = await loadReviewPage(
            item,
            number,
            signal,
          );
          signal.throwIfAborted();
          receipts.current.set(number, receipt);
          return raster;
        } catch (error) {
          if (!signal.aborted) fail(error);
          throw error;
        }
      }}
      actions={(signal, page) => (
        <Decision
          signal={signal}
          page={page}
          shown={shown}
          setShown={setShown}
          count={item.pageCount}
          decide={(readable) => {
            if (signal.aborted || document.hidden) return;
            if (!readable) return decide(item);
            if (shown.size !== item.pageCount) return;
            const pages = Array.from({ length: item.pageCount }, (_, i) =>
              receipts.current.get(i + 1),
            );
            if (pages.every((value) => value !== undefined))
              decide(item, pages);
          }}
        />
      )}
    />
  );
}

// Only the checked full-page view mounts these controls, after its canvas.
// Fetching a thumbnail or a failed/aborted display does not count.
function Decision({
  signal,
  page,
  shown,
  setShown,
  count,
  decide,
}: {
  signal: AbortSignal;
  page: number;
  shown: Set<number>;
  setShown: (pages: Set<number>) => void;
  count: number;
  decide: (readable: boolean) => void;
}) {
  const { t } = useTranslation();
  useLayoutEffect(() => {
    if (!signal.aborted && !shown.has(page)) setShown(new Set(shown).add(page));
  }, [signal, page, shown, setShown]);
  return (
    <>
      <Text role="status">
        {t("personalDocumentsCheck", { shown: shown.size, count })}
      </Text>
      <Group>
        <Button disabled={shown.size !== count} onClick={() => decide(true)}>
          {t("personalDocumentsReadable")}
        </Button>
        <Button variant="outline" color="red" onClick={() => decide(false)}>
          {t("personalDocumentsReplace")}
        </Button>
      </Group>
    </>
  );
}
