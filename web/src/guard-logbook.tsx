// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import type * as ApiModels from "./api.schema";
import {
  Alert,
  Badge,
  Button,
  Checkbox,
  Group,
  Loader,
  MultiSelect,
  NativeSelect,
  Paper,
  Radio,
  SimpleGrid,
  Stack,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from "@mantine/core";
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useTranslation } from "react-i18next";
import {
  GuardFilePicker,
  GuardOriginalView,
  sendGuardAttachments,
  useGuardAttachmentAuthority,
  type GuardDraftFile,
} from "./guard-attachments";
import {
  GuardFeedback,
  GuardHardwareNotice,
  GuardSettings,
} from "./guard-admin";
import {
  currentGuardTime,
  emptyTime,
  guardCan,
  guardDenied,
  guardLabel,
  guardReasonMatches,
  guardStatus,
  guardTime,
  requestId,
  type Answers,
  type GuardExport,
  type GuardRequest,
  type GuardTimeValue,
} from "./guard-client";

type Entry = ApiModels.GuardEntry;
type Form = ApiModels.GuardForm;
type Content = ApiModels.GuardContent;
type Setup = ApiModels.GuardSetup;
type Query = ApiModels.GuardQuery;
type RelatedMatter = { id: string; confidential: boolean };

export const actions = {
  recorded: "guardRecorded",
  opened: "guardOpenMatter",
  linked: "guardContribute",
  corrected: "guardCorrected",
  supplemented: "guardSupplemented",
  cancelled: "guardCancelled",
  flagged: "guardFlagged",
  closed: "guardClosedAction",
  reopened: "guardReopened",
  held: "guardHeld",
  released: "guardReleased",
  "offline-clarification": "guardOffline_clarification",
  "offline-accepted": "guardOffline_accepted",
  "offline-declined": "guardOffline_declined",
} as const;

const defaultQuery: Query = {
  bookId: null,
  search: null,
  categoryId: null,
  from: null,
  until: null,
  cursor: null,
  confidential: false,
  changed: false,
  openMatters: false,
};

export function saveBrowserProof(proof: ApiModels.GuardProof) {
  const blob = new Blob([JSON.stringify(proof, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "secpal-guard-evidence.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return Promise.resolve();
}

function TimeFields({
  label,
  value,
  onChange,
  required,
  current = false,
}: {
  label: string;
  value: GuardTimeValue;
  onChange: (value: GuardTimeValue) => void;
  required?: boolean;
  current?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <Group align="end">
      <TextInput
        label={label}
        type="datetime-local"
        step={1}
        required={required}
        value={value.local}
        onChange={(event) =>
          onChange({ ...value, local: event.currentTarget.value })
        }
      />
      <TextInput
        label={t("guardOffset")}
        placeholder="+01:00"
        required={required || !!value.local}
        pattern="Z|[+-][0-9]{2}:[0-9]{2}"
        maxLength={6}
        value={value.offset}
        onChange={(event) =>
          onChange({ ...value, offset: event.currentTarget.value })
        }
      />
      {current && (
        <Button variant="light" onClick={() => onChange(currentGuardTime())}>
          {t("guardNow")}
        </Button>
      )}
    </Group>
  );
}

export function GuardFields({
  form,
  answers,
  original,
  onChange,
}: {
  form: Form;
  answers: Answers;
  original?: Answers;
  onChange: (answers: Answers) => void;
}) {
  const { t, i18n } = useTranslation();
  function assign(key: string, value: string | string[]) {
    const next = { ...answers };
    if (value.length) next[key] = value;
    else delete next[key];
    onChange(next);
  }
  return (
    <>
      {form.fields
        .filter((field) => original?.[field.key] === undefined)
        .map((field) => {
          const label = guardLabel(field.label, i18n.language);
          const value = answers[field.key];
          const text = typeof value === "string" ? value : "";
          const required = field.required && original === undefined;
          const values = field.choices.map((choice) => ({
            value: choice.key,
            label: guardLabel(choice.label, i18n.language),
          }));
          if (field.kind === "multiple")
            return (
              <MultiSelect
                key={field.key}
                label={label}
                data={values}
                value={Array.isArray(value) ? value : []}
                onChange={(next) => assign(field.key, next)}
                required={required}
                clearable
              />
            );
          if (field.kind === "single" || field.kind === "ternary")
            return (
              <NativeSelect
                key={field.key}
                label={label}
                required={required}
                value={text}
                onChange={(event) =>
                  assign(field.key, event.currentTarget.value)
                }
                data={[
                  { value: "", label: t("guardUnanswered") },
                  ...(field.kind === "ternary"
                    ? [
                        { value: "yes", label: t("guardYes") },
                        { value: "no", label: t("guardNo") },
                        { value: "unknown", label: t("guardUnknown") },
                      ]
                    : values),
                ]}
              />
            );
          if (field.kind === "long")
            return (
              <Textarea
                key={field.key}
                label={label}
                value={text}
                maxLength={4000}
                autosize
                required={required}
                onChange={(event) =>
                  assign(field.key, event.currentTarget.value)
                }
              />
            );
          return (
            <TextInput
              key={field.key}
              label={label}
              value={text}
              maxLength={160}
              required={required}
              type={
                field.kind === "date" || field.kind === "time"
                  ? field.kind
                  : "text"
              }
              inputMode={field.kind === "number" ? "decimal" : undefined}
              pattern={
                field.kind === "number" ? "-?[0-9]+([.][0-9]+)?" : undefined
              }
              onChange={(event) => assign(field.key, event.currentTarget.value)}
            />
          );
        })}
    </>
  );
}

export function ContentView({
  form,
  content,
  previous,
}: {
  form: Form;
  content: Content;
  previous?: Content;
}) {
  const { t, i18n } = useTranslation();
  const answers = content.answers as Answers;
  const before = previous?.answers as Answers | undefined;
  function show(
    field: Form["fields"][number],
    value: string | string[] | undefined,
  ) {
    if (value === undefined) return t("guardUnanswered");
    if (field.kind === "ternary")
      return t(
        value === "yes"
          ? "guardYes"
          : value === "no"
            ? "guardNo"
            : "guardUnknown",
      );
    return (Array.isArray(value) ? value : [value])
      .map((key) => {
        const match = field.choices.find((choice) => choice.key === key);
        return match ? guardLabel(match.label, i18n.language) : key;
      })
      .join(", ");
  }
  return (
    <Stack gap="xs">
      {previous && previous.title !== content.title && (
        <Text size="sm">
          <del>{previous.title}</del> → {content.title}
        </Text>
      )}
      {content.notes && (
        <Text style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
          {content.notes}
        </Text>
      )}
      {previous && previous.notes !== content.notes && previous.notes && (
        <Text size="sm">
          {t("guardOldValue")} <del>{previous.notes}</del>
        </Text>
      )}
      {form.fields.map((field) => {
        const answer = answers[field.key];
        const changed =
          before &&
          JSON.stringify(before[field.key]) !== JSON.stringify(answer);
        if (answer === undefined && !changed) return null;
        return (
          <Text
            key={field.key}
            size="sm"
            style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
          >
            <strong>{guardLabel(field.label, i18n.language)} </strong>
            {changed && (
              <>
                <del>{show(field, before[field.key])}</del> →{" "}
              </>
            )}
            {show(field, answer)}
          </Text>
        );
      })}
    </Stack>
  );
}

function retryable(error: Error | null) {
  if (!error) return false;
  // A DOM AbortError has legacy code 20, not an HTTP status.
  if (error.name === "AbortError") return true;
  const status = guardStatus(error);
  return status === 0 || status === 429 || status >= 500;
}

function RecordEntry({
  setup,
  scope,
  request,
  onRecorded,
  onSending,
  related,
  unavailable,
}: {
  setup: Setup;
  scope: string;
  request: GuardRequest;
  onRecorded: () => void;
  onSending: () => void;
  related: RelatedMatter | null;
  unavailable: boolean;
}) {
  const { t, i18n } = useTranslation();
  const confidential = related?.confidential === true;
  const books = setup.books.filter((book) => !book.archived);
  const templates = setup.templates.filter((template) => template.enabled);
  const [book, setBook] = useState(
    books.find((item) => item.general)?.id ?? books[0]?.id ?? "",
  );
  const [category, setCategory] = useState("");
  const [occurred, setOccurred] = useState(emptyTime);
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [files, setFiles] = useState<GuardDraftFile[]>([]);
  const authority = useGuardAttachmentAuthority(!unavailable);
  const [attachmentDenial, setAttachmentDenial] = useState<Error | null>(null);
  const [answers, setAnswers] = useState<Answers>({});
  const [open, setOpen] = useState(false);
  const [visibility, setVisibility] = useState(
    related ? (confidential ? "confidential" : "regular") : "",
  );
  const [route, setRoute] = useState("");
  const template = templates.find((item) => item.categoryId === category);
  const routes = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "routes"],
    enabled: !unavailable && visibility === "confidential" && !related,
    retry: false,
    queryFn: () => request<ApiModels.GuardRouteDirectory>("routes"),
  });
  const write = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: ({
      record,
      files,
      authority,
    }: {
      record: ApiModels.GuardRecord;
      files: GuardDraftFile[];
      authority?: AbortSignal;
    }) =>
      files.length
        ? sendGuardAttachments(
            request,
            "entries-with-attachments",
            { record },
            files,
            authority,
          )
        : request<ApiModels.GuardReceipt>("entries", record),
    onSuccess: onRecorded,
    onError: (error, input) => {
      if (input.files.length && guardDenied(error)) {
        setFiles([]);
        setAttachmentDenial(error);
        write.reset();
      }
    },
    onMutate: onSending,
  });
  const retry = retryable(write.error);
  const choice =
    related && confidential
      ? { route: "matter", membershipId: setup.membershipId }
      : !routes.isError &&
        routes.data?.routes.find((item) => item.route === route);
  if (unavailable) return null;
  if (!books.length) return <Alert>{t("guardNoSetup")}</Alert>;
  return (
    <Stack
      renderRoot={(props) => <form {...props} autoComplete="off" />}
      onSubmit={(event) => {
        event.preventDefault();
        const time = guardTime(occurred);
        if (
          !template ||
          !time ||
          !visibility ||
          (template.form.attachmentsRequired && !files.length) ||
          (visibility === "confidential" && !choice)
        )
          return;
        if (
          write.isPending ||
          retry ||
          attachmentDenial ||
          (files.length && !authority)
        )
          return;
        write.mutate({
          files,
          authority,
          record: {
            requestId: requestId(),
            bookId: book,
            categoryId: template.categoryId,
            templateVersion: template.version,
            occurredAt: time,
            capturedAt: new Date().toISOString(),
            content: { title, notes: notes || null, answers },
            confidential: visibility === "confidential",
            route: choice ? choice.route : null,
            expectedRecipient: choice ? choice.membershipId : null,
            openMatter: !related && open,
            matterId: related?.id ?? null,
          },
        });
      }}
    >
      <Title order={2}>{t(related ? "guardContribute" : "guardNew")}</Title>
      <GuardFeedback
        error={attachmentDenial ?? write.error ?? routes.error}
        uploading={!!write.error && files.length > 0}
        writing
      />
      {write.isPending && files.length > 0 && (
        <Text role="status">{t("guardAttachmentUploading")}</Text>
      )}
      <fieldset
        disabled={write.isPending || retry || !!attachmentDenial}
        style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
      >
        <Stack>
          <NativeSelect
            label={t("guardBook")}
            value={book}
            onChange={(event) => setBook(event.currentTarget.value)}
            required
            data={books.map((option) => ({
              value: option.id,
              label: option.general ? t("guardGeneral") : option.name,
            }))}
          />
          <NativeSelect
            label={t("guardCategory")}
            required
            value={category}
            onChange={(event) => {
              const selected = event.currentTarget.value;
              setCategory(selected);
              setAnswers({});
              setRoute("");
              if (!related)
                setVisibility(
                  templates.find((item) => item.categoryId === selected)
                    ?.confidentialDefault
                    ? "confidential"
                    : "",
                );
            }}
            data={[
              { value: "", label: t("guardChoose") },
              ...templates.map((item) => ({
                value: item.categoryId,
                label: guardLabel(item.form.label, i18n.language),
              })),
            ]}
          />
          <TimeFields
            label={t("guardOccurred")}
            value={occurred}
            onChange={setOccurred}
            required
            current
          />
          <TextInput
            label={t("guardTitle")}
            value={title}
            onChange={(event) => setTitle(event.currentTarget.value)}
            maxLength={160}
            required
          />
          {template && (
            <GuardFields
              form={template.form}
              answers={answers}
              onChange={setAnswers}
            />
          )}
          <Textarea
            label={t("guardNotes")}
            maxLength={8000}
            value={notes}
            onChange={(event) => setNotes(event.currentTarget.value)}
            autosize
          />
          {guardCan(setup.permissions, 30) && !related && (
            <Checkbox
              label={t("guardOpenMatter")}
              checked={open}
              onChange={(event) => setOpen(event.currentTarget.checked)}
            />
          )}
          <Radio.Group
            label={t("guardAskConfidential")}
            value={visibility}
            onChange={(value) => {
              setVisibility(value);
              setRoute("");
            }}
            required
          >
            <Stack gap="xs" mt="xs">
              <Radio
                value="regular"
                label={t("guardRegular")}
                disabled={!!related && confidential}
              />
              <Radio
                value="confidential"
                label={t("guardConfidential")}
                disabled={
                  !guardCan(setup.permissions, 31) ||
                  (!!related && !confidential)
                }
              />
            </Stack>
          </Radio.Group>
          {visibility === "confidential" &&
            (related ? (
              <Text size="sm">{t("guardConfidentialInbox")}</Text>
            ) : (
              <>
                <Text size="sm">{t("guardRouteHelp")}</Text>
                <NativeSelect
                  label={t("guardRoute")}
                  value={route}
                  required
                  onChange={(event) => setRoute(event.currentTarget.value)}
                  data={[
                    { value: "", label: t("guardChoose") },
                    ...(routes.isError ? [] : (routes.data?.routes ?? [])).map(
                      (item) => ({
                        value: item.route,
                        label: `${t(item.route === "primary" ? "guardPrimary" : "guardAlternate")} · ${item.name}`,
                      }),
                    ),
                  ]}
                />
                {!routes.isPending && !routes.data?.routes.length && (
                  <Text role="status">{t("guardNoRoute")}</Text>
                )}
              </>
            ))}
          {template && !attachmentDenial && (
            <GuardFilePicker
              files={files}
              onChange={setFiles}
              required={template.form.attachmentsRequired}
              onlineFormats={setup.attachmentFormats}
            />
          )}
          <Button
            type="submit"
            disabled={
              !template ||
              !visibility ||
              (template.form.attachmentsRequired && !files.length) ||
              (visibility === "confidential" && !choice)
            }
            loading={write.isPending}
          >
            {t("guardSave")}
          </Button>
        </Stack>
      </fieldset>
      {retry && write.variables && (
        <Button
          disabled={!authority}
          onClick={() => write.mutate({ ...write.variables!, authority })}
        >
          {t("guardRetry")}
        </Button>
      )}
      {!visibility && <Text size="sm">{t("guardSelectVisibility")}</Text>}
    </Stack>
  );
}

export function EditEntry({
  entry,
  onlineFormats,
  kind,
  request,
  offline,
  onSaved,
  onSending,
  onUploadVersion,
}: {
  entry: Pick<Entry, "id" | "version" | "form" | "content">;
  kind: keyof typeof actions;
  onlineFormats?: string[];
  request?: GuardRequest;
  offline?: {
    save: (
      change: ApiModels.GuardChange,
      files: GuardDraftFile[],
      authority: AbortSignal,
    ) => Promise<void>;
    importOriginal?: () => Promise<Blob | undefined>;
    pngAttachments?: boolean;
  };
  onSaved: () => void;
  onSending: () => void;
  onUploadVersion?: (version?: string) => void;
}) {
  const { t } = useTranslation();
  const correction = kind === "corrected";
  const supplement = kind === "supplemented";
  const [title, setTitle] = useState(entry.content.title);
  const [notes, setNotes] = useState(
    correction ? (entry.content.notes ?? "") : "",
  );
  const [occurred, setOccurred] = useState(emptyTime);
  const [answers, setAnswers] = useState<Answers>(
    correction ? (entry.content.answers as Answers) : {},
  );
  const [reason, setReason] = useState("");
  const [files, setFiles] = useState<GuardDraftFile[]>([]);
  const authority = useGuardAttachmentAuthority(true, true, !!offline);
  const [attachmentDenial, setAttachmentDenial] = useState<Error | null>(null);
  const write = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: async ({
      value,
      files,
      authority,
    }: {
      value: ApiModels.GuardChangeTarget;
      files: GuardDraftFile[];
      authority?: AbortSignal;
    }) => {
      if (offline && authority)
        return offline.save(value.change, files, authority);
      if (!request) throw new Error("Missing session");
      await (files.length
        ? sendGuardAttachments(
            request,
            "supplement-with-attachments",
            value,
            files,
            authority,
          )
        : request<ApiModels.GuardReceipt>("change", value));
    },
    onSuccess: onSaved,
    onError: (error, input) => {
      if (input.files.length && guardDenied(error)) {
        setFiles([]);
        setAttachmentDenial(error);
        write.reset();
      }
    },
    onMutate: onSending,
  });
  const retry = !offline && retryable(write.error);
  // A foreground refresh can see the committed supplement before its
  // receipt. Keep the mutation mounted, never rebase it on that version.
  const uploadVersion =
    write.variables?.files.length && (write.isPending || retry)
      ? write.variables.value.change.expectedVersion
      : undefined;
  useLayoutEffect(() => {
    if (!uploadVersion || !onUploadVersion) return;
    onUploadVersion(uploadVersion);
    return () => onUploadVersion(undefined);
  }, [uploadVersion, onUploadVersion]);
  const blocked =
    !!attachmentDenial ||
    ((!!offline || files.length > 0) && !authority) ||
    (!!offline &&
      (supplement
        ? !files.length && !notes.trim() && !Object.keys(answers).length
        : !reason.trim()));
  return (
    <Stack
      renderRoot={(props) => <form {...props} autoComplete="off" />}
      onSubmit={(event) => {
        event.preventDefault();
        if (blocked || write.isPending || retry) return;
        write.mutate({
          files,
          authority,
          value: {
            entryId: entry.id,
            change: {
              requestId: requestId(),
              expectedVersion: entry.version,
              kind,
              reason: reason || null,
              occurredAt: guardTime(occurred),
              content:
                correction || supplement
                  ? { title, notes: notes || null, answers }
                  : null,
            },
          },
        });
      }}
    >
      <Title order={4}>{t(actions[kind])}</Title>
      {offline && write.isError ? (
        <Alert role="alert">{t("offlineRecordFailed")}</Alert>
      ) : (
        <GuardFeedback
          error={attachmentDenial ?? write.error}
          uploading={files.length > 0}
          writing
        />
      )}
      {!offline && write.isPending && files.length > 0 && (
        <Text role="status">{t("guardAttachmentUploading")}</Text>
      )}
      <fieldset
        disabled={write.isPending || retry || !!attachmentDenial}
        style={{ border: 0, padding: 0, margin: 0 }}
      >
        <Stack>
          {correction && (
            <>
              <TextInput
                label={t("guardTitle")}
                value={title}
                required
                maxLength={160}
                onChange={(event) => setTitle(event.currentTarget.value)}
              />
              <TimeFields
                label={t("guardOccurred")}
                value={occurred}
                onChange={setOccurred}
              />
            </>
          )}
          {(correction || supplement) && (
            <>
              <GuardFields
                form={entry.form}
                answers={answers}
                original={
                  supplement ? (entry.content.answers as Answers) : undefined
                }
                onChange={setAnswers}
              />
              <Textarea
                label={t("guardNotes")}
                maxLength={8000}
                value={notes}
                onChange={(event) => setNotes(event.currentTarget.value)}
                autosize
              />
            </>
          )}
          <Textarea
            label={t("guardReason")}
            maxLength={2000}
            required={[
              "corrected",
              "cancelled",
              "flagged",
              "held",
              "released",
            ].includes(kind)}
            value={reason}
            onChange={(event) => setReason(event.currentTarget.value)}
            autosize
          />
          {supplement &&
            !attachmentDenial &&
            (!offline || offline.importOriginal) && (
              <GuardFilePicker
                files={files}
                onChange={setFiles}
                offlineImport={offline?.importOriginal}
                offlinePng={offline?.pngAttachments}
                onlineFormats={onlineFormats}
                disabled={write.isPending}
              />
            )}
          <Button type="submit" disabled={blocked} loading={write.isPending}>
            {t(offline ? "offlineSaveChange" : "guardSave")}
          </Button>
        </Stack>
      </fieldset>
      {retry && write.variables && (
        <Button
          disabled={!authority}
          onClick={() => write.mutate({ ...write.variables!, authority })}
        >
          {t("guardRetry")}
        </Button>
      )}
    </Stack>
  );
}

function History({
  setup,
  scope,
  entry,
  request,
  exportProof,
}: {
  setup: Setup;
  scope: string;
  entry: Entry;
  request: GuardRequest;
  exportProof: GuardExport;
}) {
  const { t } = useTranslation();
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const [cursor, setCursor] = useState<string | null>(null);
  const history = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "history", entry.id, entry.version, cursor],
    retry: false,
    refetchInterval: 15000,
    queryFn: () =>
      request<ApiModels.GuardHistoryPage>("history", {
        entryId: entry.id,
        version: cursor,
      }),
  });
  const evidence = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: (version: string) =>
      exportProof(entry.id, version, () => mounted.current && navigator.onLine),
  });
  const results = history.isSuccess ? history.data.changes : [];
  return (
    <Stack>
      <GuardFeedback error={history.error ?? evidence.error} />
      {(evidence.data === "external" || evidence.data === "local") && (
        <Text size="sm" role="status">
          {t(
            evidence.data === "external"
              ? "guardExternalProof"
              : "guardLocalProof",
          )}
        </Text>
      )}
      {results.map((item, index) => {
        const previous = results
          .slice(0, index)
          .reverse()
          .find((candidate) => candidate.content)?.content;
        return (
          <Paper p="sm" withBorder key={item.version}>
            <Stack gap="xs">
              <Title order={4}>
                {t(actions[item.kind as keyof typeof actions])}
              </Title>
              <Text size="sm">{item.actorName || item.actor}</Text>
              <Text size="sm">
                {t("guardOccurred")}{" "}
                <time dateTime={item.occurredAt}>{item.occurredAt}</time>
              </Text>
              <Text size="sm">
                {t("guardReceived")}{" "}
                <time dateTime={item.receivedAt}>{item.receivedAt}</time>
              </Text>
              {item.capturedAt && (
                <Text size="sm">
                  {t("guardCaptured")} {item.capturedAt}
                </Text>
              )}
              {item.reason && (
                <Text>
                  {t("guardReason")} · {item.reason}
                </Text>
              )}
              {item.content && (
                <>
                  <Text fw={600}>{item.content.title}</Text>
                  <ContentView
                    form={entry.form}
                    content={item.content}
                    previous={previous ?? undefined}
                  />
                </>
              )}
              {item.attachments?.map((original) => (
                <GuardOriginalView
                  key={`${entry.id}:${item.version}:${original.id}`}
                  original={original}
                  entryId={entry.id}
                  version={item.version}
                  request={request}
                />
              ))}
              {guardCan(setup.permissions, 36) &&
                (!item.kind.startsWith("offline-") ||
                  (guardCan(setup.permissions, 39) &&
                    setup.criticalHardwareVerified)) && (
                  <Button
                    variant="light"
                    loading={evidence.isPending}
                    onClick={() => evidence.mutate(item.version)}
                  >
                    {t("guardProof")}
                  </Button>
                )}
            </Stack>
          </Paper>
        );
      })}
      {history.isSuccess && history.data.next && (
        <Button onClick={() => setCursor(history.data.next)}>
          {t("guardNext")}
        </Button>
      )}
      {cursor && (
        <Button variant="light" onClick={() => setCursor(null)}>
          {t("guardRecorded")}
        </Button>
      )}
    </Stack>
  );
}

function Chronology({
  setup,
  request,
  scope,
  confidential,
  exportProof,
  hardwareControl,
  onFollowUp,
  refresh,
  saved,
  onSending,
}: {
  setup: Setup;
  request: GuardRequest;
  scope: string;
  confidential: boolean;
  exportProof: GuardExport;
  hardwareControl?: ReactNode;
  onFollowUp: (entry: Entry) => void;
  refresh: number;
  saved: () => void;
  onSending: () => void;
}) {
  const { t, i18n } = useTranslation();
  const [query, setQuery] = useState<Query>({
    ...defaultQuery,
    confidential,
  });
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const [from, setFrom] = useState(emptyTime);
  const [until, setUntil] = useState(emptyTime);
  const [selected, setSelected] = useState<{
    id: string;
    kind: keyof typeof actions | "history";
  } | null>(null);
  const [uploadVersion, setUploadVersion] = useState<string>();
  const page = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "entries", query, cursors.at(-1), refresh],
    queryFn: () =>
      request<ApiModels.GuardPage>("query", {
        ...query,
        cursor: cursors.at(-1),
      }),
    refetchInterval: 15000,
    retry: false,
  });
  const name = (id: string) => {
    const book = setup.books.find((item) => item.id === id);
    return book?.general ? t("guardGeneral") : (book?.name ?? t("guardBook"));
  };
  return (
    <Stack>
      <Stack
        renderRoot={(props) => <form {...props} autoComplete="off" />}
        onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(
            event.currentTarget as unknown as HTMLFormElement,
          );
          setCursors([null]);
          setQuery({
            ...defaultQuery,
            confidential,
            bookId: String(fields.get("book") || "") || null,
            search: String(fields.get("search") || "") || null,
            categoryId: String(fields.get("category") || "") || null,
            from: guardTime(from),
            until: guardTime(until),
            changed: fields.has("changed"),
            openMatters: fields.has("open"),
          });
        }}
      >
        <SimpleGrid cols={{ base: 1, sm: 3 }}>
          <NativeSelect
            name="book"
            label={t("guardBook")}
            data={[
              { value: "", label: t("guardAll") },
              ...setup.books.map((item) => ({
                value: item.id,
                label: name(item.id),
              })),
            ]}
          />
          <NativeSelect
            name="category"
            label={t("guardCategory")}
            data={[
              { value: "", label: t("guardAllCategories") },
              ...setup.templates.map((item) => ({
                value: item.categoryId,
                label: guardLabel(item.form.label, i18n.language),
              })),
            ]}
          />
          <TextInput name="search" label={t("guardSearch")} maxLength={120} />
        </SimpleGrid>
        <TimeFields label={t("guardFrom")} value={from} onChange={setFrom} />
        <TimeFields label={t("guardUntil")} value={until} onChange={setUntil} />
        <Group>
          <Checkbox name="open" label={t("guardOpenOnly")} />
          {guardCan(setup.permissions, 35) && (
            <Checkbox name="changed" label={t("guardChangedOnly")} />
          )}
          <Button type="submit" variant="light">
            {t("guardFilter")}
          </Button>
        </Group>
      </Stack>
      <GuardFeedback error={page.error} />
      {page.isPending && <Loader aria-label={t("loading")} />}
      {page.isSuccess && !page.data.entries.length && (
        <Text>{t("guardEmpty")}</Text>
      )}
      {page.isSuccess &&
        page.data.entries.map((entry) => {
          const own = entry.own;
          const correction =
            !entry.cancelled && guardCan(setup.permissions, own ? 26 : 27);
          const changeOptions = [
            correction && "corrected",
            correction && "supplemented",
            !entry.cancelled && guardCan(setup.permissions, 28) && "cancelled",
            !own && guardCan(setup.permissions, 29) && "flagged",
            entry.matterState &&
              guardCan(setup.permissions, 30) &&
              (entry.matterState === "open" ? "closed" : "reopened"),
            guardCan(setup.permissions, 37) &&
              (entry.held
                ? setup.criticalHardwareVerified && "released"
                : "held"),
          ].filter(
            (kind): kind is keyof typeof actions => typeof kind === "string",
          );
          return (
            <Paper key={entry.id} withBorder p="md">
              <Stack>
                {entry.held &&
                  guardCan(setup.permissions, 37) &&
                  !setup.criticalHardwareVerified && (
                    <GuardHardwareNotice control={hardwareControl} />
                  )}
                <Group>
                  <Text size="sm">
                    {name(entry.bookId)} ·{" "}
                    {guardLabel(entry.form.label, i18n.language)}
                  </Text>
                  {entry.cancelled && (
                    <Badge color="red">{t("guardCancelled")}</Badge>
                  )}
                  {entry.edition !== "recorded" && !entry.cancelled && (
                    <Badge>
                      {t(actions[entry.edition as keyof typeof actions])}
                    </Badge>
                  )}
                  {entry.change !== entry.edition &&
                    entry.change !== "recorded" &&
                    !entry.cancelled && (
                      <Badge>
                        {t(actions[entry.change as keyof typeof actions])}
                      </Badge>
                    )}
                  {entry.matterState && (
                    <Badge
                      color={entry.matterState === "open" ? "orange" : "gray"}
                    >
                      {t(
                        entry.matterState === "open"
                          ? "guardOpen"
                          : "guardClosed",
                      )}
                    </Badge>
                  )}
                </Group>
                <Title order={3}>{entry.content.title}</Title>
                <Text size="sm">
                  {entry.creator} · {t("guardOccurred")}{" "}
                  <time dateTime={entry.occurredAt}>{entry.occurredAt}</time>
                </Text>
                <Text size="sm">
                  {t("guardReceived")}{" "}
                  <time dateTime={entry.receivedAt}>{entry.receivedAt}</time>
                </Text>
                <ContentView form={entry.form} content={entry.content} />
                <Group>
                  {entry.matterId && (
                    <Button
                      variant="subtle"
                      onClick={() => {
                        setCursors([null]);
                        setQuery({
                          ...defaultQuery,
                          confidential,
                          matterId: entry.matterId,
                        });
                      }}
                    >
                      {t("guardMatterEvents")}
                    </Button>
                  )}
                  {entry.matterState &&
                    guardCan(setup.permissions, 25) &&
                    guardCan(setup.permissions, 30) && (
                      <Button
                        variant="subtle"
                        onClick={() => onFollowUp(entry)}
                      >
                        {t("guardContribute")}
                      </Button>
                    )}
                  {guardCan(setup.permissions, 35) && (
                    <Button
                      variant="subtle"
                      onClick={() =>
                        setSelected(
                          selected?.id === entry.id &&
                            selected.kind === "history"
                            ? null
                            : { id: entry.id, kind: "history" },
                        )
                      }
                    >
                      {t("guardHistory")}
                    </Button>
                  )}
                  {!!changeOptions.length && (
                    <NativeSelect
                      label={t("guardChange")}
                      value={selected?.id === entry.id ? selected.kind : ""}
                      onChange={(event) => {
                        const kind = event.currentTarget
                          .value as keyof typeof actions;
                        setSelected(kind ? { id: entry.id, kind } : null);
                      }}
                      data={[
                        { value: "", label: t("guardChoose") },
                        ...changeOptions.map((kind) => ({
                          value: kind,
                          label: t(actions[kind]),
                        })),
                      ]}
                    />
                  )}
                </Group>
                {selected?.id === entry.id &&
                  (selected.kind !== "history" ||
                    guardCan(setup.permissions, 35)) &&
                  (selected.kind === "history" ? (
                    <History
                      entry={entry}
                      request={request}
                      exportProof={exportProof}
                      scope={scope}
                      setup={setup}
                    />
                  ) : (
                    <EditEntry
                      key={`${uploadVersion ?? entry.version}:${selected.kind}`}
                      onUploadVersion={setUploadVersion}
                      entry={entry}
                      kind={selected.kind}
                      onlineFormats={setup.attachmentFormats}
                      request={request}
                      onSending={onSending}
                      onSaved={() => {
                        setSelected(null);
                        saved();
                      }}
                    />
                  ))}
              </Stack>
            </Paper>
          );
        })}
      <Group>
        {cursors.length > 1 && (
          <Button
            variant="light"
            onClick={() => setCursors(cursors.slice(0, -1))}
          >
            {t("guardPrevious")}
          </Button>
        )}
        {page.isSuccess && page.data.next && (
          <Button onClick={() => setCursors([...cursors, page.data.next])}>
            {t("guardNext")}
          </Button>
        )}
      </Group>
    </Stack>
  );
}

function CustodyCases({
  path,
  request,
  scope,
  retention,
}: {
  request: GuardRequest;
  scope: string;
  retention: boolean;
  path: "private-custody" | "amendment-holds";
}) {
  const proposals = path === "amendment-holds";
  const { t } = useTranslation();
  const [selected, select] = useState("");
  const [reason, setReason] = useState("");
  const list = useQuery({
    gcTime: 0,
    retry: false,
    refetchInterval: 15000,
    queryKey: ["guard", scope, path],
    queryFn: () => request<ApiModels.PrivateCase[]>(path),
  });
  const decide = useMutation({
    gcTime: 0,
    mutationFn: (decision: ApiModels.PrivateDecision) =>
      request<void>(path, decision),
    onSuccess: () => {
      select("");
      setReason("");
      void list.refetch();
    },
  });
  if (list.isPending) return <Loader />;
  if (list.isError) return <GuardFeedback error={list.error} />;
  return (
    <Stack>
      <Text>
        {t(proposals ? "guardProposalHoldScope" : "guardArchiveScope")}
      </Text>
      {!list.data.length && <Text>{t("guardArchiveEmpty")}</Text>}
      {list.data.map((item) => {
        const action =
          !proposals && item.state === "pending"
            ? "archive"
            : retention &&
                (item.state === "archived" ||
                  (proposals &&
                    ["withheld", "clarification", "declined"].includes(
                      item.state,
                    )))
              ? "held"
              : retention && item.state === "held"
                ? "released"
                : null;
        const key = item.reference + item.state + item.version;
        const label = t(
          action === "archive"
            ? "guardArchiveApprove"
            : action === "held"
              ? "guardArchiveHold"
              : "guardArchiveRelease",
        );
        return (
          <Paper withBorder p="sm" key={key}>
            <Stack>
              <Text>{item.reference}</Text>
              <Text>
                {new Date(item.activity).toLocaleString()} ·{" "}
                {t(
                  (proposals && item.state !== "held"
                    ? "guardOffline_"
                    : "guardArchive") + item.state,
                )}
              </Text>
              {action &&
                (selected === key ? (
                  <>
                    <Textarea
                      label={t("guardOfflineDecisionReason")}
                      maxLength={1000}
                      value={reason}
                      onChange={(event) => setReason(event.currentTarget.value)}
                    />
                    <Button
                      disabled={!reason.trim() || decide.isPending}
                      onClick={() =>
                        decide.mutate({
                          reference: item.reference,
                          version: item.version,
                          action,
                          reason: reason.trim(),
                        })
                      }
                    >
                      {label}
                    </Button>
                    <GuardFeedback error={decide.error} />
                  </>
                ) : (
                  <Button
                    disabled={decide.isPending}
                    variant="outline"
                    onClick={() => {
                      select(key);
                      setReason("");
                      decide.reset();
                    }}
                  >
                    {label}
                  </Button>
                ))}
            </Stack>
          </Paper>
        );
      })}
    </Stack>
  );
}

function OfflineReview({
  request,
  scope,
  saved,
}: {
  request: GuardRequest;
  scope: string;
  saved: () => void;
}) {
  const { t } = useTranslation();
  const [resolved, setResolved] = useState(false);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const recovery = useMutation({
    mutationFn: (id: string) =>
      request<ApiModels.GuardOfflineRecoveryApproval>("offline-recovery", {
        endpoint: id,
      }),
  });
  const list = useQuery({
    gcTime: 0,
    retry: false,
    refetchInterval: 15000,
    queryKey: ["guard", scope, "offline-review", resolved, offset],
    queryFn: () =>
      request<ApiModels.GuardOfflineReviewPage>(
        `offline-review?resolved=${resolved}&offset=${offset}`,
      ),
  });
  const detail = useQuery({
    gcTime: 0,
    retry: false,
    refetchInterval: 15000,
    enabled: !!selected && !list.isError,
    queryKey: ["guard", scope, "offline-review", selected],
    queryFn: () =>
      request<ApiModels.GuardOfflineReviewDetail>(`offline-review/${selected}`),
  });
  const page = list.isSuccess ? list.data : undefined;
  const entry = detail.isSuccess && !list.isError ? detail.data : undefined;
  return (
    <Stack>
      <NativeSelect
        label={t("guardOfflineReview")}
        value={resolved ? "resolved" : "open"}
        data={[
          { value: "open", label: t("guardOfflineOpen") },
          { value: "resolved", label: t("guardOfflineResolved") },
        ]}
        onChange={(event) => {
          setResolved(event.currentTarget.value === "resolved");
          setOffset(0);
          setSelected("");
        }}
      />
      <GuardFeedback error={list.error ?? detail.error} />
      {page && !resolved && (
        <details>
          <summary>{t("guardOfflineRecovery")}</summary>
          <Stack
            component="form"
            mt="sm"
            onSubmit={(event) => {
              event.preventDefault();
              recovery.mutate(endpoint);
            }}
          >
            <Text size="sm">{t("guardOfflineRecoveryScope")}</Text>
            <TextInput
              label={t("guardOfflineEndpoint")}
              value={endpoint}
              onChange={(event) => {
                recovery.reset();
                setEndpoint(event.currentTarget.value.trim());
              }}
              disabled={recovery.isPending}
              required
            />
            <Button
              type="submit"
              loading={recovery.isPending}
              disabled={
                !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(endpoint)
              }
            >
              {t("guardOfflineRecoveryOpen")}
            </Button>
            {recovery.isSuccess && (
              <Alert role="status">{t("guardOfflineRecoveryReady")}</Alert>
            )}
            <GuardFeedback error={recovery.error} />
          </Stack>
        </details>
      )}
      {page?.entries.length === 0 && <Text>{t("guardOfflineEmpty")}</Text>}
      {page?.entries.map((item) => (
        <Group key={item.entryId}>
          <Badge>{t(`guardOffline_${item.state}`)}</Badge>
          <Button
            variant="subtle"
            aria-pressed={selected === item.entryId}
            onClick={() => setSelected(item.entryId)}
          >
            {item.title}
          </Button>
          <Text size="sm">{item.author}</Text>
        </Group>
      ))}
      {(offset > 0 || page?.hasMore) && (
        <Group>
          {offset > 0 && (
            <Button
              onClick={() => {
                setOffset(offset - 30);
                setSelected("");
              }}
            >
              {t("guardPrevious")}
            </Button>
          )}
          {page?.hasMore && (
            <Button
              onClick={() => {
                setOffset(offset + 30);
                setSelected("");
              }}
            >
              {t("guardNext")}
            </Button>
          )}
        </Group>
      )}
      {entry && (
        <Paper withBorder p="md">
          <Stack>
            <Title order={3}>{entry.content.title}</Title>
            <Badge>{t(`guardOffline_${entry.state}`)}</Badge>
            {(entry.state === "pdf-aborted" ||
              entry.state === "pdf-declined") && (
              <Alert color="orange">{t("guardReviewPdf")}</Alert>
            )}
            {entry.amendment && (
              <Alert color="orange">
                <strong>
                  {t(actions[entry.amendment.kind as keyof typeof actions])}
                </strong>
                <Text>{t("guardReviewProposal")}</Text>
                <Text size="sm">
                  {t("guardProposalHoldRef")} · {entry.entryId}
                </Text>
                <Text size="sm">
                  {entry.amendment.entryId} · {entry.amendment.expectedVersion}
                </Text>
                {entry.amendment.reason && (
                  <Text>
                    {t("guardReason")} · {entry.amendment.reason}
                  </Text>
                )}
              </Alert>
            )}
            <Text size="sm">
              {t(`guardOffline_reason_${entry.withholdingReason}`)}
            </Text>
            <Text>
              {t("guardOfflineAuthor", { author: entry.author || entry.actor })}
            </Text>
            <Text size="sm">
              {t("guardOfflineEvent", { time: entry.occurredAt })}
            </Text>
            <Text size="sm">
              {t("guardOfflineCapture", { time: entry.capturedAt })}
            </Text>
            <Text size="sm">
              {t("guardOfflineReceipt", { time: entry.receivedAt })}
            </Text>
            <ContentView form={entry.form} content={entry.content} />
            {entry.attachments.map((original) => (
              <GuardOriginalView
                key={`${entry.entryId}:${entry.originalVersion}:${original.id}`}
                original={original}
                entryId={entry.entryId}
                version={entry.originalVersion}
                request={request}
                offlineReview
              />
            ))}
            <details>
              <summary>{t("guardOfflineProvenance")}</summary>
              <dl>
                <dt>{t("guardOfflineRequest")}</dt>
                <dd>{entry.requestId}</dd>
                <dt>{t("guardOfflineEndpoint")}</dt>
                <dd>{entry.endpoint}</dd>
                {entry.custody && (
                  <>
                    <dt>{t("guardOfflineRecoveryApproval")}</dt>
                    <dd>
                      {entry.custody.approval} · {entry.custody.approvedAt}
                    </dd>
                  </>
                )}
                <dt>{t("guardOfflineProof")}</dt>
                <dd>
                  {entry.method} · {entry.personalProofAt}
                </dd>
                <dt>{t("guardOfflineGrant")}</dt>
                <dd>
                  {entry.grant} · {entry.policy}
                </dd>
                <dt>{t("guardOfflineWindow")}</dt>
                <dd>
                  {entry.captureEarliest} – {entry.captureLatest}
                </dd>
              </dl>
            </details>
            {entry.decisions.map((decision) => (
              <Stack key={decision.at} gap={4}>
                <Badge>
                  {t(actions[decision.kind as keyof typeof actions])}
                </Badge>
                <Text size="sm">
                  {decision.reviewer || decision.actor} · {decision.at}
                </Text>
                <Text
                  style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
                >
                  {decision.reason}
                </Text>
              </Stack>
            ))}
            {entry.canDecide && (
              <OfflineDecision
                key={entry.version}
                entry={entry}
                request={request}
                saved={() => {
                  void list.refetch();
                  void detail.refetch();
                  saved();
                }}
              />
            )}
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}

function OfflineDecision({
  entry,
  request,
  saved,
}: {
  entry: ApiModels.GuardOfflineReviewDetail;
  request: GuardRequest;
  saved: () => void;
}) {
  const { t } = useTranslation();
  const photoOnly = entry.attachments.every(
    (file) => file.type !== "application/pdf",
  );
  const [outcome, setOutcome] = useState("");
  const [reason, setReason] = useState("");
  const last = useRef<{ outcome: string; reason: string; id: string }>(null);
  const decide = useMutation({
    mutationFn: () => {
      if (last.current?.outcome !== outcome || last.current.reason !== reason)
        last.current = { outcome, reason, id: requestId() };
      return request<ApiModels.GuardReceipt>(
        `offline-review/${entry.entryId}`,
        {
          requestId: last.current.id,
          expectedVersion: entry.version,
          outcome,
          reason,
        },
      );
    },
    onSuccess: saved,
  });
  return (
    <Stack
      component="form"
      onSubmit={(event) => {
        event.preventDefault();
        decide.mutate();
      }}
    >
      <NativeSelect
        label={t("guardOfflineDecision")}
        required
        value={outcome}
        disabled={decide.isPending}
        data={[
          { value: "", label: t("guardOfflineChoose") },
          ...(photoOnly && entry.state === "withheld"
            ? [{ value: "clarification", label: t("guardOfflineAsk") }]
            : []),
          ...(!photoOnly || entry.amendment
            ? []
            : [{ value: "accepted", label: t("guardOfflineAccept") }]),
          { value: "declined", label: t("guardOfflineDecline") },
        ]}
        onChange={(event) => setOutcome(event.currentTarget.value)}
      />
      <Textarea
        label={t("guardOfflineDecisionReason")}
        required
        maxLength={1000}
        value={reason}
        disabled={decide.isPending}
        onChange={(event) => setReason(event.currentTarget.value)}
      />
      <Button
        type="submit"
        disabled={!outcome || !reason.trim()}
        loading={decide.isPending}
      >
        {t("guardOfflineSave")}
      </Button>
      {decide.error &&
      guardReasonMatches(decide.error, "offline_review_logbook") ? (
        <Alert role="alert" color="red">
          {t("guardOfflinePublicationBlocked")}
        </Alert>
      ) : (
        <GuardFeedback error={decide.error} />
      )}
    </Stack>
  );
}

export function GuardLogbook({
  request,
  exportProof,
  scope,
  authorityAvailable = true,
  hardwareControl,
  onAuthorityDenied,
}: {
  request: GuardRequest;
  exportProof: GuardExport;
  scope: string;
  authorityAvailable?: boolean;
  hardwareControl?: ReactNode;
  onAuthorityDenied?: () => void;
}) {
  const { t } = useTranslation();
  const [connection, setConnection] = useState({
    online: navigator.onLine,
    sequence: 0,
  });
  useEffect(() => {
    const changed = () =>
      setConnection((prior) => ({
        online: navigator.onLine,
        sequence: prior.sequence + 1,
      }));
    window.addEventListener("offline", changed);
    window.addEventListener("online", changed);
    return () => {
      window.removeEventListener("offline", changed);
      window.removeEventListener("online", changed);
    };
  }, []);
  const availableOnline = connection.online && authorityAvailable;
  const setup = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: [
      "guard",
      scope,
      "setup",
      connection.sequence,
      authorityAvailable,
    ],
    enabled: availableOnline,
    placeholderData: keepPreviousData,
    queryFn: () => request<Setup>("setup"),
    retry: false,
    refetchInterval: 15000,
  });
  const lastSetup = useRef<Setup>(null);
  useEffect(() => {
    if (guardDenied(setup.error)) lastSetup.current = null;
    else if (setup.isSuccess && !setup.isPlaceholderData)
      lastSetup.current = setup.data;
  }, [setup.error, setup.isSuccess, setup.isPlaceholderData, setup.data]);
  const presentation = setup.data ?? lastSetup.current;
  const [tab, setTab] = useState<string | null>(null);
  const [related, setRelated] = useState<RelatedMatter | null>(null);
  const [linkRevoked, setLinkRevoked] = useState(false);
  const [revision, setRevision] = useState(0);
  const [confirmed, setConfirmed] = useState(false);
  const denied = guardDenied(setup.error);
  const ready = availableOnline && setup.isSuccess && !setup.isPlaceholderData;
  const mask = presentation?.permissions ?? 0;
  const mayLink =
    ready &&
    related !== null &&
    guardCan(mask, 25) &&
    guardCan(mask, 30) &&
    (related.confidential
      ? setup.data?.canReadConfidential && guardCan(mask, 31)
      : guardCan(mask, 24));
  const link = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: [
      "guard",
      scope,
      "matter-access",
      related?.id,
      connection.sequence,
      setup.dataUpdatedAt,
    ],
    enabled: Boolean(mayLink),
    queryFn: async () => {
      await request("matter-access", {
        entryId: related!.id,
        confidential: related!.confidential,
      });
      return true;
    },
    retry: false,
  });
  const accessLost = Boolean(
    related && ready && (!mayLink || guardDenied(link.error)),
  );
  useEffect(() => {
    if (accessLost) {
      setLinkRevoked(true);
      setRelated(null);
    }
  }, [accessLost]);
  useEffect(() => {
    if (denied) {
      setRelated(null);
      setLinkRevoked(false);
      setConfirmed(false);
      onAuthorityDenied?.();
    }
  }, [denied, onAuthorityDenied]);
  if (!presentation || denied)
    return setup.isPending ? (
      <Loader aria-label={t("loading")} />
    ) : (
      <GuardFeedback error={setup.error} />
    );
  const linkReady = !related || Boolean(mayLink && link.isSuccess);
  const linkDenied = ready && (accessLost || linkRevoked);
  const companyMask = presentation.companyPermissions;
  const available = [
    guardCan(mask, 24) && "journal",
    hardwareControl && guardCan(mask, 37) && "amendment-holds",
    hardwareControl && guardCan(mask, 40) && "private-custody",
    guardCan(mask, 25) && "new",
    presentation.canReadConfidential && "confidential",
    hardwareControl &&
      [24, 35, 39].every((bit) => guardCan(mask, bit)) &&
      "offline-review",
    [33, 34, 37, 38].some((bit) => guardCan(mask, bit)) && "settings",
    [34, 37].some((bit) => guardCan(companyMask, bit)) && "company",
  ].filter((option): option is string => !!option);
  const active = tab && available.includes(tab) ? tab : available[0];
  const saved = () => {
    setConfirmed(true);
    setRevision((value) => value + 1);
  };
  function openRelated(entry: Entry, confidential: boolean) {
    setRelated({ id: entry.id, confidential });
    setLinkRevoked(false);
    setTab("new");
  }
  return (
    <Stack>
      <Title order={2}>{t("guardLog")}</Title>
      {ready && confirmed && <Text role="status">{t("guardSaved")}</Text>}
      {!ready && <Alert role="status">{t("guardRevalidate")}</Alert>}
      <Tabs
        value={active ?? null}
        onChange={(next) => {
          setRelated(null);
          setLinkRevoked(false);
          setConfirmed(false);
          setTab(next);
        }}
        keepMounted={false}
      >
        {ready && (
          <Tabs.List>
            {available.includes("journal") && (
              <Tabs.Tab value="journal">{t("guardJournal")}</Tabs.Tab>
            )}
            {available.includes("new") && (
              <Tabs.Tab value="new">{t("guardNew")}</Tabs.Tab>
            )}
            {available.includes("confidential") && (
              <Tabs.Tab value="confidential">
                {t("guardConfidentialInbox")}
              </Tabs.Tab>
            )}
            {available.includes("amendment-holds") && (
              <Tabs.Tab value="amendment-holds">
                {t("guardProposalHoldTab")}
              </Tabs.Tab>
            )}
            {available.includes("private-custody") && (
              <Tabs.Tab value="private-custody">
                {t("guardArchiveTab")}
              </Tabs.Tab>
            )}
            {available.includes("offline-review") && (
              <Tabs.Tab value="offline-review">
                {t("guardOfflineReview")}
              </Tabs.Tab>
            )}
            {available.includes("settings") && (
              <Tabs.Tab value="settings">{t("guardConfiguration")}</Tabs.Tab>
            )}
            {available.includes("company") && (
              <Tabs.Tab value="company">{t("guardCompanySettings")}</Tabs.Tab>
            )}
          </Tabs.List>
        )}
        {(["amendment-holds", "private-custody"] as const).map((path) => (
          <Tabs.Panel key={path} value={path} pt="md">
            {ready &&
              available.includes(path) &&
              (presentation.criticalHardwareVerified ? (
                <CustodyCases
                  path={path}
                  request={request}
                  scope={scope}
                  retention={guardCan(mask, 37)}
                />
              ) : (
                <GuardHardwareNotice control={hardwareControl} />
              ))}
          </Tabs.Panel>
        ))}
        <Tabs.Panel value="offline-review" pt="md">
          {ready &&
            (presentation.criticalHardwareVerified ? (
              <OfflineReview request={request} scope={scope} saved={saved} />
            ) : (
              <GuardHardwareNotice control={hardwareControl} />
            ))}
        </Tabs.Panel>
        <Tabs.Panel value="journal" pt="md">
          {ready && (
            <Chronology
              setup={presentation}
              scope={scope}
              request={request}
              confidential={false}
              exportProof={exportProof}
              hardwareControl={hardwareControl}
              onFollowUp={(entry) => openRelated(entry, false)}
              refresh={revision}
              saved={saved}
              onSending={() => setConfirmed(false)}
            />
          )}
        </Tabs.Panel>
        <Tabs.Panel value="confidential" pt="md">
          {ready && (
            <Chronology
              setup={presentation}
              scope={scope}
              request={request}
              confidential
              exportProof={exportProof}
              hardwareControl={hardwareControl}
              onFollowUp={(entry) => openRelated(entry, true)}
              refresh={revision}
              saved={saved}
              onSending={() => setConfirmed(false)}
            />
          )}
        </Tabs.Panel>
        <Tabs.Panel value="new" pt="md">
          {linkDenied && (
            <Alert role="alert">
              {t("guardLinkUnavailable")}
              <Button variant="light" onClick={() => setLinkRevoked(false)}>
                {t("guardNew")}
              </Button>
            </Alert>
          )}
          {ready && related && !linkReady && !linkDenied && (
            <GuardFeedback error={link.error} />
          )}
          <RecordEntry
            key={`${related?.id ?? ""}:${revision}`}
            setup={presentation}
            scope={scope}
            request={request}
            related={related}
            unavailable={!ready || !linkReady || linkDenied}
            onSending={() => setConfirmed(false)}
            onRecorded={() => {
              setRelated(null);
              saved();
            }}
          />
        </Tabs.Panel>
        <Tabs.Panel value="settings" pt="md">
          {ready && (
            <GuardSettings
              setup={presentation}
              hardwareControl={hardwareControl}
              scope={scope}
              request={request}
              onUpdate={setup.refetch}
            />
          )}
        </Tabs.Panel>
        <Tabs.Panel value="company" pt="md">
          {ready && (
            <GuardSettings
              company
              companyMask={companyMask}
              companyHardware={presentation.criticalHardwareVerified}
              hardwareControl={hardwareControl}
              scope={scope}
              request={request}
              onUpdate={setup.refetch}
            />
          )}
        </Tabs.Panel>
      </Tabs>
    </Stack>
  );
}
