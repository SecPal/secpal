// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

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
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { GuardFeedback, GuardSettings } from "./guard-admin";
import {
  currentGuardTime,
  emptyTime,
  guardCan,
  guardLabel,
  guardStatus,
  guardTime,
  requestId,
  type Answers,
  type GuardExport,
  type GuardRequest,
  type GuardSchema,
  type GuardTimeValue,
} from "./guard-client";

type Entry = GuardSchema["GuardEntry"];
type Form = GuardSchema["GuardForm"];
type Content = GuardSchema["GuardContent"];
type Setup = GuardSchema["GuardSetup"];
type Query = GuardSchema["GuardQuery"];

const actions = {
  recorded: "guardRecorded",
  corrected: "guardCorrected",
  supplemented: "guardSupplemented",
  cancelled: "guardCancelled",
  flagged: "guardFlagged",
  closed: "guardClosedAction",
  reopened: "guardReopened",
  held: "guardHeld",
  released: "guardReleased",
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

export function saveBrowserProof(proof: GuardSchema["GuardProof"]) {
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

function Fields({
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

function ContentView({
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
  return !!error && (guardStatus(error) === 0 || guardStatus(error) >= 500);
}

function RecordEntry({
  setup,
  scope,
  request,
  onRecorded,
  onSending,
  related,
  confidential,
}: {
  setup: Setup;
  scope: string;
  request: GuardRequest;
  onRecorded: () => void;
  onSending: () => void;
  related: Entry | null;
  confidential: boolean;
}) {
  const { t, i18n } = useTranslation();
  const books = setup.books.filter((book) => !book.archived);
  const templates = setup.templates.filter((template) => template.enabled);
  const [book, setBook] = useState(
    books.find((item) => item.general)?.id ?? books[0]?.id ?? "",
  );
  const [category, setCategory] = useState("");
  const [occurred, setOccurred] = useState(emptyTime);
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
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
    enabled: visibility === "confidential" && !related,
    retry: false,
    queryFn: () => request<GuardSchema["GuardRouteDirectory"]>("routes"),
  });
  const write = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: (value: GuardSchema["GuardRecord"]) =>
      request<GuardSchema["GuardReceipt"]>("entries", value),
    onSuccess: onRecorded,
    onMutate: onSending,
  });
  const retry = retryable(write.error);
  const choice =
    related && confidential
      ? { route: "matter", membershipId: setup.membershipId }
      : !routes.isError &&
        routes.data?.routes.find((item) => item.route === route);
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
          (visibility === "confidential" && !choice)
        )
          return;
        write.mutate({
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
        });
      }}
    >
      <Title order={2}>{t(related ? "guardContribute" : "guardNew")}</Title>
      {related && <Text>{related.content.title}</Text>}
      <GuardFeedback error={write.error ?? routes.error} writing />
      <fieldset
        disabled={write.isPending || retry}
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
            <Fields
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
          <Button
            type="submit"
            disabled={
              !template ||
              !visibility ||
              (visibility === "confidential" && !choice)
            }
            loading={write.isPending}
          >
            {t("guardSave")}
          </Button>
        </Stack>
      </fieldset>
      {retry && write.variables && (
        <Button onClick={() => write.mutate(write.variables!)}>
          {t("guardRetry")}
        </Button>
      )}
      {!visibility && <Text size="sm">{t("guardSelectVisibility")}</Text>}
    </Stack>
  );
}

function EditEntry({
  entry,
  kind,
  request,
  onSaved,
  onSending,
}: {
  entry: Entry;
  kind: keyof typeof actions;
  request: GuardRequest;
  onSaved: () => void;
  onSending: () => void;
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
  const write = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: (value: GuardSchema["GuardChangeTarget"]) =>
      request<GuardSchema["GuardReceipt"]>("change", value),
    onSuccess: onSaved,
    onMutate: onSending,
  });
  const retry = retryable(write.error);
  return (
    <Stack
      renderRoot={(props) => <form {...props} autoComplete="off" />}
      onSubmit={(event) => {
        event.preventDefault();
        write.mutate({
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
        });
      }}
    >
      <Title order={4}>{t(actions[kind])}</Title>
      <GuardFeedback error={write.error} writing />
      <fieldset
        disabled={write.isPending || retry}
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
              <Fields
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
          <Button type="submit" loading={write.isPending}>
            {t("guardSave")}
          </Button>
        </Stack>
      </fieldset>
      {retry && write.variables && (
        <Button onClick={() => write.mutate(write.variables!)}>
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
  const [cursor, setCursor] = useState<string | null>(null);
  const history = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "history", entry.id, entry.version, cursor],
    retry: false,
    refetchInterval: 15000,
    queryFn: () =>
      request<GuardSchema["GuardHistoryPage"]>("history", {
        entryId: entry.id,
        version: cursor,
      }),
  });
  const evidence = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: async (version: string) => {
      const proof = await request<GuardSchema["GuardProof"]>("proof", {
        entryId: entry.id,
        version,
      });
      await exportProof(proof);
    },
  });
  const results = history.isSuccess ? history.data.changes : [];
  return (
    <Stack>
      <GuardFeedback error={history.error ?? evidence.error} />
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
              {guardCan(setup.permissions, 36) && (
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
  related,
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
  related: Entry | null;
  onFollowUp: (entry: Entry) => void;
  refresh: number;
  saved: () => void;
  onSending: () => void;
}) {
  const { t, i18n } = useTranslation();
  const [query, setQuery] = useState<Query>({
    ...defaultQuery,
    confidential,
    matterId: related?.id,
  });
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const [from, setFrom] = useState(emptyTime);
  const [until, setUntil] = useState(emptyTime);
  const [selected, setSelected] = useState<{
    id: string;
    kind: keyof typeof actions | "history";
  } | null>(null);
  const page = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "entries", query, cursors.at(-1), refresh],
    queryFn: () =>
      request<GuardSchema["GuardPage"]>("query", {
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
          const own = entry.creatorMembership === setup.membershipId;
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
              (entry.held ? "released" : "held"),
          ].filter(
            (kind): kind is keyof typeof actions => typeof kind === "string",
          );
          return (
            <Paper key={entry.id} withBorder p="md">
              <Stack>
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
                      key={`${entry.version}:${selected.kind}`}
                      entry={entry}
                      kind={selected.kind}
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

export function GuardLogbook({
  request,
  exportProof,
  scope,
}: {
  request: GuardRequest;
  exportProof: GuardExport;
  scope: string;
}) {
  const { t } = useTranslation();
  const setup = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "setup"],
    queryFn: () => request<Setup>("setup"),
    retry: false,
    refetchInterval: 15000,
  });
  const [tab, setTab] = useState<string | null>(null);
  const [related, setRelated] = useState<Entry | null>(null);
  const [visibility, setVisibility] = useState(false);
  const [revision, setRevision] = useState(0);
  const [confirmed, setConfirmed] = useState(false);
  if (!setup.isSuccess)
    return (
      <>
        {setup.isPending ? (
          <Loader aria-label={t("loading")} />
        ) : (
          <GuardFeedback error={setup.error} />
        )}
      </>
    );
  const mask = setup.data.permissions;
  const companyMask = setup.data.companyPermissions;
  const available = [
    guardCan(mask, 24) && "journal",
    guardCan(mask, 25) && "new",
    setup.data.canReadConfidential && "confidential",
    [33, 34, 37, 38].some((bit) => guardCan(mask, bit)) && "settings",
    [34, 37].some((bit) => guardCan(companyMask, bit)) && "company",
  ].filter((option): option is string => !!option);
  const active = tab && available.includes(tab) ? tab : available[0];
  const saved = () => {
    setConfirmed(true);
    setRevision((value) => value + 1);
  };
  function openRelated(entry: Entry, confidential: boolean) {
    setRelated(entry);
    setVisibility(confidential);
    setTab("new");
  }
  return (
    <Stack>
      <Title order={2}>{t("guardLog")}</Title>
      {confirmed && <Text role="status">{t("guardSaved")}</Text>}
      <Tabs
        value={active ?? null}
        onChange={(next) => {
          setRelated(null);
          setVisibility(false);
          setConfirmed(false);
          setTab(next);
        }}
        keepMounted={false}
      >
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
          {available.includes("settings") && (
            <Tabs.Tab value="settings">{t("guardConfiguration")}</Tabs.Tab>
          )}
          {available.includes("company") && (
            <Tabs.Tab value="company">{t("guardCompanySettings")}</Tabs.Tab>
          )}
        </Tabs.List>
        <Tabs.Panel value="journal" pt="md">
          <Chronology
            setup={setup.data}
            scope={scope}
            request={request}
            confidential={false}
            exportProof={exportProof}
            related={null}
            onFollowUp={(entry) => openRelated(entry, false)}
            refresh={revision}
            saved={saved}
            onSending={() => setConfirmed(false)}
          />
        </Tabs.Panel>
        <Tabs.Panel value="confidential" pt="md">
          <Chronology
            setup={setup.data}
            scope={scope}
            request={request}
            confidential
            exportProof={exportProof}
            related={null}
            onFollowUp={(entry) => openRelated(entry, true)}
            refresh={revision}
            saved={saved}
            onSending={() => setConfirmed(false)}
          />
        </Tabs.Panel>
        <Tabs.Panel value="new" pt="md">
          <RecordEntry
            key={`${related?.id ?? ""}:${revision}`}
            setup={setup.data}
            scope={scope}
            request={request}
            related={related}
            confidential={visibility}
            onSending={() => setConfirmed(false)}
            onRecorded={() => {
              setRelated(null);
              saved();
            }}
          />
        </Tabs.Panel>
        <Tabs.Panel value="settings" pt="md">
          <GuardSettings
            setup={setup.data}
            scope={scope}
            request={request}
            onUpdate={setup.refetch}
          />
        </Tabs.Panel>
        <Tabs.Panel value="company" pt="md">
          <GuardSettings
            company
            companyMask={companyMask}
            scope={scope}
            request={request}
            onUpdate={setup.refetch}
          />
        </Tabs.Panel>
      </Tabs>
    </Stack>
  );
}
