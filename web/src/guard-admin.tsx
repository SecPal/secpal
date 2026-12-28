// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import type * as ApiModels from "./api.schema";
import {
  Alert,
  Button,
  Checkbox,
  Fieldset,
  Group,
  NativeSelect,
  NumberInput,
  Paper,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import {
  guardCan,
  guardLabel,
  guardRetentionMissing,
  guardStatus,
  guardUploadIssue,
  type GuardRequest,
} from "./guard-client";

type Label = ApiModels.GuardLabel;
type Field = ApiModels.GuardField;
type Template = ApiModels.GuardTemplate;

export function GuardFeedback({
  error,
  saved,
  writing = false,
  uploading = false,
}: {
  error: Error | null;
  saved?: boolean;
  writing?: boolean;
  uploading?: boolean;
}) {
  const { t } = useTranslation();
  if (error) {
    const status = guardStatus(error);
    const message = guardRetentionMissing(error)
      ? "guardRetentionMissing"
      : status === 409
        ? "guardConflict"
        : status === 422
          ? "guardAttachmentRejected"
          : status === 413
            ? "guardAttachmentTooLarge"
            : status === 400
              ? "guardInvalid"
              : status === 403 || status === 404
                ? "guardUnavailable"
                : writing
                  ? "guardFailure"
                  : "guardLoadFailed";
    return (
      <Alert color="red" role="alert">
        {t((uploading && guardUploadIssue(error)) || message)}
      </Alert>
    );
  }
  return saved ? <Text role="status">{t("guardSaved")}</Text> : null;
}

function Labels({
  value,
  onChange,
}: {
  value: Label;
  onChange: (value: Label) => void;
}) {
  const { t } = useTranslation();
  return (
    <Group grow align="flex-start">
      <TextInput
        label={t("guardOriginalLabel")}
        required
        maxLength={100}
        value={value.original}
        onChange={(event) =>
          onChange({ ...value, original: event.currentTarget.value })
        }
      />
      <TextInput
        label={t("guardGermanLabel")}
        maxLength={100}
        value={value.de ?? ""}
        onChange={(event) =>
          onChange({ ...value, de: event.currentTarget.value || null })
        }
      />
      <TextInput
        label={t("guardEnglishLabel")}
        maxLength={100}
        value={value.en ?? ""}
        onChange={(event) =>
          onChange({ ...value, en: event.currentTarget.value || null })
        }
      />
    </Group>
  );
}

const fieldKinds = [
  ["short", "guardShort"],
  ["long", "guardLong"],
  ["single", "guardSingle"],
  ["multiple", "guardMultiple"],
  ["ternary", "guardTernary"],
  ["number", "guardNumber"],
  ["date", "guardDate"],
  ["time", "guardTime"],
] as const;

function TemplateEditor({
  template,
  onSave,
  pending,
}: {
  template?: Template;
  onSave: (value: ApiModels.GuardTemplateInput) => void;
  pending: boolean;
}) {
  const { t } = useTranslation();
  const [form, setForm] = useState<ApiModels.GuardForm>(
    template?.form ?? { label: { original: "" }, fields: [] },
  );
  const [enabled, setEnabled] = useState(template?.enabled ?? true);
  const [confidential, setConfidential] = useState(
    template?.confidentialDefault ?? false,
  );
  function fieldAt(index: number, field: Field) {
    setForm({
      ...form,
      fields: form.fields.map((item, position) =>
        position === index ? field : item,
      ),
    });
  }
  function move(index: number, delta: number) {
    const other = index + delta;
    const fields = [...form.fields];
    const first = fields[index];
    const second = fields[other];
    if (first && second) {
      fields[other] = first;
      fields[index] = second;
      setForm({ ...form, fields });
    }
  }
  return (
    <Stack
      renderRoot={(props) => <form {...props} autoComplete="off" />}
      onSubmit={(event) => {
        event.preventDefault();
        onSave({
          categoryId: template?.categoryId ?? null,
          previousVersion: template?.version ?? null,
          enabled,
          confidentialDefault: confidential,
          form,
        });
      }}
    >
      <Text size="sm">{t("guardTemplateHelp")}</Text>
      <Labels
        value={form.label}
        onChange={(label) => setForm({ ...form, label })}
      />
      <Checkbox
        label={t("guardEnabled")}
        checked={enabled}
        onChange={(event) => setEnabled(event.currentTarget.checked)}
      />
      <Checkbox
        label={t("guardDefaultConfidential")}
        checked={confidential}
        onChange={(event) => setConfidential(event.currentTarget.checked)}
      />
      <Checkbox
        label={t("guardRequireAttachments")}
        checked={form.attachmentsRequired ?? false}
        onChange={(event) =>
          setForm({ ...form, attachmentsRequired: event.currentTarget.checked })
        }
      />
      {form.fields.map((field, index) => (
        <Fieldset legend={`${t("guardField")} ${index + 1}`} key={index}>
          <Stack>
            <TextInput
              label={t("guardKey")}
              pattern="[a-z][a-z0-9_-]{0,39}"
              required
              value={field.key}
              onChange={(event) =>
                fieldAt(index, { ...field, key: event.currentTarget.value })
              }
            />
            <Labels
              value={field.label}
              onChange={(label) => fieldAt(index, { ...field, label })}
            />
            <NativeSelect
              label={t("guardKind")}
              value={field.kind}
              data={fieldKinds.map(([value, name]) => ({
                value,
                label: t(name),
              }))}
              onChange={(event) => {
                const kind = event.currentTarget.value;
                fieldAt(index, {
                  ...field,
                  kind,
                  choices:
                    kind === "single" || kind === "multiple"
                      ? field.choices
                      : [],
                });
              }}
            />
            <Checkbox
              label={t("guardRequired")}
              checked={field.required}
              onChange={(event) =>
                fieldAt(index, {
                  ...field,
                  required: event.currentTarget.checked,
                })
              }
            />
            {field.choices.map((choice, position) => (
              <Paper key={position} withBorder p="xs">
                <Stack>
                  <TextInput
                    label={t("guardKey")}
                    required
                    pattern="[a-z][a-z0-9_-]{0,39}"
                    value={choice.key}
                    onChange={(event) => {
                      const key = event.currentTarget.value;
                      fieldAt(index, {
                        ...field,
                        choices: field.choices.map((item, i) =>
                          i === position ? { ...item, key } : item,
                        ),
                      });
                    }}
                  />
                  <Labels
                    value={choice.label}
                    onChange={(label) =>
                      fieldAt(index, {
                        ...field,
                        choices: field.choices.map((item, i) =>
                          i === position ? { ...item, label } : item,
                        ),
                      })
                    }
                  />
                  <Button
                    size="xs"
                    variant="subtle"
                    color="red"
                    onClick={() =>
                      fieldAt(index, {
                        ...field,
                        choices: field.choices.filter((_, i) => i !== position),
                      })
                    }
                  >
                    {t("guardRemove")}
                  </Button>
                </Stack>
              </Paper>
            ))}
            <Group>
              {["single", "multiple"].includes(field.kind) && (
                <Button
                  variant="light"
                  onClick={() =>
                    fieldAt(index, {
                      ...field,
                      choices: [
                        ...field.choices,
                        { key: "", label: { original: "" } },
                      ],
                    })
                  }
                >
                  {t("guardAddOption")}
                </Button>
              )}
              <Button
                size="xs"
                variant="subtle"
                disabled={index === 0}
                onClick={() => move(index, -1)}
              >
                {t("guardUp")}
              </Button>
              <Button
                size="xs"
                variant="subtle"
                disabled={index === form.fields.length - 1}
                onClick={() => move(index, 1)}
              >
                {t("guardDown")}
              </Button>
              <Button
                size="xs"
                variant="subtle"
                color="red"
                onClick={() =>
                  setForm({
                    ...form,
                    fields: form.fields.filter(
                      (_, position) => position !== index,
                    ),
                  })
                }
              >
                {t("guardRemove")}
              </Button>
            </Group>
          </Stack>
        </Fieldset>
      ))}
      <Group>
        <Button
          variant="light"
          onClick={() =>
            setForm({
              ...form,
              fields: [
                ...form.fields,
                {
                  key: "",
                  label: { original: "" },
                  kind: "short",
                  required: false,
                  choices: [],
                },
              ],
            })
          }
        >
          {t("guardAddField")}
        </Button>
        <Button type="submit" loading={pending}>
          {t("guardSave")}
        </Button>
      </Group>
    </Stack>
  );
}

function BookManagement({
  books,
  save,
}: {
  books: ApiModels.GuardBook[];
  save: (operation: string, value: unknown) => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  return (
    <Paper p="md" withBorder>
      <Stack>
        <Title order={3}>{t("guardBook")}</Title>
        {!books.some((book) => book.general) && (
          <Button onClick={() => save("books", { name: null })}>
            {t("guardSetupBook")}
          </Button>
        )}
        {books.map((book) => (
          <Group
            key={`${book.id}:${book.name}`}
            renderRoot={(props) => <form {...props} autoComplete="off" />}
            align="end"
            onSubmit={(event) => {
              event.preventDefault();
              const fields = new FormData(
                event.currentTarget as unknown as HTMLFormElement,
              );
              save(`books/${book.id}`, {
                name: fields.get("name"),
                archived: book.archived,
              });
            }}
          >
            {book.general ? (
              <Text>{t("guardGeneral")}</Text>
            ) : (
              <>
                <TextInput
                  name="name"
                  label={t("guardBookName")}
                  defaultValue={book.name}
                  required
                  maxLength={100}
                />
                <Button type="submit" variant="light">
                  {t("guardRename")}
                </Button>
              </>
            )}
            {book.archived && <Text>{t("guardArchived")}</Text>}
            <Button
              type="button"
              variant="subtle"
              onClick={() =>
                save(`books/${book.id}`, {
                  name: null,
                  archived: !book.archived,
                })
              }
            >
              {t(book.archived ? "guardRestore" : "guardArchive")}
            </Button>
          </Group>
        ))}
        <Group
          renderRoot={(props) => <form {...props} autoComplete="off" />}
          align="end"
          onSubmit={(event) => {
            event.preventDefault();
            save("books", { name });
          }}
        >
          <TextInput
            label={t("guardBookName")}
            required
            maxLength={100}
            value={name}
            onChange={(event) => setName(event.currentTarget.value)}
          />
          <Button type="submit">{t("guardAddBook")}</Button>
        </Group>
      </Stack>
    </Paper>
  );
}

export function GuardHardwareNotice({ control }: { control?: ReactNode }) {
  const { t } = useTranslation();
  return (
    <Alert role="status">
      <Stack gap="xs">
        <Text>
          {t(control ? "guardPersonalProof" : "guardPersonalProofUnavailable")}
        </Text>
        {control}
      </Stack>
    </Alert>
  );
}

export function GuardSettings({
  request,
  scope,
  setup,
  company = false,
  companyMask = 0,
  companyHardware = false,
  hardwareControl,
  onUpdate,
}: {
  request: GuardRequest;
  scope: string;
  setup?: ApiModels.GuardSetup;
  company?: boolean;
  companyMask?: number | string;
  companyHardware?: boolean;
  hardwareControl?: ReactNode;
  onUpdate?: () => Promise<unknown>;
}) {
  const { t, i18n } = useTranslation();
  const verified = company ? companyHardware : setup?.criticalHardwareVerified;
  const access = company ? companyMask : (setup?.permissions ?? 0);
  const [selected, setSelected] = useState("");
  const [retentionCategory, setRetentionCategory] = useState("");
  const [days, setDays] = useState<number | string>("");
  const prefix = company ? "company-" : "";
  const catalog = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "company-templates"],
    enabled: company && guardCan(access, 34),
    queryFn: () => request<ApiModels.GuardCatalog>("company-templates"),
    retry: false,
  });
  const routes = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, "admin-routes"],
    enabled: !company && guardCan(access, 38),
    queryFn: () => request<ApiModels.GuardRouteDirectory>("routes"),
    retry: false,
  });
  const retention = useQuery({
    gcTime: 0,
    networkMode: "always",
    queryKey: ["guard", scope, prefix + "retention"],
    enabled: guardCan(access, 37),
    queryFn: () => request<ApiModels.GuardRetentionRules>(prefix + "retention"),
    retry: false,
  });
  const save = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: ({ operation, value }: { operation: string; value: unknown }) =>
      request(operation, value),
    onSuccess: async (_, { operation }) => {
      if (operation === "company-templates") await catalog.refetch();
      if (operation === "routes") await routes.refetch();
      if (operation.endsWith("retention")) await retention.refetch();
      await onUpdate?.();
    },
  });
  const send = (operation: string, value: unknown) =>
    save.mutate({ operation, value });
  const templates = company
    ? (catalog.data?.templates ?? [])
    : (setup?.templates ?? []);
  const template = templates.find((item) => item.categoryId === selected);
  const categories = templates.map((item) => ({
    value: item.categoryId,
    label: guardLabel(item.form.label, i18n.language),
  }));
  return (
    <Stack>
      <Title order={2}>
        {t(company ? "guardCompanySettings" : "guardSiteSettings")}
      </Title>
      {!verified && (guardCan(access, 37) || guardCan(access, 38)) && (
        <GuardHardwareNotice control={hardwareControl} />
      )}
      <GuardFeedback
        error={save.error ?? routes.error ?? catalog.error ?? retention.error}
        saved={save.isSuccess}
      />
      <fieldset
        disabled={save.isPending}
        style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
      >
        <Stack>
          {!company && guardCan(access, 33) && (
            <BookManagement books={setup?.books ?? []} save={send} />
          )}
          {guardCan(access, 34) && (
            <Paper p="md" withBorder>
              <Stack>
                <NativeSelect
                  label={t("guardEditTemplate")}
                  value={selected}
                  onChange={(event) => setSelected(event.currentTarget.value)}
                  data={[
                    { value: "", label: t("guardNewTemplate") },
                    ...categories,
                  ]}
                />
                <TemplateEditor
                  key={
                    template?.version ??
                    `new-${save.submittedAt && save.isSuccess ? save.submittedAt : 0}`
                  }
                  template={template}
                  pending={save.isPending}
                  onSave={(value) => send(prefix + "templates", value)}
                />
              </Stack>
            </Paper>
          )}
          {!company && guardCan(access, 38) && routes.data && (
            <Paper p="md" withBorder>
              <Stack
                renderRoot={(props) => <form {...props} autoComplete="off" />}
                key={routes.dataUpdatedAt}
                onSubmit={(event) => {
                  event.preventDefault();
                  if (!verified) return;
                  const input = new FormData(
                    event.currentTarget as unknown as HTMLFormElement,
                  );
                  send("routes", {
                    primary: input.get("primary"),
                    alternate: input.get("alternate"),
                  });
                }}
              >
                <Title order={3}>{t("guardRecipientSettings")}</Title>
                {(["primary", "alternate"] as const).map((route) => (
                  <NativeSelect
                    key={route}
                    name={route}
                    label={t(
                      route === "primary" ? "guardPrimary" : "guardAlternate",
                    )}
                    required
                    defaultValue={
                      routes.data.routes.find(
                        (option) => option.route === route,
                      )?.membershipId ?? ""
                    }
                    data={[
                      { value: "", label: t("guardChoose") },
                      ...routes.data.candidates.map((candidate) => ({
                        value: candidate.membershipId,
                        label: candidate.name,
                      })),
                    ]}
                  />
                ))}
                <Button type="submit" disabled={!verified}>
                  {t("guardSave")}
                </Button>
              </Stack>
            </Paper>
          )}
          {guardCan(access, 37) && (
            <Paper withBorder p="md">
              <Stack
                renderRoot={(props) => <form {...props} autoComplete="off" />}
                onSubmit={(event) => {
                  event.preventDefault();
                  if (!verified) return;
                  send(prefix + "retention", {
                    categoryId: retentionCategory || null,
                    days: Number(days),
                  });
                }}
              >
                <Title order={3}>{t("guardRetention")}</Title>
                <Text size="sm">{t("guardRetentionHelp")}</Text>
                {retention.data?.rules.map((rule) => (
                  <Text key={`${rule.siteId}:${rule.categoryId}`}>
                    {t(
                      rule.siteId
                        ? "guardSiteSettings"
                        : "guardCompanySettings",
                    )}{" "}
                    ·{" "}
                    {categories.find(
                      (category) => category.value === rule.categoryId,
                    )?.label ?? t("guardAllCategories")}{" "}
                    · {rule.days} {t("guardDays")}
                  </Text>
                ))}
                <NativeSelect
                  label={t("guardCategory")}
                  value={retentionCategory}
                  onChange={(event) =>
                    setRetentionCategory(event.currentTarget.value)
                  }
                  data={[
                    { value: "", label: t("guardAllCategories") },
                    ...categories,
                  ]}
                />
                <NumberInput
                  label={t("guardDays")}
                  min={1}
                  max={36525}
                  allowDecimal={false}
                  required
                  value={days}
                  onChange={setDays}
                />
                <Button type="submit" disabled={!verified}>
                  {t("guardSave")}
                </Button>
              </Stack>
            </Paper>
          )}
        </Stack>
      </fieldset>
    </Stack>
  );
}
