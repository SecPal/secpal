// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Checkbox,
  Group,
  NativeSelect,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

type Target = { employeeId: string; qualificationId: string; revision: string };
type Choice = Target & {
  reference: string;
  givenName: string;
  familyName: string;
  startsOn: string;
  endsBefore: string | null;
  title: string;
  issuer: string | null;
  requestId: string | null;
  deleteAt: string | null;
};
type UseOption = {
  requestId: string;
  viewId: string;
  pageCount: number;
  deleteAt: string;
  revision: string;
  released: boolean;
  pdf: boolean;
};
type UseChange = Target & {
  action: "release" | "revoke";
  requestId: string;
  viewId: string;
  sourceChecked: boolean;
  words: boolean;
  pdf: boolean;
};
type Filter = { reference: string; requestId?: string };
type QualificationPage = { choices: Choice[]; next: string | null };
export type QualificationResponse =
  QualificationPage | UseOption | { id?: string };
export type QualificationAction =
  | ({ action: "list" | "uses"; cursor?: string } & Partial<Filter>)
  | (Target & { action: "inspect"; requestId: string })
  | UseChange
  | (Target & { action: "issue"; deleteAt: string })
  | (Target & { action: "withdraw"; requestId: string });

const labels = {
  en: {
    title: "Qualification documents",
    reference: "Exact personnel reference",
    request: "Request ID (optional)",
    filter: "Apply filter",
    reset: "Show all",
    invalid:
      "Enter the personnel reference and, if known, the full request ID.",
    noMatch: "No matching choices on this page.",
    open: "Manage qualification requests",
    close: "Close requests",
    manage: "Manage document use",
    closeUse: "Close document use",
    eligible: "Accepted qualification document",
    select: "Choose an accepted document",
    none: "No eligible accepted documents on this page.",
    version: "Accepted version",
    pages: "Pages",
    expires: "Deletion deadline",
    source: "I checked separately that the source permits the selected uses.",
    words: "Allow text, search and copying",
    pdf: "Also allow PDF export",
    grant: "Grant use to the submitter",
    revoke: "Revoke use",
    released: "Use granted.",
    revoked: "Use revoked.",
    withPdf: "Allowed: text, search, copying and PDF export.",
    withoutPdf: "Allowed: text, search and copying. No PDF export.",
    scope:
      "Only this complete version for the submitter. No original, qualification verification or duty clearance.",
    reloadUse: "Reload documents",
    stale: "The document or permission has changed. Reload and check again.",
    choose: "Employment and qualification",
    prompt: "Choose a request or a qualification",
    empty: "No requests or eligible qualifications in your area.",
    from: "from",
    until: "until (exclusive)",
    deadline: "Submission and deletion deadline (UTC)",
    info: "Submission in USER. No verification or permission to use the document.",
    issue: "Request document",
    withdraw: "Withdraw request",
    issued: "Document requested.",
    withdrawn: "Request withdrawn. The deletion deadline stays unchanged.",
    changed: "Check the deadline and reload the current requests.",
    failed:
      "No confirmation. Check access and reload before making another change.",
    reload: "Reload requests",
    next: "Next",
    previous: "Previous",
  },
  de: {
    title: "Qualifikationsnachweise",
    reference: "Genaue Personalreferenz",
    request: "Anforderungs-ID (optional)",
    filter: "Filter anwenden",
    reset: "Alle anzeigen",
    invalid:
      "Personalreferenz und, falls bekannt, die vollständige Anforderungs-ID eingeben.",
    noMatch: "Keine passenden Einträge auf dieser Seite.",
    open: "Qualifikationsnachweise anfordern",
    close: "Anforderungen schließen",
    manage: "Dokumentennutzung verwalten",
    closeUse: "Dokumentennutzung schließen",
    eligible: "Angenommener Qualifikationsnachweis",
    select: "Angenommenen Nachweis auswählen",
    none: "Keine geeigneten angenommenen Nachweise auf dieser Seite.",
    version: "Angenommene Fassung",
    pages: "Seiten",
    expires: "Löschfrist",
    source:
      "Ich habe gesondert geprüft, dass die Quelle die gewählte Nutzung erlaubt.",
    words: "Text, Suche und Kopieren erlauben",
    pdf: "Zusätzlich PDF-Ausgabe erlauben",
    grant: "Nutzung freigeben",
    revoke: "Nutzung entziehen",
    released: "Nutzung freigegeben.",
    revoked: "Nutzung entzogen.",
    withPdf: "Freigegeben: Text, Suche, Kopieren und PDF-Ausgabe.",
    withoutPdf: "Freigegeben: Text, Suche und Kopieren. Keine PDF-Ausgabe.",
    scope:
      "Nur diese vollständige Fassung für die einreichende Person. Kein Originalzugriff, keine Anerkennung oder Einsatzfreigabe.",
    reloadUse: "Nachweise neu laden",
    stale: "Nachweis oder Berechtigung geändert. Neu laden und erneut prüfen.",
    choose: "Beschäftigung und Qualifikation",
    prompt: "Anforderung oder Qualifikation auswählen",
    empty:
      "Keine Anforderungen oder geeigneten Qualifikationen in deinem Bereich.",
    from: "ab",
    until: "bis (ausschließlich)",
    deadline: "Einreichungs- und Löschfrist (UTC)",
    info: "Einreichung in USER. Keine Anerkennung oder Nutzungsfreigabe.",
    issue: "Nachweis anfordern",
    withdraw: "Anforderung zurückziehen",
    issued: "Nachweis angefordert.",
    withdrawn: "Anforderung zurückgezogen. Die Löschfrist bleibt unverändert.",
    changed: "Frist prüfen und aktuelle Anforderungen neu laden.",
    failed:
      "Keine Bestätigung. Zugriff prüfen und vor einer weiteren Änderung neu laden.",
    reload: "Anforderungen neu laden",
    next: "Weiter",
    previous: "Zurück",
  },
};

type Send = (action: QualificationAction) => Promise<QualificationResponse>;

export function QualificationRequests({
  send,
  allowUse,
}: {
  send: Send;
  allowUse: boolean;
}) {
  const { i18n } = useTranslation();
  const copy = labels[i18n.resolvedLanguage === "de" ? "de" : "en"];
  const [use, setUse] = useState(false);
  const [cursors, setCursors] = useState<string[] | null>(null);
  const cursor = cursors?.at(-1);
  const [reference, setReference] = useState("");
  const [requestId, setRequestId] = useState("");
  const [filter, setFilter] = useState<Filter>();
  const [editing, setEditing] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const [revision, setRevision] = useState("");
  const [deadline, setDeadline] = useState("");
  const [message, setMessage] = useState<
    "issued" | "withdrawn" | "released" | "revoked" | "changed" | "failed"
  >();
  const [saving, setSaving] = useState(false);
  // A new component is mounted for each native session/selection. No reuse on
  // a switch back and no persistence of personnel data or pending writes.
  const [view, setView] = useState(() => crypto.randomUUID());
  const failed = message === "changed" || message === "failed";
  const page = useQuery({
    queryKey: ["qualification-requests", view, use, cursor],
    gcTime: 0,
    retry: false,
    enabled: cursors !== null && !editing && !saving && !failed,
    queryFn: async () => {
      const result = await send({
        action: use ? "uses" : "list",
        cursor,
        ...filter,
      });
      if (!("choices" in result)) throw new Error();
      return result;
    },
    refetchInterval: 15000,
  });
  const choices = page.isSuccess && !failed && !saving ? page.data.choices : [];
  const selected = choices.find((item) => item.revision === revision);
  const option = useQuery({
    queryKey: [
      "qualification-use",
      view,
      selected?.requestId,
      selected?.revision,
    ],
    enabled: use && !!selected && !saving && !failed,
    gcTime: 0,
    retry: false,
    queryFn: async () => {
      const { employeeId, qualificationId, revision, requestId } = selected!;
      if (!requestId) throw new Error();
      const result = await send({
        action: "inspect",
        requestId,
        employeeId,
        qualificationId,
        revision,
      });
      if (
        !("viewId" in result) ||
        result.revision !== revision ||
        result.requestId !== requestId
      )
        throw new Error();
      return result;
    },
  });
  function resetFilter() {
    setReference("");
    setRequestId("");
    setFilter(undefined);
    setEditing(false);
    setInvalid(false);
  }
  function editFilter() {
    if (!editing) open([]);
    setEditing(true);
    setInvalid(false);
  }
  function applyFilter() {
    const id = requestId.trim();
    const ref = reference.trim();
    if (
      !ref ||
      ref.length > 40 ||
      (id && !/^[\da-f]{8}(-[\da-f]{4}){3}-[\da-f]{12}$/i.test(id))
    ) {
      setInvalid(true);
      return;
    }
    setFilter({ reference: ref, requestId: id || undefined });
    setInvalid(false);
    setEditing(false);
    open([]);
  }
  function open(next: string[] | null) {
    if (next === null) resetFilter();
    setCursors(next);
    setRevision("");
    setDeadline("");
    setMessage(undefined);
    setView(crypto.randomUUID());
  }
  useEffect(() => {
    function hide() {
      if (!document.hidden && navigator.onLine) return;
      resetFilter();
      setCursors(null);
      setView(crypto.randomUUID());
      setRevision("");
      setDeadline("");
      setMessage(undefined);
    }
    document.addEventListener("visibilitychange", hide);
    window.addEventListener("offline", hide);
    return () => {
      document.removeEventListener("visibilitychange", hide);
      window.removeEventListener("offline", hide);
    };
  }, []);
  async function change(choice: Choice, decision?: UseChange) {
    const { employeeId, qualificationId, revision, requestId } = choice;
    const target = { employeeId, qualificationId, revision };
    setSaving(true);
    setRevision("");
    setDeadline("");
    setMessage(undefined);
    try {
      await send(
        decision ??
          (requestId
            ? { ...target, action: "withdraw", requestId }
            : { ...target, action: "issue", deleteAt: deadline + ":00Z" }),
      );
      setMessage(
        decision
          ? decision.action === "release"
            ? "released"
            : "revoked"
          : requestId
            ? "withdrawn"
            : "issued",
      );
      setView(crypto.randomUUID());
    } catch (error) {
      setMessage(
        (error as { code?: string } | null)?.code === "409"
          ? "changed"
          : "failed",
      );
    } finally {
      setSaving(false);
    }
  }
  if (cursors === null)
    return (
      <Stack>
        <Button
          disabled={saving}
          onClick={() => {
            setUse(false);
            open([]);
          }}
        >
          {copy.open}
        </Button>
        {allowUse && (
          <Button
            disabled={saving}
            onClick={() => {
              setUse(true);
              open([]);
            }}
          >
            {copy.manage}
          </Button>
        )}
      </Stack>
    );
  return (
    <Stack>
      <Title order={2}>{copy.title}</Title>
      <Button variant="default" disabled={saving} onClick={() => open(null)}>
        {use ? copy.closeUse : copy.close}
      </Button>
      <form
        autoComplete="off"
        onSubmit={(event) => {
          event.preventDefault();
          applyFilter();
        }}
      >
        <Stack>
          <TextInput
            label={copy.reference}
            disabled={saving}
            value={reference}
            spellCheck={false}
            autoCapitalize="none"
            autoCorrect="off"
            onChange={(event) => {
              editFilter();
              setReference(event.currentTarget.value);
            }}
          />
          <TextInput
            label={copy.request}
            disabled={saving}
            value={requestId}
            spellCheck={false}
            autoCapitalize="none"
            autoCorrect="off"
            onChange={(event) => {
              editFilter();
              setRequestId(event.currentTarget.value);
            }}
          />
          {invalid && <Alert role="alert">{copy.invalid}</Alert>}
          <Group>
            <Button type="submit" disabled={saving}>
              {copy.filter}
            </Button>
            <Button
              type="button"
              variant="default"
              disabled={saving}
              onClick={() => {
                resetFilter();
                open([]);
              }}
            >
              {copy.reset}
            </Button>
          </Group>
        </Stack>
      </form>
      {message && (
        <Alert role="status" color={failed ? "red" : "green"}>
          {use && message === "changed" ? copy.stale : copy[message]}
        </Alert>
      )}
      {(failed || page.isError || option.isError) && (
        <>
          {(page.isError || option.isError) && !failed && (
            <Alert role="alert" color="red">
              {copy.failed}
            </Alert>
          )}
          <Button onClick={() => open([])}>
            {use ? copy.reloadUse : copy.reload}
          </Button>
        </>
      )}
      {page.isSuccess && !failed && !saving && (
        <>
          {choices.length === 0 ? (
            <Text>{filter ? copy.noMatch : use ? copy.none : copy.empty}</Text>
          ) : (
            <NativeSelect
              label={use ? copy.eligible : copy.choose}
              value={selected?.revision ?? ""}
              onChange={(event) => {
                setRevision(event.currentTarget.value);
                setDeadline("");
                setMessage(undefined);
              }}
              data={[
                { value: "", label: use ? copy.select : copy.prompt },
                ...choices.map((item) => ({
                  value: item.revision,
                  label: [
                    item.reference,
                    item.familyName + ", " + item.givenName,
                    item.startsOn,
                    item.title,
                    item.issuer,
                    use
                      ? item.requestId
                      : item.requestId
                        ? copy.withdraw
                        : copy.issue,
                  ]
                    .filter(Boolean)
                    .join(" · "),
                })),
              ]}
            />
          )}
          <Group>
            {cursors.length > 0 && (
              <Button
                variant="default"
                onClick={() => open(cursors.slice(0, -1))}
              >
                {copy.previous}
              </Button>
            )}
            {page.data.next && (
              <Button
                variant="default"
                onClick={() => open([...cursors, page.data.next!])}
              >
                {copy.next}
              </Button>
            )}
          </Group>
        </>
      )}
      {selected && (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (!use) void change(selected);
          }}
        >
          <Stack style={{ overflowWrap: "anywhere" }}>
            <Text>
              {selected.reference} · {selected.givenName} {selected.familyName}
            </Text>
            <Text>
              {copy.from} {selected.startsOn}{" "}
              {selected.endsBefore && copy.until + " " + selected.endsBefore}
            </Text>
            <Text fw={600}>
              {selected.title} {selected.issuer}
            </Text>
            <Text size="sm">{selected.qualificationId}</Text>
            {!use && selected.requestId && (
              <Text size="sm">{selected.requestId}</Text>
            )}
            {use ? (
              option.isSuccess && (
                <UseDecision
                  key={option.data.revision}
                  option={option.data}
                  choice={selected}
                  copy={copy}
                  decide={(decision) => void change(selected, decision)}
                />
              )
            ) : (
              <>
                <Text>{copy.info}</Text>
                {selected.requestId ? (
                  <Text>
                    {copy.deadline}: {selected.deleteAt}
                  </Text>
                ) : (
                  <TextInput
                    type="datetime-local"
                    label={copy.deadline}
                    required
                    value={deadline}
                    onChange={(event) => setDeadline(event.currentTarget.value)}
                  />
                )}
                <Button
                  type="submit"
                  disabled={!selected.requestId && !deadline}
                >
                  {selected.requestId ? copy.withdraw : copy.issue}
                </Button>
              </>
            )}
          </Stack>
        </form>
      )}
    </Stack>
  );
}

function UseDecision({
  option,
  choice,
  copy,
  decide,
}: {
  option: UseOption;
  choice: Choice;
  copy: typeof labels.en;
  decide: (decision: UseChange) => void;
}) {
  const [sourceChecked, setSource] = useState(false);
  const [words, setWords] = useState(false);
  const [pdf, setPdf] = useState(false);
  const { released, viewId, revision } = option;
  return (
    <Stack>
      <Text size="sm">{option.requestId}</Text>
      <Text>
        {copy.version}: {viewId}
      </Text>
      <Text>
        {copy.pages}: {option.pageCount} · {copy.expires}: {option.deleteAt}
      </Text>
      <Text>{copy.scope}</Text>
      {released ? (
        <Text fw={600}>{option.pdf ? copy.withPdf : copy.withoutPdf}</Text>
      ) : (
        <>
          <Checkbox
            label={copy.words}
            checked={words}
            onChange={(event) => {
              setWords(event.currentTarget.checked);
              setPdf(false);
              setSource(false);
            }}
          />
          <Checkbox
            label={copy.pdf}
            checked={pdf}
            disabled={!words}
            onChange={(event) => {
              setPdf(event.currentTarget.checked);
              setSource(false);
            }}
          />
          <Checkbox
            label={copy.source}
            checked={sourceChecked}
            disabled={!words}
            onChange={(event) => setSource(event.currentTarget.checked)}
          />
        </>
      )}
      <Button
        type="button"
        color={released ? "red" : undefined}
        disabled={!released && (!words || !sourceChecked)}
        onClick={() =>
          decide({
            action: released ? "revoke" : "release",
            employeeId: choice.employeeId,
            qualificationId: choice.qualificationId,
            requestId: option.requestId,
            revision,
            viewId,
            sourceChecked,
            words,
            pdf,
          })
        }
      >
        {released ? copy.revoke : copy.grant}
      </Button>
    </Stack>
  );
}
