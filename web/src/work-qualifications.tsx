// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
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
export type QualificationPage = { choices: Choice[]; hasMore: boolean };
export type QualificationAction =
  | { action: "list"; offset: number }
  | (Target & { action: "issue"; deleteAt: string })
  | (Target & { action: "withdraw"; requestId: string });

const labels = {
  en: {
    title: "Qualification documents",
    open: "Manage qualification requests",
    close: "Close requests",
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
    open: "Qualifikationsnachweise anfordern",
    close: "Anforderungen schließen",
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

type Send = (
  action: QualificationAction,
) => Promise<QualificationPage | { id?: string }>;

export function QualificationRequests({ send }: { send: Send }) {
  const { i18n } = useTranslation();
  const copy = labels[i18n.resolvedLanguage === "de" ? "de" : "en"];
  const [offset, setOffset] = useState<number | null>(null);
  const [revision, setRevision] = useState("");
  const [deadline, setDeadline] = useState("");
  const [message, setMessage] = useState<
    "issued" | "withdrawn" | "changed" | "failed"
  >();
  const [saving, setSaving] = useState(false);
  // A new component is mounted for each native session/selection. No reuse on
  // a switch back and no persistence of personnel data or pending writes.
  const [view, setView] = useState(() => crypto.randomUUID());
  const failed = message === "changed" || message === "failed";
  const page = useQuery({
    queryKey: ["qualification-requests", view, offset],
    enabled: offset !== null && !saving && !failed,
    queryFn: async () => {
      const result = await send({ action: "list", offset: offset! });
      if (!("choices" in result)) throw new Error();
      return result;
    },
    refetchInterval: 15000,
  });
  const choices = page.isSuccess && !failed && !saving ? page.data.choices : [];
  const selected = choices.find((item) => item.revision === revision);
  function open(next: number | null) {
    setOffset(next);
    setRevision("");
    setDeadline("");
    setMessage(undefined);
    setView(crypto.randomUUID());
  }
  useEffect(() => {
    function hide() {
      if (!document.hidden && navigator.onLine) return;
      setOffset(null);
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
  async function change(choice: Choice) {
    const { employeeId, qualificationId, revision, requestId } = choice;
    const target = { employeeId, qualificationId, revision };
    setSaving(true);
    setRevision("");
    setDeadline("");
    setMessage(undefined);
    try {
      await send(
        requestId
          ? { ...target, action: "withdraw", requestId }
          : { ...target, action: "issue", deleteAt: deadline + ":00Z" },
      );
      setMessage(requestId ? "withdrawn" : "issued");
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
  if (offset === null)
    return (
      <Button disabled={saving} onClick={() => open(0)}>
        {copy.open}
      </Button>
    );
  return (
    <Stack>
      <Title order={2}>{copy.title}</Title>
      <Button variant="default" disabled={saving} onClick={() => open(null)}>
        {copy.close}
      </Button>
      {message && (
        <Alert role="status" color={failed ? "red" : "green"}>
          {copy[message]}
        </Alert>
      )}
      {(failed || page.isError) && (
        <>
          {page.isError && !failed && (
            <Alert role="alert" color="red">
              {copy.failed}
            </Alert>
          )}
          <Button onClick={() => open(offset)}>{copy.reload}</Button>
        </>
      )}
      {page.isSuccess && !failed && !saving && (
        <>
          {choices.length === 0 ? (
            <Text>{copy.empty}</Text>
          ) : (
            <NativeSelect
              label={copy.choose}
              value={selected?.revision ?? ""}
              onChange={(event) => {
                setRevision(event.currentTarget.value);
                setDeadline("");
                setMessage(undefined);
              }}
              data={[
                { value: "", label: copy.prompt },
                ...choices.map((item) => ({
                  value: item.revision,
                  label: [
                    item.reference,
                    item.familyName + ", " + item.givenName,
                    item.startsOn,
                    item.title,
                    item.issuer,
                    item.requestId ? copy.withdraw : copy.issue,
                  ]
                    .filter(Boolean)
                    .join(" · "),
                })),
              ]}
            />
          )}
          <Group>
            {offset > 0 && (
              <Button variant="default" onClick={() => open(offset - 25)}>
                {copy.previous}
              </Button>
            )}
            {page.data.hasMore && (
              <Button variant="default" onClick={() => open(offset + 25)}>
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
            void change(selected);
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
            <Button type="submit" disabled={!selected.requestId && !deadline}>
              {selected.requestId ? copy.withdraw : copy.issue}
            </Button>
          </Stack>
        </form>
      )}
    </Stack>
  );
}
