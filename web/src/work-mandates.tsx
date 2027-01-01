// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  NativeSelect,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useEffect, useState } from "react";
import {
  CheckedAction,
  type Mandate,
  MandateDetails,
  MandateError,
  MandateReference,
  useGerman,
  uuid,
  validateMandate,
} from "./qualification-mandate";

type Choice = { id: string; name: string };
type Page<T> = { items: T[]; next: string | null };
type Preview = Pick<Mandate, "memberId" | "establishmentId" | "validUntil">;
type Receipt = Pick<Mandate, "requestId" | "fingerprint">;
export type MandateCommand =
  | { operation: "members" | "units" | "list"; after?: string }
  | ({ operation: "preview" } & Preview)
  | {
      operation: "options";
      action: "request" | "revoke";
      mandate: Mandate;
      checked: true;
    }
  | { operation: "verify" | "cancel"; handle: string };

type Send = <T>(command: MandateCommand) => Promise<T>;

// Verification can consume the personal proof even if the reply is lost.
// Keep the outcome, not the review, for this session and selection only.
export function WorkMandates({
  membershipId,
  online,
  inSite,
  verified,
  send,
  refresh,
}: {
  membershipId: string;
  online: boolean;
  inSite: boolean;
  verified: boolean;
  send: Send;
  refresh: () => void;
}) {
  const de = useGerman();
  const [outcome, setOutcome] = useState<
    Receipt | "revoked" | "sending" | "requestUnknown" | "revokeUnknown"
  >();
  useEffect(() => {
    if (outcome && outcome !== "sending") refresh();
  }, [outcome, refresh]);

  async function finish(
    { requestId, fingerprint, state }: Mandate,
    handle: string,
  ) {
    setOutcome("sending");
    try {
      const receipt = await send<Receipt>({ operation: "verify", handle });
      if (
        receipt.requestId !== requestId ||
        receipt.fingerprint !== fingerprint
      )
        throw new Error();
      setOutcome(state === "draft" ? { requestId, fingerprint } : "revoked");
    } catch {
      setOutcome(state === "draft" ? "requestUnknown" : "revokeUnknown");
    }
  }

  if (inSite) return null;
  if (!online)
    return outcome ? (
      <Text role="status">
        {de
          ? "Nach Wiederverbindung den Mandatsstatus prüfen. Nicht erneut absenden."
          : "Reconnect to check the mandate status. Do not submit again."}
      </Text>
    ) : null;
  if (outcome === "sending")
    return (
      <Text role="status">
        {de ? "Warte auf Bestätigung …" : "Waiting for confirmation…"}
      </Text>
    );
  if (outcome) {
    const unknown = outcome === "requestUnknown" || outcome === "revokeUnknown";
    return (
      <Stack>
        {unknown ? (
          <Alert color="orange" role="alert">
            {outcome === "requestUnknown"
              ? de
                ? "Antrag: Abschluss unklar."
                : "Request outcome unknown."
              : de
                ? "Entzug: Abschluss unklar."
                : "Revocation outcome unknown."}{" "}
            {de
              ? "Nicht erneut absenden. Unter „Mandate prüfen und entziehen“ die offenen und aktiven Mandate prüfen. Bei Bedarf erneut anmelden."
              : "Do not submit again. Check pending and active mandates under “Review and revoke mandates”. Sign in again if required."}
          </Alert>
        ) : outcome === "revoked" ? (
          <Text role="status">
            {de
              ? "Mandat entzogen. Bestehende Einzelfreigaben bleiben unverändert."
              : "Mandate revoked. Existing document releases are unaffected."}
          </Text>
        ) : (
          <>
            <Text role="status">
              {de
                ? "Beantragt, noch nicht bestätigt. Antrags-ID und Prüfsumme getrennt über sichere Wege an die Installationsadministration übermitteln. Diese WORK-Sitzung bis zur Bestätigung offen lassen (höchstens 15 Minuten Zeit)."
                : "Requested, not yet approved. Send the ID and fingerprint separately over secure channels to installation administration. Keep this WORK session open until approval (at most 15 minutes)."}
            </Text>
            <MandateReference {...outcome} />
          </>
        )}
        {!unknown && (
          <Text>
            {de
              ? "Für weitere Personalvorgänge danach erneut anmelden."
              : "Sign in again afterwards for further personnel actions."}
          </Text>
        )}
        <Button variant="default" onClick={() => setOutcome(undefined)}>
          {de ? "Schließen" : "Close"}
        </Button>
      </Stack>
    );
  }
  return verified ? (
    <MandateFlow membershipId={membershipId} send={send} finish={finish} />
  ) : null;
}

type Form = {
  members: Page<Choice>;
  units: Page<Choice>;
  memberId: string;
  establishmentId: string;
  until: string;
};
type Step =
  | "start"
  | "failed"
  | Form
  | { list: Page<Mandate> }
  | { review: Mandate; handle?: string };

function MandateFlow({
  membershipId,
  send,
  finish,
}: {
  membershipId: string;
  send: Send;
  finish: (review: Mandate, handle: string) => void;
}) {
  const de = useGerman();
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState<Step>("start");
  async function run(operation: () => Promise<void>) {
    setBusy(true);
    try {
      await operation();
    } catch {
      setStep("failed");
    } finally {
      setBusy(false);
    }
  }
  async function choices(operation: "members" | "units", after?: string) {
    const page = await send<Page<Choice>>({ operation, after });
    if (
      !page.items.every(
        (item) =>
          uuid(item.id) &&
          item.name.trim() &&
          (operation !== "members" || item.id !== membershipId),
      ) ||
      (page.next !== null && !uuid(page.next))
    )
      throw new Error();
    return page;
  }
  async function begin() {
    const [members, units] = await Promise.all([
      choices("members"),
      choices("units"),
    ]);
    setStep({ members, units, memberId: "", establishmentId: "", until: "" });
  }
  async function mandates(after?: string) {
    const page = await send<Page<Mandate>>({ operation: "list", after });
    for (const item of page.items) {
      validateMandate(item);
      if (item.state === "draft") throw new Error();
    }
    if (page.next !== null && !uuid(page.next)) throw new Error();
    setStep({ list: page });
  }
  async function preview({
    memberId,
    establishmentId,
    until,
    members,
    units,
  }: Form) {
    // The control is explicitly UTC, never interpret it in the device zone.
    const validUntil = new Date(`${until}Z`)
      .toISOString()
      .replace(".000Z", "Z");
    const item = await send<Mandate>({
      operation: "preview",
      memberId,
      establishmentId,
      validUntil,
    });
    validateMandate(item);
    if (
      item.state !== "draft" ||
      item.requesterId !== membershipId ||
      item.memberId !== memberId ||
      item.establishmentId !== establishmentId ||
      item.memberName !== members.items.find((m) => m.id === memberId)?.name ||
      item.establishmentName !==
        units.items.find((u) => u.id === establishmentId)?.name ||
      Date.parse(item.validUntil) !== Date.parse(validUntil)
    )
      throw new Error();
    setStep({ review: item });
  }
  const cancel = (
    <Button
      variant="default"
      disabled={busy}
      onClick={() => {
        if (typeof step !== "string" && "handle" in step && step.handle)
          void send({ operation: "cancel", handle: step.handle }).catch(
            () => undefined,
          );
        setStep("start");
      }}
    >
      {de ? "Abbrechen" : "Cancel"}
    </Button>
  );
  if (typeof step === "string")
    return (
      <Stack>
        <Title order={2}>
          {de
            ? "Mandate für Qualifikationsnachweise"
            : "Qualification document mandates"}
        </Title>
        <Text>
          {de
            ? "Nur für die ständige Personaladministration."
            : "For permanent personnel administrators only."}
        </Text>
        {step === "failed" && <MandateError />}
        <Button disabled={busy} onClick={() => run(begin)}>
          {de ? "Mandat beantragen" : "Request a mandate"}
        </Button>
        <Button
          disabled={busy}
          variant="default"
          onClick={() => run(() => mandates())}
        >
          {de ? "Mandate prüfen und entziehen" : "Review and revoke mandates"}
        </Button>
      </Stack>
    );
  if ("review" in step) {
    const { review, handle } = step;
    const request = review.state === "draft";
    return (
      <Stack>
        <Title order={2}>
          {request
            ? de
              ? "Mandat beantragen"
              : "Request mandate"
            : de
              ? "Mandat entziehen"
              : "Revoke mandate"}
        </Title>
        {!request && (
          <Text>
            {de
              ? "Der Entzug stoppt den Antrag oder beendet das Mandat, nicht bestehende Einzelfreigaben."
              : "Revocation stops the application or ends the mandate, not existing document releases."}
          </Text>
        )}
        <MandateDetails mandate={review} />
        <Text>
          {de
            ? "Handlung und vollständige Prüfsumme im Systembrowser vergleichen. Binnen zwei Minuten mit dem persönlichen Hardware-Sicherheitsschlüssel bestätigen und hier abschließen."
            : "Compare the action and full fingerprint in the system browser. Within two minutes, verify with your personal hardware security key and finish here."}
        </Text>
        {!handle ? (
          <CheckedAction
            busy={busy}
            check={
              de
                ? "Ich habe die Personen namentlich sowie Unternehmen, Bereich, Recht und Frist geprüft."
                : "I checked both people by name, the organization, unit, right and deadline."
            }
            label={de ? "Schlüsselprüfung öffnen" : "Open security key check"}
            onConfirm={() =>
              run(async () => {
                const result = await send<{ handle: string }>({
                  operation: "options",
                  action: request ? "request" : "revoke",
                  mandate: review,
                  checked: true,
                });
                if (!result.handle) throw new Error();
                setStep({ review, handle: result.handle });
              })
            }
          />
        ) : (
          <Button onClick={() => finish(review, handle)}>
            {request
              ? de
                ? "Antrag absenden"
                : "Submit request"
              : de
                ? "Mandat entziehen"
                : "Revoke mandate"}
          </Button>
        )}
        {cancel}
      </Stack>
    );
  }
  if ("list" in step) {
    const { list } = step;
    return (
      <Stack>
        {!list.items.length && (
          <Text>{de ? "Keine Mandate gefunden." : "No mandates found."}</Text>
        )}
        {list.items.map((item) => (
          <Stack
            key={item.requestId}
            gap="xs"
            style={{ overflowWrap: "anywhere" }}
          >
            <Text fw={600}>
              {item.state === "pending"
                ? de
                  ? "Beantragt"
                  : "Pending"
                : de
                  ? "Aktiv"
                  : "Active"}
            </Text>
            <Text>
              {item.memberName} · {item.establishmentName} · {item.validUntil}
            </Text>
            <MandateReference {...item} />
            <Button disabled={busy} onClick={() => setStep({ review: item })}>
              {de ? "Entzug prüfen" : "Review revocation"}
            </Button>
          </Stack>
        ))}
        {list.next && (
          <Button
            loading={busy}
            onClick={() => run(() => mandates(list.next!))}
          >
            {de ? "Weitere Mandate" : "More mandates"}
          </Button>
        )}
        {cancel}
      </Stack>
    );
  }
  const { members, units, memberId, establishmentId, until } = step;
  return (
    <Stack>
      {(["members", "units"] as const).map((kind) => {
        const person = kind === "members";
        const page = person ? members : units;
        return (
          <Stack gap="xs" key={kind}>
            <NativeSelect
              label={
                person
                  ? de
                    ? "Zielmitglied"
                    : "Target member"
                  : de
                    ? "Personalbereich"
                    : "Personnel unit"
              }
              disabled={busy}
              value={person ? memberId : establishmentId}
              data={[
                {
                  value: "",
                  label: page.items.length
                    ? de
                      ? "Bitte wählen"
                      : "Choose"
                    : de
                      ? "Keine Auswahl"
                      : "No choices",
                },
                ...page.items.map(({ id, name }) => ({
                  value: id,
                  label: `${name} · ${id}`,
                })),
              ]}
              onChange={(e) =>
                setStep({
                  ...step,
                  [person ? "memberId" : "establishmentId"]:
                    e.currentTarget.value,
                })
              }
            />
            {page.next && (
              <Button
                disabled={busy}
                variant="default"
                onClick={() =>
                  run(async () =>
                    setStep({
                      ...step,
                      [kind]: await choices(kind, page.next!),
                      [person ? "memberId" : "establishmentId"]: "",
                    }),
                  )
                }
              >
                {person
                  ? de
                    ? "Weitere Mitglieder"
                    : "More members"
                  : de
                    ? "Weitere Bereiche"
                    : "More units"}
              </Button>
            )}
          </Stack>
        );
      })}
      <TextInput
        autoComplete="off"
        type="datetime-local"
        max="9997-12-31T23:59"
        disabled={busy}
        label={de ? "Gültig bis (UTC)" : "Valid until (UTC)"}
        value={until}
        onChange={(e) => setStep({ ...step, until: e.currentTarget.value })}
      />
      <Button
        loading={busy}
        disabled={!memberId || !establishmentId || !until}
        onClick={() => run(() => preview(step))}
      >
        {de ? "Antrag prüfen" : "Review request"}
      </Button>
      {cancel}
    </Stack>
  );
}
