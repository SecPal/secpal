// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Button, Code, Stack, Text, TextInput, Title } from "@mantine/core";
import { useEffect, useState } from "react";
import { apiWrite, assertOptions } from "./identity-client";
import {
  CheckedAction,
  fingerprint,
  type Mandate,
  MandateDetails,
  MandateError,
  useGerman,
  uuid,
  validateMandate,
} from "./qualification-mandate";

export const qualificationHost =
  location.origin === "https://android.product.preview.secpal.dev";
const proof = "/api/identity/work-mandate";
const approval = "/api/identity/tenant-establishment/qualification-mandates";

// Consume the fragment before starting the router or awaiting translations.
// Never put the ticket into router state, the query cache or browser storage.
let ticket = "";
if (location.pathname === "/work/mandate-proof") {
  const fragment = location.hash.slice(1);
  const valid =
    qualificationHost && !location.search && /^[A-Za-z0-9_-]+$/.test(fragment);
  history.replaceState(null, "", location.pathname);
  if (valid) ticket = fragment;
}

type Challenge = {
  action: "request" | "revoke";
  fingerprint: string;
  options: PublicKeyCredentialRequestOptionsJSON;
};

// Do not finish a ceremony after leaving the page or changing the review.
function useCeremony(clear: () => void, handoff = false) {
  const [controller] = useState(() => new AbortController());
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<"failed" | "done">();
  useEffect(() => {
    function leave() {
      controller.abort();
      clear();
      setResult((current) => current ?? "failed");
    }
    function changedTicket() {
      history.replaceState(null, "", location.pathname);
      leave();
    }
    // Server expiry remains authoritative; also forget unused tickets locally.
    const expiry = handoff ? window.setTimeout(leave, 120_000) : undefined;
    // A reused browser tab must never apply a new fragment to an old review.
    if (handoff) window.addEventListener("hashchange", changedTicket);
    window.addEventListener("pagehide", leave);
    return () => {
      window.clearTimeout(expiry);
      window.removeEventListener("hashchange", changedTicket);
      window.removeEventListener("pagehide", leave);
      controller.abort();
    };
  }, [controller, handoff]);
  async function run(action: (signal: AbortSignal) => Promise<void>) {
    setBusy(true);
    setResult(undefined);
    try {
      controller.signal.throwIfAborted();
      await action(controller.signal);
    } catch {
      clear();
      setResult("failed");
    } finally {
      setBusy(false);
    }
  }
  return { busy, result, run, done: () => setResult("done") };
}

export function MandateProof() {
  const de = useGerman();
  const { busy, result, run, done } = useCeremony(
    () => setChallenge(undefined),
    true,
  );
  const [challenge, setChallenge] = useState<Challenge & { ticket: string }>();
  const [cancelled, setCancelled] = useState(false);
  useEffect(() => {
    const value = ticket;
    ticket = "";
    void run(async (signal) => {
      if (!value) throw new Error();
      const data: Challenge = await (
        await apiWrite(`${proof}/options`, { ticket: value }, signal)
      ).json();
      if (
        !["request", "revoke"].includes(data.action) ||
        !fingerprint(data.fingerprint)
      )
        throw new Error();
      signal.throwIfAborted();
      setChallenge({ ...data, ticket: value });
    });
  }, []);
  if (cancelled)
    return (
      <Text role="status">
        {de
          ? "Abgebrochen. Auch in WORK abbrechen."
          : "Cancelled. Cancel in WORK too."}
      </Text>
    );
  if (result === "failed") return <MandateError />;
  if (result === "done")
    return (
      <Text role="status">
        {de
          ? "Schlüsselnachweis übermittelt. Zurück zu WORK wechseln und dort abschließen. Erst dann wird die Handlung wirksam."
          : "Key proof transferred. Return to WORK and finish there. Only that step takes effect."}
      </Text>
    );
  if (!challenge)
    return (
      <Text role="status">
        {de ? "Prüfung wird geladen …" : "Loading check…"}
      </Text>
    );
  const request = challenge.action === "request";
  return (
    <Stack style={{ overflowWrap: "anywhere" }}>
      <Title order={1}>
        {request
          ? de
            ? "Mandat beantragen"
            : "Request mandate"
          : de
            ? "Mandat entziehen"
            : "Revoke mandate"}
      </Title>
      <Code>{challenge.fingerprint}</Code>
      <CheckedAction
        busy={busy}
        check={
          de
            ? "Handlung und vollständige Prüfsumme stimmen mit meinem Vorgang in WORK überein."
            : "The action and full fingerprint match my transaction in WORK."
        }
        label={
          request
            ? de
              ? "Antrag mit Schlüssel prüfen"
              : "Verify request with security key"
            : de
              ? "Entzug mit Schlüssel prüfen"
              : "Verify revocation with security key"
        }
        onConfirm={() =>
          run(async (signal) => {
            try {
              const assertion = await assertOptions(challenge.options, signal);
              const verified = await apiWrite(
                `${proof}/verify`,
                { ticket: challenge.ticket, assertion },
                signal,
              );
              if (verified.status !== 204) throw new Error();
              done();
            } finally {
              setChallenge(undefined);
            }
          })
        }
      />
      <Button
        variant="default"
        disabled={busy}
        onClick={() => {
          setChallenge(undefined);
          setCancelled(true);
        }}
      >
        {de ? "Abbrechen" : "Cancel"}
      </Button>
    </Stack>
  );
}

export function MandateApproval() {
  const de = useGerman();
  const { busy, result, run, done } = useCeremony(close);
  const [open, setOpen] = useState(false);
  const [review, setReview] = useState<Mandate>();
  const [id, setId] = useState("");
  const [hash, setHash] = useState("");
  function close() {
    setOpen(false);
    setReview(undefined);
    setId("");
    setHash("");
  }
  const label = de
    ? "Qualifikationsmandat prüfen"
    : "Review a qualification mandate";
  if (!open)
    return (
      <>
        {result === "failed" && <MandateError />}
        {result === "done" && (
          <Text role="status">
            {de ? "Mandat bestätigt." : "Mandate approved."}
          </Text>
        )}
        <Button variant="light" onClick={() => setOpen(true)}>
          {label}
        </Button>
      </>
    );
  return (
    <Stack>
      <Title order={2}>{label}</Title>
      {!review ? (
        <>
          <Text>
            {de
              ? "Antrags-ID und Prüfsumme getrennt über sichere Wege einholen. Die antragstellende Person muss in WORK angemeldet bleiben."
              : "Obtain the request ID and fingerprint separately over secure channels. The requester must stay signed in to WORK."}
          </Text>
          <TextInput
            autoComplete="off"
            label={de ? "Antrags-ID" : "Mandate request ID"}
            disabled={busy}
            value={id}
            onChange={(e) => setId(e.currentTarget.value.trim().toLowerCase())}
          />
          <TextInput
            autoComplete="off"
            label={de ? "Prüfsumme" : "Mandate fingerprint"}
            disabled={busy}
            value={hash}
            onChange={(e) =>
              setHash(e.currentTarget.value.trim().toLowerCase())
            }
          />
          <Button
            disabled={!uuid(id) || !fingerprint(hash)}
            loading={busy}
            onClick={() =>
              run(async (signal) => {
                const data: Mandate = await (
                  await apiWrite(
                    `${approval}/review`,
                    { requestId: id, fingerprint: hash },
                    signal,
                  )
                ).json();
                validateMandate(data);
                if (
                  data.state !== "pending" ||
                  data.requestId !== id ||
                  data.fingerprint !== hash
                )
                  throw new Error();
                signal.throwIfAborted();
                setReview(data);
              })
            }
          >
            {de ? "Antrag laden" : "Load request"}
          </Button>
        </>
      ) : (
        <>
          <MandateDetails mandate={review} />
          <CheckedAction
            busy={busy}
            check={
              de
                ? "Ich bin weder Antragsteller noch Zielperson. Ich habe Personen, Unternehmen, Bereich, Recht, Fristen und Prüfsumme unabhängig geprüft."
                : "I am neither the requester nor the beneficiary. I independently checked both people, organization, unit, right, deadlines and fingerprint."
            }
            label={
              de
                ? "Mit Sicherheitsschlüssel bestätigen"
                : "Approve with security key"
            }
            onConfirm={() =>
              run(async (signal) => {
                try {
                  const request = {
                    requestId: review.requestId,
                    fingerprint: review.fingerprint,
                    checked: true,
                  };
                  const options = await (
                    await apiWrite(`${approval}/options`, request, signal)
                  ).json();
                  const assertion = await assertOptions(options, signal);
                  const verified = await apiWrite(
                    `${approval}/verify`,
                    { request, assertion },
                    signal,
                  );
                  if (verified.status !== 204) throw new Error();
                  done();
                } finally {
                  close();
                }
              })
            }
          />
        </>
      )}
      <Button variant="default" disabled={busy} onClick={close}>
        {de ? "Abbrechen" : "Cancel"}
      </Button>
    </Stack>
  );
}
