// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Button, Checkbox, Stack, Text } from "@mantine/core";
import { createContext, useContext, useEffect, useRef, useState } from "react";
import type { GuardReceipt, Movement, ReceiptInput } from "./api.schema";
import { guardStatus, type GuardRequest } from "./guard-client";
import { useLanguage } from "./equipment";

export type Save = (
  movement: Movement,
  receipt?: ReceiptInput,
) => Promise<void | GuardReceipt>;
export type ReceiptStop = (listener: (attempt: string) => void) => () => void;
export const ReceiptChannel = createContext<{
  request: GuardRequest;
  onStop?: ReceiptStop;
} | null>(null);
type Offer = {
  declaration: string;
  options?: PublicKeyCredentialRequestOptionsJSON;
};

export function PasskeyConfirmation({
  movement,
  ready,
  save,
  close,
  busy,
  setBusy,
}: {
  movement: Movement;
  ready: boolean;
  save: Save;
  close: () => void;
  busy: boolean;
  setBusy: (value: boolean) => void;
}) {
  const l = useLanguage();
  const channel = useContext(ReceiptChannel);
  const [checked, check] = useState(false);
  const [offer, show] = useState<Offer & { attempt: string }>();
  const [failed, fail] = useState<"key" | "stopped" | "unknown" | "failed">();
  const [retry, remember] = useState<ReceiptInput>();
  const current = useRef<{
    attempt: string;
    controller: AbortController;
    submitted: boolean;
  } | null>(null);
  const onStop = channel?.onStop;

  // The parent remounts this component on any edit or change of stock.
  useEffect(() => () => current.current?.controller.abort(), []);
  useEffect(
    () =>
      onStop?.((attempt) => {
        if (current.current?.attempt !== attempt) return;
        fail(current.current.submitted ? "unknown" : "stopped");
        clear();
      }),
    [onStop],
  );

  function clear() {
    current.current?.controller.abort();
    current.current = null;
    show(undefined);
    remember(undefined);
    check(false);
  }

  async function begin() {
    if (!channel) return;
    clear();
    fail(undefined);
    const attempt = crypto.randomUUID();
    const controller = new AbortController();
    const pending = { attempt, controller, submitted: false };
    current.current = pending;
    const timeout = window.setTimeout(() => {
      if (current.current !== pending) return;
      clear();
      fail(pending.submitted ? "unknown" : "stopped");
    }, 90_000);
    controller.signal.addEventListener("abort", () => {
      clearTimeout(timeout);
      void channel
        .request("equipment-receipt", { action: "cancel", attempt })
        .catch(() => undefined);
    });
    setBusy(true);
    try {
      const result = await channel.request<Offer>("equipment-receipt", {
        action: "begin",
        attempt,
        movement,
      });
      if (!controller.signal.aborted) show({ ...result, attempt });
    } catch {
      if (controller.signal.aborted) return;
      clear();
      fail("failed");
    } finally {
      setBusy(false);
    }
  }

  async function finish() {
    const pending = current.current;
    if (!channel || !offer || !pending || pending.controller.signal.aborted)
      return;
    const signal = pending.controller.signal;
    setBusy(true);
    let submitted = retry;
    try {
      if (!submitted) {
        const { attempt, declaration, options } = offer;
        let assertion: unknown;
        if (onStop) {
          // The native reader uses only the options from the authenticated
          // response. The assertion never enters the WebView.
          await channel.request("equipment-receipt", {
            action: "assert",
            attempt,
          });
        } else {
          if (!options) throw new Error();
          const key = await navigator.credentials.get({
            publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
            signal,
          });
          if (!(key instanceof PublicKeyCredential)) throw new Error();
          assertion = key.toJSON();
        }
        if (signal.aborted) return;
        submitted = {
          action: "finish",
          attempt,
          declaration,
          movement,
          assertion,
        };
      }
      pending.submitted = true;
      await save(movement, submitted);
      close();
    } catch (error) {
      if (signal.aborted) return;
      const status = error instanceof Error ? guardStatus(error) : 0;
      if (submitted && (!status || status >= 500)) {
        remember(submitted);
        fail("unknown");
      } else {
        clear();
        const code =
          error instanceof Error && "code" in error ? error.code : "";
        fail(
          code === "receipt_key"
            ? "key"
            : code === "receipt_interrupted"
              ? "stopped"
              : "failed",
        );
      }
    } finally {
      setBusy(false);
    }
  }
  return (
    <Stack inert={busy}>
      <Text>
        {l(
          "Nur online. Die empfangende Person bestätigt mit ihrem persönlichen Passkey. Dabei meldet sie sich nicht an.",
          "Online only. The recipient confirms with their personal passkey. This does not sign them in.",
        )}
      </Text>
      {onStop && (
        <Text>
          {l(
            "Einen persönlichen FIDO2-Schlüssel mit USB oder NFC verwenden.",
            "Use a personal USB or NFC FIDO2 key.",
          )}
        </Text>
      )}
      {!ready || !channel ? (
        <Alert>
          {l(
            "Einen aktiven Mitarbeiter wählen und alle Angaben prüfen. Jeder Gegenstand und Satzschlüssel muss für Passkey-Empfang eingerichtet sein.",
            "Select an active employee and check all fields. Every item and set member must allow passkey receipt.",
          )}
        </Alert>
      ) : !offer ? (
        <>
          <Checkbox
            checked={checked}
            onChange={(e) => check(e.currentTarget.checked)}
            label={l(
              "Ich bestätige die tatsächliche Ausgabe der aufgeführten Gegenstände.",
              "I confirm the actual issue of the listed items.",
            )}
          />
          <Button disabled={!checked} onClick={begin}>
            {l(
              "Erklärung für den Empfänger anzeigen",
              "Show statement to recipient",
            )}
          </Button>
        </>
      ) : (
        <>
          <Text fw={700}>
            {l(
              "Für die empfangende Person · Bitte alle Angaben prüfen",
              "For the recipient · Check every item and condition",
            )}
          </Text>
          <Text
            lang="de"
            style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
          >
            {offer.declaration}
          </Text>
          <Button onClick={finish}>
            {retry
              ? l("Unverändert wiederholen", "Retry unchanged")
              : l(
                  "Empfang mit Passkey bestätigen und buchen",
                  "Confirm receipt with passkey and record",
                )}
          </Button>
          <Button
            variant="light"
            onClick={() => {
              clear();
              if (!retry) fail(undefined);
            }}
          >
            {l("Neu beginnen", "Start over")}
          </Button>
        </>
      )}
      {failed && (
        <Alert color="orange">
          {retry
            ? l(
                "Antwort unklar. Unverändert wiederholen oder Bestand prüfen.",
                "Response unknown. Retry unchanged or check stock.",
              )
            : failed === "unknown"
              ? l(
                  "Buchung unklar. Vor einem neuen Versuch Bestand und Verlauf prüfen.",
                  "Booking uncertain. Check stock and history before starting again.",
                )
              : failed === "key"
                ? l(
                    "Kein eindeutig passender Passkey. Persönlichen Sicherheitsschlüssel prüfen und neu beginnen.",
                    "No unique matching passkey. Check the personal security key and start again.",
                  )
                : failed === "stopped"
                  ? l(
                      "Bestätigung unterbrochen. Angaben prüfen und die Erklärung erneut anzeigen.",
                      "Confirmation interrupted. Review the details and show the statement again.",
                    )
                  : l(
                      "Kein Empfang bestätigt. Bestand und Berechtigungen prüfen. Tatsächliche Abweichungen separat dokumentieren.",
                      "Receipt unconfirmed. Check stock and permissions. Document actual discrepancies separately.",
                    )}
        </Alert>
      )}
      <Button
        variant="default"
        onClick={() => {
          clear();
          close();
        }}
      >
        {l("Abbrechen", "Cancel")}
      </Button>
    </Stack>
  );
}
