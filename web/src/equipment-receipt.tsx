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
export const ReceiptChannel = createContext<{
  request: GuardRequest;
  native: boolean;
} | null>(null);
type Offer = {
  declaration: string;
  options: PublicKeyCredentialRequestOptionsJSON;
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
  const [failed, fail] = useState(false);
  const [retry, remember] = useState<ReceiptInput>();
  const current = useRef<AbortController | null>(null);

  // The parent remounts this component on any edit or change of stock.
  useEffect(() => () => current.current?.abort(), []);
  function clear() {
    current.current?.abort();
    current.current = null;
    show(undefined);
    remember(undefined);
    check(false);
  }

  async function begin() {
    if (!channel) return;
    clear();
    fail(false);
    const attempt = crypto.randomUUID();
    const controller = new AbortController();
    current.current = controller;
    const timeout = window.setTimeout(() => {
      clear();
      fail(true);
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
      clear();
      fail(true);
    } finally {
      setBusy(false);
    }
  }

  async function finish() {
    const signal = current.current?.signal;
    if (!channel || !offer || !signal || signal.aborted) return;
    setBusy(true);
    let submitted = retry;
    try {
      if (!submitted) {
        const { attempt, declaration, options } = offer;
        let assertion: unknown;
        if (channel.native) {
          // The native reader uses only the options from the authenticated
          // response. The assertion never enters the WebView.
          await channel.request("equipment-receipt", {
            action: "assert",
            attempt,
          });
        } else {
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
      await save(movement, submitted);
      close();
    } catch (error) {
      if (signal.aborted) return;
      if (submitted && error instanceof Error && !guardStatus(error))
        remember(submitted);
      else clear();
      fail(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Stack inert={busy}>
      <Text>
        {l(
          "Nur online mit dem eigenen Passkey der empfangenden Person. Kein Login. Ein privates Gerät ist freiwillig.",
          "Online only with the recipient’s own passkey. No sign-in. Personal devices are voluntary.",
        )}
      </Text>
      {channel?.native && (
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
          <Button variant="light" onClick={clear}>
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
