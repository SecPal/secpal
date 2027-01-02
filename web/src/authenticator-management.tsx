// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Badge,
  Button,
  Group,
  Modal,
  Paper,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";
import type * as ApiModels from "./api.schema";
import {
  assertWithKey,
  IdentityFeedback,
  request,
  write,
} from "./identity-client";
import { MandateApproval, qualificationHost } from "./mandate-browser";

type Inventory = ApiModels.AuthenticatorInventory;
type Key = ApiModels.AuthenticatorSummary;
type Change = ApiModels.AuthenticatorChange;
type Result = ApiModels.AuthenticatorChangeResult;

export function AuthenticatorInventory({ children }: { children: ReactNode }) {
  const { t, i18n } = useTranslation();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [dialog, setDialog] = useState<{
    action: "rename" | "revoke";
    key: Key;
  }>();
  const [label, setLabel] = useState("");
  const inventory = useQuery({
    queryKey: ["authenticator-inventory"],
    queryFn: async ({ signal }) =>
      (await (await request("authenticators", { signal })).json()) as Inventory,
    retry: false,
  });
  const change = useMutation({
    mutationFn: async (change: Change) =>
      (await (
        await write(
          "authenticators/verify",
          await assertWithKey("authenticators/options", change),
        )
      ).json()) as Result,
    onSuccess: ({ action }) => {
      setDialog(undefined);
      if (action === "add") {
        client.removeQueries({ queryKey: ["recovery-progress"] });
        void navigate("/recovery");
      } else if (action === "revoke") {
        client.removeQueries({ queryKey: ["authenticator-inventory"] });
        void navigate("/", { replace: true, state: { revoked: true } });
      } else {
        void client.invalidateQueries({
          queryKey: ["authenticator-inventory"],
        });
      }
    },
  });
  const show = (action: "rename" | "revoke", key: Key) => {
    change.reset();
    setLabel(key.label ?? "");
    setDialog({ action, key });
  };
  const date = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: "medium",
    timeStyle: "short",
  });

  if (inventory.isPending)
    return <Text role="status">{t("checkingAccess")}</Text>;
  if (inventory.isError)
    return (
      <IdentityFeedback error={inventory.error} expired={t("accessExpired")} />
    );

  const { administratorAssured, authenticators } = inventory.data;
  const eligible = authenticators.filter((key) => key.eligible).length;
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("securityKeys")}
      </Title>
      <Text role="status">
        {t(administratorAssured ? "assuranceMet" : "assuranceMissing", {
          count: eligible,
        })}
      </Text>
      {administratorAssured && (
        <>
          <Text size="sm">{t("replacementHelp")}</Text>
          <Button
            w="fit-content"

            loading={change.isPending && !dialog}
            onClick={() =>
              change.mutate({ action: "add", target: null, label: null })
            }
          >
            {t("addKey")}
          </Button>
          {!dialog && (
            <IdentityFeedback
              error={change.error}
              forbidden={t("freshProofRejected")}
            />
          )}
        </>
      )}
      {authenticators.map((key) => (
        <Paper key={key.reference} withBorder p="md">
          <Stack gap="xs">
            <Group justify="space-between">
              <Title order={3} size="h4" style={{ overflowWrap: "anywhere" }}>
                {key.label ?? t("unnamedKey")}
              </Title>
              <Badge
                variant="light"
                color={
                  key.revokedAt ? "gray" : key.eligible ? undefined : "orange"
                }
              >
                {t(
                  key.revokedAt
                    ? "keyRevoked"
                    : key.eligible
                      ? "keyEligible"
                      : "keyRestricted",
                )}
              </Badge>
            </Group>
            {key.currentSession && <Text size="sm">{t("currentKey")}</Text>}
            <Text size="sm" style={{ overflowWrap: "anywhere" }}>
              {t("modelId", { id: key.model })}
            </Text>
            <Text size="sm" style={{ overflowWrap: "anywhere" }}>
              {t("keyReference", { id: key.reference })}
            </Text>
            <Text size="sm">
              {t("registeredAt", {
                date: date.format(new Date(key.registeredAt)),
              })}
            </Text>
            {key.revokedAt && (
              <Text size="sm">
                {t("revokedAt", { date: date.format(new Date(key.revokedAt)) })}
              </Text>
            )}
            {administratorAssured && !key.revokedAt && (
              <Group>
                <Button
                  variant="default"
                  disabled={change.isPending}
                  onClick={() => show("rename", key)}
                >
                  {t("renameKey")}
                </Button>
                <Button
                  variant="outline"
                  color="red"
                  disabled={change.isPending}
                  onClick={() => show("revoke", key)}
                >
                  {t("revokeKey")}
                </Button>
              </Group>
            )}
          </Stack>
        </Paper>
      ))}
      <Modal
        opened={!!dialog}
        onClose={() => !change.isPending && setDialog(undefined)}
        title={t(dialog?.action === "rename" ? "renameKey" : "revokeKey")}
        closeOnEscape={!change.isPending}
        closeOnClickOutside={!change.isPending}
      >
        {dialog && (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (!change.isPending)
                change.mutate({
                  action: dialog.action,
                  target: dialog.key.reference,
                  label: dialog.action === "rename" ? label.trim() : null,
                });
            }}
          >
            <Stack>
              {dialog.action === "rename" ? (
                <TextInput
                  label={t("keyLabel")}
                  value={label}
                  maxLength={80}
                  required
                  data-autofocus
                  onChange={(event) => setLabel(event.currentTarget.value)}
                />
              ) : (
                <Text>
                  {t(
                    dialog.key.eligible && eligible === 2
                      ? "revokeQuorumHelp"
                      : "revokeHelp",
                  )}
                </Text>
              )}
              <Button
                type="submit"
                loading={change.isPending}
                disabled={dialog.action === "rename" && !label.trim()}
                color={dialog.action === "revoke" ? "red.9" : undefined}
              >
                {t("verifyWithKey")}
              </Button>
              <IdentityFeedback
                error={change.error}
                forbidden={t("freshProofRejected")}
              />
            </Stack>
          </form>
        )}
      </Modal>
      {administratorAssured && qualificationHost && (
        <MandateApproval
          key={authenticators.find((key) => key.currentSession)?.reference}
        />
      )}
      {children}
    </Stack>
  );
}
