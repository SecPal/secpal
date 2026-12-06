// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

import {
  Anchor,
  Button,
  Code,
  CopyButton,
  Group,
  Paper,
  PasswordInput,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import type { components } from "./api.schema";
import {
  assertWithKey,
  createWithKey,
  IdentityError,
  IdentityFeedback,
  request,
  write,
} from "./identity-client";
import styles from "./main.module.css";

type Progress = components["schemas"]["RecoveryProgress"];

export function Recovery() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [code, setCode] = useState("");
  const [enterCode, setEnterCode] = useState(false);
  const progress = useQuery({
    queryKey: ["recovery-progress"],
    queryFn: async ({ signal }): Promise<Progress | null> => {
      try {
        return (await (
          await request("recovery/progress", { signal })
        ).json()) as Progress;
      } catch (error) {
        if (error instanceof IdentityError && error.status === 401) return null;
        throw error;
      }
    },
    retry: false,
    refetchInterval: (query) => (query.state.data?.approval ? 3000 : false),
  });
  const redeem = useMutation({
    mutationFn: async (value: string) =>
      (await (
        await write("recovery/redeem", { code: value })
      ).json()) as Progress,
    onSuccess: (value) => {
      setEnterCode(false);
      client.setQueryData(["recovery-progress"], value);
    },
  });
  const ceremony = useMutation({
    mutationFn: async (proof: boolean) => {
      if (proof) {
        await write(
          "recovery/proof/verify",
          await assertWithKey("recovery/proof/options"),
        );
      } else {
        await write(
          "recovery/register",
          await createWithKey("recovery/options"),
        );
      }
    },
    onSuccess: () =>
      void client.invalidateQueries({ queryKey: ["recovery-progress"] }),
  });
  const current = progress.data;
  return (
    <Stack gap="lg">
      <Title order={1}>{t("recoverAccess")}</Title>
      <Paper withBorder p={{ base: "md", sm: "xl" }}>
        <Stack align="flex-start">
          {progress.isPending ? (
            <Text role="status">{t("checkingRecovery")}</Text>
          ) : progress.isError ? (
            <>
              <IdentityFeedback error={progress.error} />
              <Button variant="default" onClick={() => void progress.refetch()}>
                {t("retry")}
              </Button>
            </>
          ) : !current || enterCode ? (
            <form
              style={{ width: "100%" }}
              onSubmit={(event) => {
                event.preventDefault();
                if (redeem.isPending || !code.trim()) return;
                ceremony.reset();
                redeem.mutate(code.trim());
                setCode("");
              }}
            >
              <Stack align="flex-start">
                <Text>{t("recoveryHelp")}</Text>
                <PasswordInput
                  w="100%"
                  label={t("recoveryCode")}
                  value={code}
                  autoComplete="off"
                  maxLength={60}
                  required
                  onChange={(event) => setCode(event.currentTarget.value)}
                />
                <Button
                  className={styles.wrappingButton}
                  type="submit"
                  color="teal.9"
                  loading={redeem.isPending}
                >
                  {t("startRecovery")}
                </Button>
                <IdentityFeedback
                  error={redeem.error}
                  expired={t("recoveryExpired")}
                />
              </Stack>
            </form>
          ) : current.activated ? (
            <>
              <Text role="status">{t("recoveryActivated")}</Text>
              <Button component={Link} color="teal.9" to="/">
                {t("home")}
              </Button>
              <Button variant="subtle" onClick={() => setEnterCode(true)}>
                {t("useAnotherCode")}
              </Button>
            </>
          ) : (
            <>
              <Text>
                {t("recoveryReference", { id: current.transactionId })}
              </Text>
              <Text role="status">
                {t("recoveryCount", {
                  count: current.registeredAuthenticators,
                  total: current.requiredAuthenticators,
                })}
              </Text>
              {current.approval ? (
                <>
                  <Text>{t("recoveryAwaitingApproval")}</Text>
                  <Group align="flex-start">
                    <Code
                      style={{ overflowWrap: "anywhere", whiteSpace: "normal" }}
                    >
                      {current.approval}
                    </Code>
                    <CopyButton value={current.approval}>
                      {({ copied, copy }) => (
                        <Button variant="default" onClick={copy}>
                          {t(copied ? "approvalCopied" : "copyApproval")}
                        </Button>
                      )}
                    </CopyButton>
                  </Group>
                </>
              ) : current.purpose === "quorum" && !current.survivorVerified ? (
                <>
                  <Text>{t("survivorHelp")}</Text>
                  <Button
                    className={styles.wrappingButton}
                    color="teal.9"
                    loading={ceremony.isPending}
                    onClick={() => ceremony.mutate(true)}
                  >
                    {t("verifyRemainingKey")}
                  </Button>
                </>
              ) : (
                <>
                  <Text>
                    {t(
                      current.requiredAuthenticators === 1
                        ? "newIndependentKey"
                        : current.registeredAuthenticators === 0
                          ? "firstAuthenticator"
                          : "secondAuthenticator",
                    )}
                  </Text>
                  <Button
                    className={styles.wrappingButton}
                    color="teal.9"
                    loading={ceremony.isPending}
                    onClick={() => ceremony.mutate(false)}
                  >
                    {t("registerRecoveryKey")}
                  </Button>
                </>
              )}
              <IdentityFeedback
                error={ceremony.error}
                expired={t("recoveryExpired")}
              />
            </>
          )}
        </Stack>
      </Paper>
      <Anchor component={Link} to="/">
        {t("home")}
      </Anchor>
    </Stack>
  );
}
