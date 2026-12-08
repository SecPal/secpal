// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Anchor,
  Button,
  PasswordInput,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate } from "react-router";
import type { components } from "./api.schema";
import { AuthenticatorInventory } from "./authenticator-management";
import {
  assertWithKey,
  createWithKey,
  IdentityError,
  IdentityFeedback,
  request,
  write,
} from "./identity-client";

type Progress = components["schemas"]["BootstrapProgress"];

export function SetupIdentity() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [code, setCode] = useState("");
  const progress = useQuery({
    queryKey: ["setup-progress"],
    queryFn: async ({ signal }): Promise<Progress | null> => {
      try {
        return (await (
          await request("setup/progress", { signal })
        ).json()) as Progress;
      } catch (error) {
        if (error instanceof IdentityError && error.status === 401) return null;
        throw error;
      }
    },
    retry: false,
    refetchInterval: (query) =>
      query.state.data?.registeredAuthenticators === 2 ? 3000 : false,
  });
  const redeem = useMutation({
    mutationFn: async (code: string) =>
      (await (await write("setup/redeem", { code })).json()) as Progress,
    onSuccess: (value) => client.setQueryData(["setup-progress"], value),
  });
  const register = useMutation({
    mutationFn: async () => {
      const credential = await createWithKey("setup/options");
      return (await (
        await write("setup/register", credential)
      ).json()) as Progress;
    },
    onSuccess: (value) => client.setQueryData(["setup-progress"], value),
    onError: (error) => {
      if (error instanceof IdentityError && error.status === 401) {
        void client.invalidateQueries({ queryKey: ["setup-progress"] });
      }
    },
  });
  const step = progress.data?.registeredAuthenticators;

  if (progress.isPending)
    return <Text role="status">{t("checkingSetup")}</Text>;
  if (progress.isError) {
    return (
      <Stack align="flex-start">
        <IdentityFeedback error={progress.error} />
        <Button variant="default" onClick={() => void progress.refetch()}>
          {t("retry")}
        </Button>
      </Stack>
    );
  }

  if (step === undefined) {
    return (
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (redeem.isPending || !code.trim()) return;
          register.reset();
          redeem.mutate(code.trim());
          setCode("");
        }}
      >
        <Stack align="flex-start">
          <Text>{t("setupCodeHelp")}</Text>
          <PasswordInput
            label={t("setupCode")}
            value={code}
            onChange={(event) => setCode(event.currentTarget.value)}
            autoComplete="off"
            maxLength={60}
            required
            w="100%"
          />
          <Button type="submit" loading={redeem.isPending}>
            {t("startSetup")}
          </Button>
          <IdentityFeedback
            error={redeem.error ?? register.error}
            expired={t("setupExpired")}
          />
        </Stack>
      </form>
    );
  }

  return (
    <Stack align="flex-start">
      <Text role="status">{t("registeredCount", { count: step })}</Text>
      {step === 2 ? (
        <>
          <Text>{t("awaitActivation")}</Text>
          <Text>
            {t("setupTransaction", { id: progress.data?.transactionId })}
          </Text>
        </>
      ) : (
        <>
          <Text>
            {t(step === 0 ? "firstAuthenticator" : "secondAuthenticator")}
          </Text>
          <Button
            onClick={() => register.mutate()}
            loading={register.isPending}
          >
            {t(step === 0 ? "registerFirst" : "registerSecond")}
          </Button>
        </>
      )}
      <IdentityFeedback error={register.error} expired={t("setupExpired")} />
    </Stack>
  );
}

export function SignIn() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const client = useQueryClient();
  const signIn = useMutation({
    mutationFn: async () => {
      await write("login/verify", await assertWithKey("login/options"));
      try {
        await request("account");
        return "/account";
      } catch (error) {
        if (error instanceof IdentityError && error.status === 403) {
          return "/administration";
        }
        throw error;
      }
    },
    onSuccess: (destination) => {
      for (const key of [
        "personal-account",
        "installation-users",
        "user-enrollment",
        "authenticator-inventory",
      ]) {
        client.removeQueries({ queryKey: [key] });
      }
      void navigate(destination);
    },
  });
  return (
    <Stack align="flex-start">
      <Text>{t("signInHelp")}</Text>
      <Button onClick={() => signIn.mutate()} loading={signIn.isPending}>
        {t("signIn")}
      </Button>
      <Anchor component={Link} to="/invite">
        {t("userAccept")}
      </Anchor>
      <Anchor component={Link} to="/account/recovery">
        {t("userRecover")}
      </Anchor>
      <Anchor component={Link} to="/recovery">
        {t("recoverAccess")}
      </Anchor>
      <IdentityFeedback
        error={signIn.error}
        expired={t("signInRejected")}
        forbidden={t("assuranceMissing")}
        cancelled={t("userPasskeyCancelled")}
      />
    </Stack>
  );
}

export function Administration() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const navigate = useNavigate();
  const signOut = useMutation({
    mutationFn: () => write("logout"),
    onSuccess: () => {
      client.removeQueries({ queryKey: ["authenticator-inventory"] });
      client.removeQueries({ queryKey: ["installation-users"] });
      void navigate("/", { replace: true });
    },
    onError: (error) => {
      if (error instanceof IdentityError && error.status === 401) {
        void client.invalidateQueries({
          queryKey: ["authenticator-inventory"],
        });
      }
    },
  });

  return (
    <Stack gap="lg">
      <Title order={1}>{t("administration")}</Title>
      <AuthenticatorInventory>
        <Anchor component={Link} to="/administration/users">
          {t("userAdministration")}
        </Anchor>
        <Anchor component={Link} to="/administration/tenants">
          {t("tenantEstablish")}
        </Anchor>
        <Button
          onClick={() => signOut.mutate()}
          loading={signOut.isPending}
          variant="default"
          w="fit-content"
        >
          {t("signOut")}
        </Button>
        <IdentityFeedback error={signOut.error} />
      </AuthenticatorInventory>
      <Anchor component={Link} to="/recovery">
        {t("recoverAccess")}
      </Anchor>
    </Stack>
  );
}
