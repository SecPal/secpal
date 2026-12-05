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

type Progress = components["schemas"]["BootstrapProgress"];

class IdentityError extends Error {
  constructor(readonly status: number) {
    super("Identity request failed");
  }
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(`/api/identity/${path}`, {
    cache: "no-store",
    redirect: "error",
    ...init,
  });
  if (!response.ok) throw new IdentityError(response.status);
  return response;
}

async function write(path: string, value?: unknown) {
  const { token } = (await (await request("csrf")).json()) as {
    token: string;
  };
  return request(path, {
    method: "POST",
    headers: {
      "X-CSRF-Token": token,
      ...(value === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: value === undefined ? undefined : JSON.stringify(value),
  });
}

function requirePasskeys() {
  if (
    !window.isSecureContext ||
    typeof PublicKeyCredential === "undefined" ||
    typeof PublicKeyCredential.parseCreationOptionsFromJSON !== "function" ||
    typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function" ||
    typeof PublicKeyCredential.prototype.toJSON !== "function"
  ) {
    throw new IdentityError(501);
  }
}

function IdentityFeedback({
  error,
  expired,
}: {
  error: Error | null;
  expired?: string;
}) {
  const { t } = useTranslation();
  if (!error) return null;
  let message = t("identityFailed");
  if (error instanceof DOMException && error.name === "NotAllowedError") {
    message = t("authenticatorCancelled");
  } else if (error instanceof IdentityError) {
    if (error.status === 401 && expired) message = expired;
    if (error.status === 422) message = t("authenticatorRejected");
    if (error.status === 409) message = t("identityChanged");
    if (error.status === 429) message = t("identityBusy");
    if (error.status === 501) message = t("passkeysUnsupported");
    if (error.status === 503) message = t("identityUnavailable");
  }
  return <Text role="alert">{message}</Text>;
}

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
      requirePasskeys();
      const json = (await (
        await write("setup/options")
      ).json()) as PublicKeyCredentialCreationOptionsJSON;
      const credential = await navigator.credentials.create({
        publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(json),
      });
      if (!(credential instanceof PublicKeyCredential)) throw new Error();
      return (await (
        await write("setup/register", credential.toJSON())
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
          <Button type="submit" color="teal.9" loading={redeem.isPending}>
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
  const signIn = useMutation({
    mutationFn: async () => {
      requirePasskeys();
      const json = (await (
        await write("login/options")
      ).json()) as PublicKeyCredentialRequestOptionsJSON;
      const credential = await navigator.credentials.get({
        publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(json),
      });
      if (!(credential instanceof PublicKeyCredential)) throw new Error();
      await write("login/verify", credential.toJSON());
    },
    onSuccess: () => void navigate("/administration"),
  });
  return (
    <Stack align="flex-start">
      <Text>{t("signInHelp")}</Text>
      <Button
        color="teal.9"
        onClick={() => signIn.mutate()}
        loading={signIn.isPending}
      >
        {t("signIn")}
      </Button>
      <IdentityFeedback error={signIn.error} expired={t("signInRejected")} />
    </Stack>
  );
}

export function Administration() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const navigate = useNavigate();
  const access = useQuery({
    queryKey: ["installation-administration"],
    queryFn: async ({ signal }) => {
      await request("administration", { signal });
      return true;
    },
    retry: false,
  });
  const signOut = useMutation({
    mutationFn: () => write("logout"),
    onSuccess: () => {
      client.removeQueries({ queryKey: ["installation-administration"] });
      void navigate("/", { replace: true });
    },
    onError: (error) => {
      if (error instanceof IdentityError && error.status === 401) {
        void client.invalidateQueries({
          queryKey: ["installation-administration"],
        });
      }
    },
  });

  if (access.isPending || access.isFetching) {
    return <Text role="status">{t("checkingAccess")}</Text>;
  }
  if (access.isError) {
    return (
      <Stack align="flex-start">
        <Title order={1}>{t("administration")}</Title>
        <IdentityFeedback error={access.error} expired={t("accessExpired")} />
        <Anchor component={Link} to="/">
          {t("home")}
        </Anchor>
      </Stack>
    );
  }

  return (
    <Stack align="flex-start">
      <Title order={1}>{t("administration")}</Title>
      <Text>{t("authority")}</Text>
      <Button
        onClick={() => signOut.mutate()}
        loading={signOut.isPending}
        variant="default"
      >
        {t("signOut")}
      </Button>
      <IdentityFeedback error={signOut.error} />
    </Stack>
  );
}
