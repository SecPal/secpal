// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Anchor,
  Button,
  Checkbox,
  Code,
  CopyButton,
  Group,
  Paper,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate } from "react-router";
import type { components } from "./api.schema";
import {
  assertWithKey,
  createWithKey,
  IdentityError,
  IdentityFeedback,
  request,
  write,
} from "./identity-client";

type UserAction = components["schemas"]["UserAction"];
type UserActionResult = components["schemas"]["UserActionResult"];
type Enrollment = components["schemas"]["UserEnrollmentProgress"];
type UserSummary = components["schemas"]["UserIdentitySummary"];
type PersonalAccountData = components["schemas"]["PersonalAccount"];
type UserPasskey = components["schemas"]["UserPasskey"];

async function perform(path: string, action: UserAction) {
  const credential = await assertWithKey(`${path}/options`, action);
  return (await (
    await write(`${path}/verify`, credential)
  ).json()) as UserActionResult;
}

function EnrollmentReference({
  reference,
  fingerprint,
}: {
  reference: string;
  fingerprint?: string | null;
}) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs">
      <Text size="sm">{t("userRequestReference")}</Text>
      <Code style={{ overflowWrap: "anywhere", whiteSpace: "normal" }}>
        {reference}
      </Code>
      {fingerprint && (
        <>
          <Text size="sm">{t("userFingerprint")}</Text>
          <Code style={{ overflowWrap: "anywhere", whiteSpace: "normal" }}>
            {fingerprint}
          </Code>
          <CopyButton value={fingerprint}>
            {({ copied, copy }) => (
              <Button variant="default" w="fit-content" onClick={copy}>
                {t(copied ? "userCopied" : "userCopyFingerprint")}
              </Button>
            )}
          </CopyButton>
        </>
      )}
    </Stack>
  );
}

function EnrollmentProgress({ path }: { path: string }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [code, setCode] = useState("");
  const key = ["user-enrollment", path];
  const progress = useQuery({
    queryKey: key,
    queryFn: async ({ signal }) => {
      try {
        return (await (
          await request(`${path}/progress`, { signal })
        ).json()) as Enrollment;
      } catch (error) {
        if (error instanceof IdentityError && error.status === 401) return null;
        throw error;
      }
    },
    retry: false,
    refetchInterval: (query) => (query.state.data?.fingerprint ? 3000 : false),
  });
  const redeem = useMutation({
    mutationFn: async (value: string) =>
      (await (
        await write(`${path}/redeem`, { code: value })
      ).json()) as Enrollment,
    onSuccess: (value) => client.setQueryData(key, value),
  });
  const register = useMutation({
    mutationFn: async () => {
      await write(`${path}/register`, await createWithKey(`${path}/options`));
    },
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: key });
      await client.invalidateQueries({ queryKey: ["personal-account"] });
    },
    onError: (error) => {
      if (error instanceof IdentityError && error.status === 401) {
        void client.invalidateQueries({ queryKey: key });
      }
    },
  });
  const enrollment = progress.data;
  if (progress.isPending) return <Text role="status">{t("userLoading")}</Text>;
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
  if (!enrollment && path === "account/enroll") {
    return <Text role="alert">{t("userAdditionExpired")}</Text>;
  }
  if (!enrollment) {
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
          <Text>{t("userHandoffHelp")}</Text>
          <PasswordInput
            label={t("userOneTimeCode")}
            value={code}
            onChange={(event) => setCode(event.currentTarget.value)}
            autoComplete="off"
            maxLength={43}
            required
            w="100%"
          />
          <Button type="submit" loading={redeem.isPending}>
            {t("userRedeem")}
          </Button>
          <IdentityFeedback
            error={redeem.error}
            expired={t("userCodeExpired")}
          />
        </Stack>
      </form>
    );
  }

  return (
    <Stack align="flex-start">
      <Text fw={600}>{enrollment.displayName}</Text>
      {enrollment.complete ? (
        <>
          <Text role="status">
            {t(
              enrollment.suspended
                ? "userRecoverySuspended"
                : "userPasskeyActive",
            )}
          </Text>
          {path !== "account/enroll" && (
            <Anchor component={Link} to="/">
              {t("userReturnToSignIn")}
            </Anchor>
          )}
        </>
      ) : enrollment.fingerprint ? (
        <>
          <Text role="status">{t("userAwaitApproval")}</Text>
          <EnrollmentReference
            reference={enrollment.requestId}
            fingerprint={enrollment.fingerprint}
          />
        </>
      ) : (
        <>
          <Text>{t("userRegisterHelp")}</Text>
          <Button
            loading={register.isPending}
            onClick={() => register.mutate()}
          >
            {t("userRegister")}
          </Button>
          <IdentityFeedback
            error={register.error}
            expired={t("userCodeExpired")}
            rejected={t("userPasskeyRejected")}
            cancelled={t("userPasskeyCancelled")}
          />
        </>
      )}
    </Stack>
  );
}

export function UserEnrollment({ purpose }: { purpose: "invite" | "recover" }) {
  const { t } = useTranslation();
  return (
    <Stack gap="lg">
      <Title order={1}>
        {t(purpose === "invite" ? "userAccept" : "userRecover")}
      </Title>
      <Paper withBorder p={{ base: "md", sm: "xl" }}>
        <EnrollmentProgress key={purpose} path={`user-enrollment/${purpose}`} />
      </Paper>
      <Anchor component={Link} to="/">
        {t("home")}
      </Anchor>
    </Stack>
  );
}

function PersonalPasskey({
  passkey,
  defaultLabel,
  allowRevoke,
  busy,
  change,
}: {
  passkey: UserPasskey;
  defaultLabel: string;
  allowRevoke: boolean;
  busy: boolean;
  change: (action: UserAction) => void;
}) {
  const { t, i18n } = useTranslation();
  const [editing, setEditing] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [name, setName] = useState(passkey.label ?? "");
  return (
    <Paper withBorder p="md">
      <Stack gap="sm">
        <Text fw={600}>{passkey.label ?? defaultLabel}</Text>
        <Text size="sm">
          {new Intl.DateTimeFormat(i18n.language, {
            dateStyle: "medium",
          }).format(new Date(passkey.registeredAt))}
          {" · "}
          {t(passkey.syncEligible ? "userSyncEligible" : "userDeviceBound")}
          {passkey.current && ` · ${t("userCurrentPasskey")}`}
        </Text>
        {editing && (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (busy || !name.trim()) return;
              change({
                action: "rename",
                target: passkey.reference,
                name: name.trim(),
                identityVerified: false,
              });
              setEditing(false);
            }}
          >
            <Stack gap="sm" align="flex-start">
              <TextInput
                label={t("userPasskeyName")}
                value={name}
                onChange={(event) => setName(event.currentTarget.value)}
                maxLength={80}
                required
              />
              <Button type="submit" disabled={busy}>
                {t("userVerifySave")}
              </Button>
            </Stack>
          </form>
        )}
        {revoking && (
          <Stack gap="sm" align="flex-start">
            <Text size="sm">{t("userRevokeHelp")}</Text>
            <Button
              color="red.9"
              disabled={busy}
              onClick={() => {
                change({
                  action: "revoke",
                  target: passkey.reference,
                  identityVerified: false,
                });
                setRevoking(false);
              }}
            >
              {t("userVerifyRevoke")}
            </Button>
          </Stack>
        )}
        <Group gap="sm">
          <Button
            variant="default"
            disabled={busy}
            onClick={() => {
              setEditing(!editing);
              setRevoking(false);
            }}
          >
            {t(editing ? "userCancel" : "userRename")}
          </Button>
          {!editing && allowRevoke && (
            <Button
              variant="subtle"
              color="red"
              disabled={busy}
              onClick={() => setRevoking(!revoking)}
            >
              {t(revoking ? "userCancel" : "userRevoke")}
            </Button>
          )}
        </Group>
      </Stack>
    </Paper>
  );
}

export function PersonalAccount() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const client = useQueryClient();
  const [adding, setAdding] = useState(false);
  const account = useQuery({
    queryKey: ["personal-account"],
    queryFn: async ({ signal }) =>
      (await (
        await request("account", { signal })
      ).json()) as PersonalAccountData,
    retry: false,
  });
  const returnHome = (revoked = false) => {
    client.removeQueries({ queryKey: ["personal-account"] });
    client.removeQueries({ queryKey: ["user-enrollment"] });
    void navigate("/", { replace: true, state: { userRevoked: revoked } });
  };
  const logout = useMutation({
    mutationFn: () => write("logout"),
    onSuccess: () => returnHome(),
  });
  const change = useMutation({
    mutationFn: (action: UserAction) => perform("account", action),
    onSuccess: async (value) => {
      if (value.action === "revoke") {
        returnHome(true);
      } else if (value.action === "add") {
        client.removeQueries({
          queryKey: ["user-enrollment", "account/enroll"],
        });
        setAdding(true);
      } else {
        await client.invalidateQueries({ queryKey: ["personal-account"] });
      }
    },
    onError: (error) => {
      if (error instanceof IdentityError && error.status === 401) {
        void client.invalidateQueries({ queryKey: ["personal-account"] });
      }
    },
  });
  return (
    <Stack gap="lg">
      <Title order={1}>{t("userAccount")}</Title>
      {account.isPending && <Text role="status">{t("userLoading")}</Text>}
      <IdentityFeedback
        error={account.error}
        expired={t("userSignInRequired")}
        forbidden={t("userSignInRequired")}
      />
      {!account.isError && account.data && (
        <>
          <Stack gap="xs">
            <Title order={2} size="h3">
              {account.data.displayName}
            </Title>
            <Text size="sm" style={{ overflowWrap: "anywhere" }}>
              {t("userIdentityReference", { id: account.data.accountId })}
            </Text>
          </Stack>
          <Anchor component={Link} to="/account/employment">
            {t("personnelMyEmployment")}
          </Anchor>
          <Anchor component={Link} to="/account/tenants">
            {t("tenantPersonal")}
          </Anchor>
          <Title order={2} size="h3">
            {t("userPasskeys")}
          </Title>
          <Text>{t("userSecondPasskey")}</Text>
          {account.data.passkeys.map((passkey, index) => (
            <PersonalPasskey
              key={passkey.reference}
              passkey={passkey}
              defaultLabel={t(
                passkey.hardware
                  ? "tenantHardwareCredential"
                  : "userDefaultPasskey",
                { number: index + 1 },
              )}
              allowRevoke={
                passkey.hardware ||
                account.data.passkeys.filter((key) => !key.hardware).length > 1
              }
              busy={adding || change.isPending}
              change={change.mutate}
            />
          ))}
          {adding ? (
            <Paper withBorder p="md">
              <Stack align="flex-start">
                <EnrollmentProgress path="account/enroll" />
                <Button variant="default" onClick={() => setAdding(false)}>
                  {t("userClose")}
                </Button>
              </Stack>
            </Paper>
          ) : (
            <Button
              loading={change.isPending && change.variables?.action === "add"}
              disabled={change.isPending}
              w="fit-content"
              onClick={() =>
                change.mutate({ action: "add", identityVerified: false })
              }
            >
              {t("userAdd")}
            </Button>
          )}
          <IdentityFeedback
            error={change.error ?? logout.error}
            forbidden={t("userChangeRejected")}
            cancelled={t("userPasskeyCancelled")}
          />
          <Button
            variant="default"
            w="fit-content"
            loading={logout.isPending}
            onClick={() => logout.mutate()}
          >
            {t("signOut")}
          </Button>
        </>
      )}
      <Anchor component={Link} to="/">
        {t("home")}
      </Anchor>
    </Stack>
  );
}

type Selection =
  | { action: "invite"; user?: UserSummary }
  | {
      action: "recover" | "approve" | "suspend" | "reactivate";
      user: UserSummary;
    };

function AdminActionForm({
  selection,
  busy,
  submit,
  cancel,
}: {
  selection: Selection;
  busy: boolean;
  submit: (action: UserAction) => void;
  cancel: () => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [verified, setVerified] = useState(false);
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => title.current?.focus(), []);
  const { action, user } = selection;
  const needsVerification =
    action === "invite" || action === "recover" || action === "approve";
  const requestId =
    action === "approve" ? user.enrollment?.requestId : undefined;
  const heading = {
    invite: user ? "userReissue" : "userInvite",
    recover: "userStartRecovery",
    approve: "userApprove",
    suspend: "userSuspend",
    reactivate: "userReactivate",
  } as const;

  return (
    <Paper withBorder p="md">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (busy || (needsVerification && !verified)) return;
          submit({
            action,
            target: user?.accountId,
            name: user ? undefined : name.trim(),
            requestId,
            fingerprint: requestId ? fingerprint.trim() : undefined,
            identityVerified: verified,
          });
        }}
      >
        <Stack align="flex-start">
          <Title order={2} size="h4" tabIndex={-1} ref={title}>
            {t(heading[action])}
          </Title>
          {user && <Text fw={600}>{user.displayName}</Text>}
          {action === "suspend" && <Text>{t("userSuspendHelp")}</Text>}
          {action === "reactivate" && <Text>{t("userReactivateHelp")}</Text>}
          {action === "recover" && <Text>{t("userRecoveryHelp")}</Text>}
          {!user && (
            <TextInput
              label={t("userDisplayName")}
              value={name}
              onChange={(event) => setName(event.currentTarget.value)}
              maxLength={80}
              required
              w="100%"
            />
          )}
          {requestId && (
            <>
              <EnrollmentReference reference={requestId} />
              <TextInput
                label={t("userFingerprint")}
                description={t("userFingerprintHelp")}
                value={fingerprint}
                onChange={(event) => setFingerprint(event.currentTarget.value)}
                maxLength={64}
                pattern="[0-9a-fA-F]{64}"
                required
                w="100%"
              />
            </>
          )}
          {needsVerification && (
            <>
              <Text>{t("userVerifyIdentityHelp")}</Text>
              <Checkbox
                checked={verified}
                onChange={(event) => setVerified(event.currentTarget.checked)}
                label={t(
                  action === "approve"
                    ? "userConfirmExact"
                    : "userConfirmVerified",
                )}
              />
            </>
          )}
          <Group>
            <Button
              type="submit"
              loading={busy}
              disabled={needsVerification && !verified}
              color={action === "suspend" ? "red.9" : undefined}
            >
              {t("userVerifyConfirm")}
            </Button>
            <Button variant="default" disabled={busy} onClick={cancel}>
              {t("userCancel")}
            </Button>
          </Group>
        </Stack>
      </form>
    </Paper>
  );
}

export function UserAdministration() {
  const { t, i18n } = useTranslation();
  const client = useQueryClient();
  const [selection, setSelection] = useState<Selection | null>(null);
  const list = useQuery({
    queryKey: ["installation-users"],
    queryFn: async ({ signal }) =>
      (await (await request("users", { signal })).json()) as UserSummary[],
    retry: false,
  });
  const change = useMutation({
    mutationFn: (action: UserAction) => perform("users", action),
    onSuccess: async () => {
      setSelection(null);
      await client.invalidateQueries({ queryKey: ["installation-users"] });
    },
  });
  const select = (value: Selection) => {
    change.reset();
    setSelection(value);
  };

  return (
    <Stack gap="lg">
      <Title order={1}>{t("userAdministration")}</Title>
      <Anchor component={Link} to="/administration">
        {t("administration")}
      </Anchor>
      {list.isPending && <Text role="status">{t("userLoading")}</Text>}
      <IdentityFeedback
        error={list.error}
        expired={t("userAdminRequired")}
        forbidden={t("userAdminRequired")}
      />
      {!list.isError && list.data && (
        <>
          <Text>{t("userAdministrationHelp")}</Text>
          <Group>
            <Button
              disabled={change.isPending}
              onClick={() => select({ action: "invite" })}
            >
              {t("userInvite")}
            </Button>
            <Button
              variant="default"
              disabled={list.isFetching || change.isPending}
              onClick={() => void list.refetch()}
            >
              {t("userRefresh")}
            </Button>
          </Group>
          {selection && (
            <AdminActionForm
              key={`${selection.action}/${selection.user?.accountId ?? "new"}`}
              selection={selection}
              busy={change.isPending}
              submit={change.mutate}
              cancel={() => setSelection(null)}
            />
          )}
          <IdentityFeedback
            error={change.error}
            expired={t("userAdminRequired")}
            forbidden={t("userActionRejected")}
          />
          {change.data?.authorization && (
            <Paper withBorder p="md">
              <Stack align="flex-start" role="status">
                <Text fw={600}>{t("userOneTimeCode")}</Text>
                <Code
                  style={{ overflowWrap: "anywhere", whiteSpace: "normal" }}
                >
                  {change.data.authorization.code}
                </Code>
                <CopyButton value={change.data.authorization.code}>
                  {({ copied, copy }) => (
                    <Button variant="default" onClick={copy}>
                      {t(copied ? "userCopied" : "userCopyCode")}
                    </Button>
                  )}
                </CopyButton>
                <EnrollmentReference
                  reference={change.data.authorization.requestId}
                />
                <Text>{t("userShareCode")}</Text>
                <Anchor
                  component={Link}
                  to={
                    change.data.action === "recover"
                      ? "/account/recovery"
                      : "/invite"
                  }
                >
                  {t(
                    change.data.action === "recover"
                      ? "userRecover"
                      : "userAccept",
                  )}
                </Anchor>
                <Button variant="default" onClick={() => change.reset()}>
                  {t("userHideCode")}
                </Button>
              </Stack>
            </Paper>
          )}
          {change.isSuccess && !change.data.authorization && (
            <Text role="status">{t("userActionSaved")}</Text>
          )}
          {list.data.length === 0 && <Text>{t("userNone")}</Text>}
          {list.data.map((user) => (
            <Paper withBorder p="md" key={user.accountId}>
              <Stack gap="sm">
                <Title order={2} size="h4">
                  {user.displayName}
                </Title>
                <Text size="sm" style={{ overflowWrap: "anywhere" }}>
                  {t("userIdentityReference", { id: user.accountId })}
                </Text>
                <Text>
                  {t(
                    user.state === "active"
                      ? "userStateActive"
                      : user.state === "suspended"
                        ? "userStateSuspended"
                        : "userStatePending",
                  )}
                </Text>
                {user.enrollment && (
                  <Stack gap="xs">
                    <Text size="sm">
                      {t(
                        user.enrollment.purpose === "recover"
                          ? "userRecoveryRequest"
                          : "userInvitationRequest",
                      )}
                      {" · "}
                      {t(user.enrollment.ready ? "userReady" : "userWaiting")}
                    </Text>
                    <EnrollmentReference
                      reference={user.enrollment.requestId}
                    />
                    <Text size="sm">
                      {t("userExpires", {
                        time: new Intl.DateTimeFormat(i18n.language, {
                          dateStyle: "short",
                          timeStyle: "short",
                        }).format(new Date(user.enrollment.expiresAt)),
                      })}
                    </Text>
                  </Stack>
                )}
                <Group gap="sm">
                  {user.enrollment?.ready && (
                    <Button
                      disabled={change.isPending}
                      onClick={() => select({ action: "approve", user })}
                    >
                      {t("userApprove")}
                    </Button>
                  )}
                  {user.state === "pending" ? (
                    <Button
                      variant="default"
                      disabled={change.isPending}
                      onClick={() => select({ action: "invite", user })}
                    >
                      {t("userReissue")}
                    </Button>
                  ) : (
                    <>
                      <Button
                        variant="default"
                        disabled={change.isPending}
                        onClick={() => select({ action: "recover", user })}
                      >
                        {t("userStartRecovery")}
                      </Button>
                      {user.state === "active" ? (
                        <Button
                          variant="subtle"
                          color="red"
                          disabled={change.isPending}
                          onClick={() => select({ action: "suspend", user })}
                        >
                          {t("userSuspend")}
                        </Button>
                      ) : (
                        <Button
                          variant="default"
                          disabled={change.isPending || !user.hasPasskey}
                          onClick={() => select({ action: "reactivate", user })}
                        >
                          {t("userReactivate")}
                        </Button>
                      )}
                    </>
                  )}
                </Group>
                {user.state === "suspended" && !user.hasPasskey && (
                  <Text size="sm">{t("userRecoveryBeforeReactivation")}</Text>
                )}
              </Stack>
            </Paper>
          ))}
        </>
      )}
    </Stack>
  );
}
