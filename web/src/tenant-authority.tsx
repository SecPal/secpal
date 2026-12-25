// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Button,
  Checkbox,
  NativeSelect,
  Paper,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import type * as ApiModels from "./api.schema";
import { assertWithKey, write } from "./identity-client";
import { tenantDate, TenantFeedback } from "./tenant-client";
import {
  PermissionFields,
  PermissionList,
  readPermissions,
} from "./tenant-permissions";
import styles from "./tenants.module.css";

type Approval = ApiModels.TenantAuthorityApproval;
type SetRequest = ApiModels.TenantHardwareSetRequest;
type RecoveryRequest = ApiModels.TenantRecoveryRequest;

async function approve(path: string, request: Approval) {
  const assertion = await assertWithKey(`${path}/options`, request);
  return write(`${path}/verify`, { request, assertion });
}

function Evidence({ result }: { result: SetRequest | RecoveryRequest }) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs" className={styles.item} role="status">
      <Text>{t("tenantRequestReference", { id: result.requestId })}</Text>
      <Text>{t("userIdentityReference", { id: result.identityId })}</Text>
      {"firstReference" in result && (
        <>
          <Text>
            {t("tenantFirstHardware")} · {result.firstReference}
          </Text>
          <Text>
            {t("tenantSecondHardware")} · {result.secondReference}
          </Text>
        </>
      )}
      {"tenantId" in result && (
        <>
          <Text>{t("tenantRecoveryReference", { id: result.tenantId })}</Text>
          <Text>{t("tenantRecoveryRole", { role: result.roleName })}</Text>
          <Text size="sm">{t("personnelAuthorityPermissions")}</Text>
          <PermissionList
            mask={Number(result.permissions)}
            duty={result.dutyPermissions}
          />
        </>
      )}
      <Text>{t("tenantApprovalFingerprint")}</Text>
      <Text component="code">{result.fingerprint}</Text>
    </Stack>
  );
}

function fieldSelection(form: FormData) {
  const { permissions, dutyPermissions } = readPermissions(form);
  return { fieldPermissions: permissions, dutyPermissions };
}

export function TenantAuthorityReview({ recovery }: { recovery: boolean }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const command = useMutation({
    mutationFn: (request: Approval) =>
      approve(
        `tenant-establishment/approval/${recovery ? "recovery" : "hardware"}`,
        request,
      ),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["tenant"] });
    },
  });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const element = event.currentTarget;
    const form = new FormData(element);
    command.mutate(
      {
        requestId: String(form.get("requestId")),
        fingerprint: String(form.get("fingerprint")),
        confirmed: form.has("confirmed"),
        ...(recovery && fieldSelection(form)),
      },
      { onSuccess: () => element.reset() },
    );
  }
  return (
    <Paper withBorder p={{ base: "md", sm: "xl" }} className={styles.actions}>
      <form onSubmit={submit}>
        <Stack>
          <Title order={2} size="h3">
            {t(recovery ? "tenantApproveRecovery" : "tenantApproveHardware")}
          </Title>
          {recovery && <Text>{t("personnelApproveAuthorityHelp")}</Text>}
          <Text>
            {t(
              recovery
                ? "tenantApproveRecoveryHelp"
                : "tenantApproveHardwareHelp",
            )}
          </Text>
          <TextInput
            name="requestId"
            label={t("tenantApprovalRequest")}
            required
            maxLength={36}
            autoComplete="off"
          />
          <TextInput
            name="fingerprint"
            label={t("tenantApprovalFingerprint")}
            required
            minLength={64}
            maxLength={64}
            autoComplete="off"
          />
          {recovery && (
            <details>
              <summary>{t("tenantFieldReview")}</summary>
              <Stack>
                <Text>{t("tenantFieldScope")}</Text>
                <PermissionFields field />
              </Stack>
            </details>
          )}
          <Checkbox
            name="confirmed"
            label={t(
              recovery
                ? "tenantApproveRecoveryConfirm"
                : "tenantApproveHardwareConfirm",
            )}
            required
          />
          <Button type="submit" w="fit-content" loading={command.isPending}>
            {t("tenantConfirm")}
          </Button>
          <TenantFeedback error={command.error} saved={command.isSuccess} />
        </Stack>
      </form>
    </Paper>
  );
}

export function TenantHardwareSet({
  keys,
  disabled,
}: {
  keys: ApiModels.TenantHardwareKey[];
  disabled: boolean;
}) {
  const { t, i18n } = useTranslation();
  const client = useQueryClient();
  const [retained, setRetained] = useState(false);
  const staged = useMutation({
    mutationFn: async (request: ApiModels.TenantHardwareSetSelection) =>
      (await (
        await write("tenants/hardware/set", request)
      ).json()) as SetRequest,
    onSuccess: () => setRetained(false),
  });
  const change = useMutation({
    mutationFn: ({ request, retain }: { request: Approval; retain: boolean }) =>
      approve(
        retain ? "tenants/hardware/replace/retain" : "tenants/hardware/replace",
        request,
      ),
    onSuccess: async (_, action) => {
      if (action.retain) setRetained(true);
      else {
        staged.reset();
        setRetained(false);
        await client.invalidateQueries({ queryKey: ["tenant"] });
      }
    },
  });
  const options = [
    { value: "", label: t("tenantChoose") },
    ...keys.map((key) => ({
      value: key.reference,
      label: `${key.label ?? tenantDate(key.registeredAt, i18n.language)} · ${t(key.approved ? "tenantHardwareApproved" : "tenantHardwareCandidate")} · ${key.reference}`,
    })),
  ];
  function stage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    change.reset();
    staged.mutate({
      first: String(form.get("first")),
      second: String(form.get("second")),
      independenceConfirmed: form.has("confirmed"),
    });
  }
  const result = staged.data;
  return (
    <Paper withBorder p="md" className={styles.actions}>
      <Stack>
        <Title order={2} size="h3">
          {t("tenantPrepareSet")}
        </Title>
        <Text>{t("tenantPrepareSetHelp")}</Text>
        <form onSubmit={stage}>
          <Stack>
            <NativeSelect
              name="first"
              label={t("tenantFirstHardware")}
              data={options}
              required
            />
            <NativeSelect
              name="second"
              label={t("tenantSecondHardware")}
              data={options}
              required
            />
            <Checkbox
              name="confirmed"
              label={t("tenantIndependenceConfirm")}
              required
            />
            <Button
              type="submit"
              w="fit-content"
              loading={staged.isPending}
              disabled={disabled || change.isPending}
            >
              {t("tenantPrepareSet")}
            </Button>
          </Stack>
        </form>
        <TenantFeedback
          error={staged.error ?? change.error}
          saved={change.isSuccess && !retained}
        />
        {result && (
          <>
            <Evidence result={result} />
            <Text>
              {t(
                result.purpose === "replacement"
                  ? "tenantReplacementHelp"
                  : result.purpose === "recovery"
                    ? "tenantHardwareRecoveryHelp"
                    : "tenantInitialHardwareHelp",
              )}
            </Text>
            {result.purpose === "replacement" && (
              <Button
                w="fit-content"
                loading={change.isPending}
                disabled={disabled}
                onClick={() =>
                  change.mutate({
                    retain: !retained,
                    request: {
                      requestId: result.requestId,
                      fingerprint: result.fingerprint,
                      confirmed: true,
                    },
                  })
                }
              >
                {t(
                  retained
                    ? "tenantVerifyRetiringKey"
                    : "tenantVerifyRetainedKey",
                )}
              </Button>
            )}
          </>
        )}
      </Stack>
    </Paper>
  );
}

export function TenantRecoveryAction({
  membershipId,
  enablePersonnel = false,
  enableOperations = false,
  field = false,
}: {
  membershipId: string;
  enablePersonnel?: boolean;
  enableOperations?: boolean;
  field?: boolean;
}) {
  const { t } = useTranslation();
  const [empty, setEmpty] = useState(false);
  const request = useMutation({
    mutationFn: async (target: ApiModels.TenantRecoveryTarget) => {
      const assertion = await assertWithKey("tenants/recovery/options", target);
      return (await (
        await write("tenants/recovery/request", { request: target, assertion })
      ).json()) as RecoveryRequest;
    },
  });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const selection = fieldSelection(new FormData(event.currentTarget));
    if (field && !selection.fieldPermissions && !selection.dutyPermissions) {
      setEmpty(true);
      return;
    }
    setEmpty(false);
    request.mutate({
      membershipId,
      enablePersonnel,
      enableOperations,
      ...selection,
    });
  }
  const action = (
    <form onSubmit={submit}>
      <Stack align="flex-start">
        {field && (
          <>
            <Text>{t("tenantFieldScope")}</Text>
            <PermissionFields field />
            {empty && <Text role="alert">{t("tenantFieldEmpty")}</Text>}
          </>
        )}
        <Button type="submit" variant="light" loading={request.isPending}>
          {t(
            field
              ? "tenantFieldRequest"
              : enableOperations
                ? "operationsAuthorityRequest"
                : enablePersonnel
                  ? "personnelAuthorityRequest"
                  : "tenantRequestRecovery",
          )}
        </Button>
        <TenantFeedback error={request.error} />
        {request.data && (
          <>
            <Text>
              {t(
                field
                  ? "tenantFieldNext"
                  : enableOperations
                    ? "operationsAuthorityHelp"
                    : enablePersonnel
                      ? "personnelAuthorityRequestHelp"
                      : "tenantRequestRecoveryHelp",
              )}
            </Text>
            <Evidence result={request.data} />
          </>
        )}
      </Stack>
    </form>
  );
  return field ? (
    <details>
      <summary>{t("tenantFieldRequest")}</summary>
      {action}
    </details>
  ) : (
    action
  );
}
