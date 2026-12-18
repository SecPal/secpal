// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Anchor,
  Button,
  Group,
  Paper,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import type * as ApiModels from "./api.schema";
import { assertWithKey, createWithKey, write } from "./identity-client";
import {
  states,
  TenantFeedback,
  useTenantQuery,
  useTenantWrite,
  workApprovalAvailable,
} from "./tenant-client";
import {
  TenantAuthorityReview,
  TenantHardwareSet,
  TenantRecoveryAction,
} from "./tenant-authority";
import styles from "./tenants.module.css";

type Profile = ApiModels.TenantProfile;
type PersonalTenant = ApiModels.PersonalTenant;
type Hardware = ApiModels.TenantHardwareStatus;

const profileFields = [
  ["legalName", "tenantLegalName", 160, "organization"],
  ["legalForm", "tenantLegalForm", 80],
  ["tradingName", "tenantTradingName", 160],
  ["street", "tenantStreet", 160, "address-line1"],
  ["postalCode", "tenantPostalCode", 24, "postal-code"],
  ["city", "tenantCity", 120, "address-level2"],
  ["country", "tenantCountry", 2, "country"],
] as const;

export function TenantProfileFields({
  profile,
  readOnly,
}: {
  profile?: Profile;
  readOnly?: boolean;
}) {
  const { t } = useTranslation();
  if (readOnly) {
    return (
      <SimpleGrid cols={{ base: 1, xs: 2 }} component="dl">
        {profileFields.map(
          ([name, label]) =>
            profile?.[name] && (
              <div className={styles.item} key={name}>
                <Text component="dt" fw={600}>
                  {t(label)}
                </Text>
                <Text component="dd" m={0}>
                  {profile[name]}
                </Text>
              </div>
            ),
        )}
      </SimpleGrid>
    );
  }
  return (
    <SimpleGrid cols={{ base: 1, xs: 2 }}>
      {profileFields.map(([name, label, maxLength, autoComplete]) => (
        <TextInput
          key={name}
          name={name}
          label={t(label)}
          defaultValue={profile?.[name] ?? ""}
          maxLength={maxLength}
          autoComplete={autoComplete}
          required={name !== "tradingName"}
        />
      ))}
    </SimpleGrid>
  );
}

export function readTenantProfile(form: FormData) {
  return Object.fromEntries(
    profileFields.map(([field]) => [field, form.get(field)]),
  );
}

export function TenantEstablishment() {
  const { t } = useTranslation();
  const access = useTenantQuery<Hardware>(
    "/api/identity/tenant-establishment/hardware",
  );
  const provision = useMutation({
    mutationFn: async (value: unknown) => {
      const assertion = await assertWithKey(
        "tenant-establishment/options",
        value,
      );
      await write("tenant-establishment", { request: value, assertion });
    },
  });

  function submit(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget as HTMLFormElement);
    provision.mutate({
      profile: readTenantProfile(form),
      firstAdministrator: form.get("firstAdministrator"),
      administratorRole: form.get("administratorRole"),
    });
  }

  return (
    <Stack gap="lg">
      <Anchor component={Link} to="/administration">
        {t("administration")}
      </Anchor>
      <Title order={1}>{t("tenantEstablish")}</Title>
      <TenantFeedback error={access.error ?? provision.error} />
      {access.isPending && <Text role="status">{t("loading")}</Text>}
      {provision.isSuccess && <Text role="status">{t("tenantCreated")}</Text>}
      {access.isSuccess && !provision.isSuccess && (
        <Paper withBorder p={{ base: "md", sm: "xl" }}>
          <Stack component="form" onSubmit={submit}>
            <Text>{t("tenantEstablishHelp")}</Text>
            <TenantProfileFields />
            <TextInput
              name="firstAdministrator"
              label={t("tenantFirstAdmin")}
              required
              autoComplete="off"
              maxLength={36}
            />
            <TextInput
              name="administratorRole"
              label={t("tenantInitialRole")}
              required
              maxLength={80}
              defaultValue={t("tenantInitialRoleDefault")}
            />
            <Button
              type="submit"
              className={styles.item}
              loading={provision.isPending}
            >
              {t("tenantEstablish")}
            </Button>
          </Stack>
        </Paper>
      )}
      {access.isSuccess && (
        <>
          {workApprovalAvailable && (
            <Anchor component={Link} to="/work/endpoint-approval">
              {t("workApprovalTitle")}
            </Anchor>
          )}
          <TenantAuthorityReview recovery={false} />
          <TenantAuthorityReview recovery />
        </>
      )}
    </Stack>
  );
}

export function PersonalTenants() {
  const { t } = useTranslation();
  const path = "/api/identity/tenants";
  const list = useTenantQuery<PersonalTenant[]>(path, true, 15000);
  const select = useTenantWrite();
  return (
    <Stack gap="lg" className={styles.actions}>
      <Group className={styles.links}>
        <Anchor component={Link} to="/account">
          {t("userAccount")}
        </Anchor>
        <Anchor component={Link} to="/account/employment">
          {t("personnelMyEmployment")}
        </Anchor>
        <Anchor component={Link} to="/account/tenants/security">
          {t("tenantHardware")}
        </Anchor>
      </Group>
      <Title order={1}>{t("tenantPersonal")}</Title>
      <Text>{t("tenantPersonalHelp")}</Text>
      <TenantFeedback error={list.error ?? select.error} />
      {list.isPending && <Text role="status">{t("loading")}</Text>}
      {list.isSuccess && list.data.length === 0 && (
        <Text>{t("tenantNothing")}</Text>
      )}
      {list.isSuccess &&
        list.data.map((tenant) => (
          <Paper
            key={tenant.membershipId}
            withBorder
            p="md"
            className={styles.item}
          >
            <Stack gap="sm" align="flex-start">
              <Title order={2} size="h3">
                {tenant.legalName}
              </Title>
              <Text role={tenant.selected ? "status" : undefined}>
                {t(
                  tenant.selected
                    ? "tenantSelected"
                    : states[tenant.state as keyof typeof states],
                )}
              </Text>
              {tenant.state === "active" &&
                (tenant.selected ? (
                  <Button component={Link} to={`/work/${tenant.membershipId}`}>
                    {t("tenantOpenWork")}
                  </Button>
                ) : (
                  <Button
                    variant="light"
                    disabled={select.isPending}
                    onClick={() =>
                      select.mutate({
                        path: `${path}/select`,
                        value: { membershipId: tenant.membershipId },
                      })
                    }
                  >
                    {t("tenantSelect")}
                  </Button>
                ))}
              {tenant.operationsAuthorityAvailable && (
                <Text>{t("tenantBeforeField")}</Text>
              )}
              {tenant.personnelAuthorityAvailable && (
                <TenantRecoveryAction
                  membershipId={tenant.membershipId}
                  enablePersonnel
                />
              )}
              {tenant.operationsAuthorityAvailable && (
                <TenantRecoveryAction
                  membershipId={tenant.membershipId}
                  enableOperations
                />
              )}
              {tenant.fieldLocked && <Text>{t("tenantFieldLocked")}</Text>}
              {tenant.fieldAuthorityAvailable && !tenant.fieldLocked && (
                <TenantRecoveryAction
                  membershipId={tenant.membershipId}
                  field
                />
              )}
              {tenant.recoveryAvailable && (
                <TenantRecoveryAction membershipId={tenant.membershipId} />
              )}
            </Stack>
          </Paper>
        ))}
    </Stack>
  );
}

export function useTenantProof(success?: () => void) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const prefix = "tenants/hardware/proof";
      await write(`${prefix}/verify`, await assertWithKey(`${prefix}/options`));
    },
    onSettled: async () => {
      await client.invalidateQueries({ queryKey: ["tenant"] });
    },
    onSuccess: success,
  });
}

export function TenantHardware() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const status = useTenantQuery<Hardware>(
    "/api/identity/tenants/hardware",
    true,
    15000,
  );
  const proof = useTenantProof();
  const enrollment = useMutation({
    mutationFn: async () => {
      const prefix = "tenants/hardware/enroll";
      const assertion = await assertWithKey(`${prefix}/options`);
      const attestation = await createWithKey(`${prefix}/verify`, assertion);
      await write(`${prefix}/register`, attestation);
    },
    onSettled: async () => {
      await client.invalidateQueries({ queryKey: ["tenant"] });
    },
  });
  return (
    <Stack gap="lg" className={styles.actions}>
      <Anchor component={Link} to="/account/tenants">
        {t("tenantPersonal")}
      </Anchor>
      <Title order={1}>{t("tenantHardware")}</Title>
      <Text>{t("tenantHardwareHelp")}</Text>
      <TenantFeedback error={status.error ?? enrollment.error ?? proof.error} />
      {status.isPending && <Text role="status">{t("loading")}</Text>}
      {status.isSuccess && (
        <>
          <Text role="status">
            {t("tenantHardwareCount", { number: status.data.keys.length })}
          </Text>
          <Text>
            {t(
              status.data.assured
                ? "tenantApprovedHardwareSet"
                : "tenantUnapprovedHardwareSet",
            )}
          </Text>
          {status.data.verified && (
            <Text role="status">{t("tenantHardwareFresh")}</Text>
          )}
          <Group>
            <Button
              onClick={() => enrollment.mutate()}
              loading={enrollment.isPending}
              disabled={proof.isPending}
            >
              {t("tenantHardwareEnroll")}
            </Button>
            {status.data.assured && (
              <Button
                variant="light"
                onClick={() => proof.mutate()}
                loading={proof.isPending}
                disabled={enrollment.isPending}
              >
                {t("tenantHardwareProve")}
              </Button>
            )}
          </Group>
          {status.data.keys.length >= 2 && (
            <TenantHardwareSet
              keys={status.data.keys}
              disabled={proof.isPending || enrollment.isPending}
            />
          )}
        </>
      )}
    </Stack>
  );
}
