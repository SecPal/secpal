// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Anchor,
  Button,
  Checkbox,
  Fieldset,
  Group,
  List,
  Modal,
  NativeSelect,
  Paper,
  SimpleGrid,
  Stack,
  Tabs,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router";
import type * as ApiModels from "./api.schema";
import {
  readTenantProfile,
  TenantProfileFields,
  useTenantProof,
} from "./tenant-account";
import {
  permissions,
  states,
  tenantDate,
  TenantFeedback,
  useTenantQuery,
  useTenantWrite,
} from "./tenant-client";
import { useGuardSite } from "./guard-site";
import { DutyEntry } from "./duty";
import { dutyPermissions } from "./duty-translations";
import { GuardLogbook, saveBrowserProof } from "./guard-logbook";
import { EquipmentPanel, equipmentMask } from "./equipment";
import { GuardSettings } from "./guard-admin";
import { guardCan, guardDenied, guardHasAny, guardMask } from "./guard-client";
import { CompanyOrganization, PersonnelDirectory } from "./personnel";
import { Activities, Customers, Sites } from "./operations";
import styles from "./tenants.module.css";

function PermissionList({
  mask,
  duty = 0,
  qualificationUse = false,
}: {
  mask: number;
  duty?: number | string;
  qualificationUse?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <List>
      {permissions
        .filter(([value]) => Boolean(BigInt(value) & BigInt(mask)))
        .map(([value, name]) => (
          <List.Item key={value}>{t(name)}</List.Item>
        ))}
      {qualificationUse && <List.Item>{t("tenantQualificationUse")}</List.Item>}
      {dutyPermissions.map(
        (name, i) =>
          Boolean(Number(duty) & (1 << i)) && (
            <List.Item key={name}>{t(name)}</List.Item>
          ),
      )}
    </List>
  );
}

function ConfirmAction({
  label,
  detail,
  onConfirm,
  disabled,
}: {
  label: string;
  detail: string;
  onConfirm: () => void;
  disabled: boolean;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        color="red"
        variant="subtle"
        disabled={disabled}
        onClick={() => setOpen(true)}
      >
        {label}
      </Button>
      <Modal
        opened={open}
        onClose={() => setOpen(false)}
        title={label}
        centered
      >
        <Stack className={styles.actions}>
          <Text>{detail}</Text>
          <Group>
            <Button
              data-autofocus
              variant="default"
              onClick={() => setOpen(false)}
            >
              {t("tenantCancel")}
            </Button>
            <Button
              color="red"
              onClick={() => {
                setOpen(false);
                onConfirm();
              }}
            >
              {t("tenantConfirm")}
            </Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}

function Panel({
  permission,
  writable,
  path,
}: {
  permission: number;
  writable: boolean;
  path: string;
}) {
  const { t } = useTranslation();
  const profile = useTenantQuery<ApiModels.TenantProfile>(
    path,
    Boolean(permission & 1),
  );
  const save = useTenantWrite();
  const allowEdit = Boolean(permission & 2) && writable;
  return (
    <Stack gap="md">
      <Title order={2} size="h3">
        {t("tenantProfile")}
      </Title>
      <TenantFeedback
        error={profile.error ?? save.error}
        saved={save.isSuccess}
      />
      {profile.isFetching && !profile.data && (
        <Text role="status">{t("loading")}</Text>
      )}
      {allowEdit && (!(permission & 1) || profile.isSuccess) ? (
        <Stack
          component="form"
          key={JSON.stringify(profile.data)}
          onSubmit={(event: FormEvent<HTMLElement>) => {
            event.preventDefault();
            save.mutate({
              path,
              value: readTenantProfile(
                new FormData(event.currentTarget as HTMLFormElement),
              ),
            });
          }}
        >
          <TenantProfileFields profile={profile.data} />
          <Button type="submit" w="fit-content" loading={save.isPending}>
            {t("tenantSave")}
          </Button>
        </Stack>
      ) : (
        profile.isSuccess && (
          <TenantProfileFields profile={profile.data} readOnly />
        )
      )}
    </Stack>
  );
}

function Memberships({ path, mine }: { path: string; mine: string }) {
  const { t } = useTranslation();
  const members = useTenantQuery<ApiModels.TenantMembership[]>(path);
  const change = useTenantWrite();
  function add(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    change.mutate(
      { path, value: { accountId: new FormData(form).get("accountId") } },
      {
        onSuccess: () => form.reset(),
      },
    );
  }
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("tenantMemberships")}
      </Title>
      <TenantFeedback
        error={members.error ?? change.error}
        saved={change.isSuccess}
      />
      {members.isPending && <Text role="status">{t("loading")}</Text>}
      {members.isSuccess && (
        <>
          <Paper withBorder p="md">
            <Stack component="form" onSubmit={add}>
              <Text>{t("tenantMemberHelp")}</Text>
              <TextInput
                name="accountId"
                label={t("tenantAccountRef")}
                maxLength={36}
                required
                autoComplete="off"
              />
              <Button type="submit" w="fit-content" loading={change.isPending}>
                {t("tenantAddMember")}
              </Button>
            </Stack>
          </Paper>
          {members.data.length === 0 && <Text>{t("tenantEmptyMembers")}</Text>}
          {members.data.map((member) => {
            const update = (state: string) =>
              change.mutate({ path: `${path}/${member.id}`, value: { state } });
            return (
              <Paper withBorder p="md" key={member.id}>
                <Stack gap="xs">
                  <Title order={3} size="h4">
                    {member.displayName}
                  </Title>
                  <Text size="sm">
                    {t("userIdentityReference", { id: member.accountId })}
                  </Text>
                  <Text size="sm">
                    {t("personnelMembershipReference")} · {member.id}
                  </Text>
                  <Text>{t(states[member.state as keyof typeof states])}</Text>
                  {member.state !== "revoked" && member.id !== mine && (
                    <Group>
                      {member.state === "active" ? (
                        <ConfirmAction
                          label={t("tenantSuspend")}
                          detail={t("tenantConfirmMembership")}
                          disabled={change.isPending}
                          onConfirm={() => update("suspended")}
                        />
                      ) : (
                        <Button
                          variant="light"
                          disabled={change.isPending}
                          onClick={() => update("active")}
                        >
                          {t("tenantReactivate")}
                        </Button>
                      )}
                      <ConfirmAction
                        label={t("tenantRevoke")}
                        detail={t("tenantConfirmMembership")}
                        disabled={change.isPending}
                        onConfirm={() => update("revoked")}
                      />
                    </Group>
                  )}
                </Stack>
              </Paper>
            );
          })}
        </>
      )}
    </Stack>
  );
}

function Roles({ path }: { path: string }) {
  const { t } = useTranslation();
  const roles = useTenantQuery<ApiModels.TenantRole[]>(path);
  const change = useTenantWrite();
  function define(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const values = new FormData(form);
    const mask = values
      .getAll("permission")
      .reduce((result, value) => result + Number(value), 0);
    change.mutate(
      {
        path,
        value: {
          name: values.get("name"),
          permissions: mask,
          qualificationUse: values.has("qualificationUse"),
          dutyPermissions: values
            .getAll("duty")
            .reduce((n, v) => n + Number(v), 0),
        },
      },
      { onSuccess: () => form.reset() },
    );
  }
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("tenantRoles")}
      </Title>
      <TenantFeedback
        error={roles.error ?? change.error}
        saved={change.isSuccess}
      />
      {roles.isPending && <Text role="status">{t("loading")}</Text>}
      {roles.isSuccess && (
        <>
          <Paper withBorder p="md">
            <Stack component="form" onSubmit={define}>
              <Text>{t("tenantRoleHelp")}</Text>
              <TextInput
                label={t("tenantRoleName")}
                name="name"
                required
                maxLength={80}
              />
              <Fieldset legend={t("tenantRolePermissions")}>
                <Stack gap="xs">
                  {permissions.map(([value, label]) => (
                    <Checkbox
                      name="permission"
                      value={value}
                      label={t(label)}
                      key={value}
                    />
                  ))}
                </Stack>
                <Checkbox
                  name="qualificationUse"
                  label={t("tenantQualificationUse")}
                />
                {dutyPermissions.map((name, i) => (
                  <Checkbox
                    name="duty"
                    key={name}
                    value={1 << i}
                    label={t(name)}
                  />
                ))}
              </Fieldset>
              <Button type="submit" w="fit-content" loading={change.isPending}>
                {t("tenantDefineRole")}
              </Button>
            </Stack>
          </Paper>
          {roles.data.length === 0 && <Text>{t("tenantEmptyRoles")}</Text>}
          {roles.data.map((role) => (
            <Paper withBorder p="md" key={role.id}>
              <Stack>
                <Title order={3} size="h4">
                  {role.name}
                </Title>
                <PermissionList
                  mask={Number(role.permissions)}
                  duty={role.dutyPermissions}
                  qualificationUse={role.qualificationUse}
                />
                <Group
                  component="form"
                  align="flex-end"
                  key={role.name}
                  onSubmit={(event: FormEvent<HTMLElement>) => {
                    event.preventDefault();
                    change.mutate({
                      path: `${path}/${role.id}`,
                      value: {
                        name: new FormData(
                          event.currentTarget as HTMLFormElement,
                        ).get("name"),
                      },
                    });
                  }}
                >
                  <TextInput
                    label={t("tenantRoleName")}
                    name="name"
                    required
                    defaultValue={role.name}
                    maxLength={80}
                  />
                  <Button
                    type="submit"
                    variant="light"
                    disabled={change.isPending}
                  >
                    {t("tenantRenameRole")}
                  </Button>
                </Group>
              </Stack>
            </Paper>
          ))}
        </>
      )}
    </Stack>
  );
}

function Assignments({
  path,
  mine,
  canBindEmployment,
}: {
  path: string;
  mine: string;
  canBindEmployment: boolean;
}) {
  const { t, i18n } = useTranslation();
  const directory = useTenantQuery<ApiModels.TenantAssignmentDirectory>(
    path,
    true,
    20000,
  );
  const change = useTenantWrite();
  const [target, setTarget] = useState("");
  const [role, setRole] = useState("");
  const selected = directory.data?.roles.find((option) => option.id === role);
  const roleMask =
    BigInt(selected?.permissions ?? 0) |
    (BigInt(selected?.dutyPermissions ?? 0) << 53n);
  const sitePermissions =
    BigInt(262144 | 524288 | 8388608) |
    guardMask |
    equipmentMask |
    (((1n << BigInt(dutyPermissions.length)) - 1n) << 53n);
  const scopedPermissions =
    BigInt(32 | 64 | 128 | 256 | 512 | 1024 | 2048 | 4096 | 32768) |
    sitePermissions;
  const hasRights = Boolean(roleMask || selected?.qualificationUse);
  const scopeOptions = Boolean(hasRights && !(roleMask & ~scopedPermissions));
  const siteOptions = Boolean(
    roleMask && !selected?.qualificationUse && !(roleMask & ~sitePermissions),
  );
  const periodOptions = Boolean(
    canBindEmployment &&
    target &&
    hasRights &&
    !(roleMask & ~(scopedPermissions | 1n)),
  );
  const employment = useTenantQuery<ApiModels.AssignmentEmploymentOption[]>(
    `${path}/employment/${encodeURIComponent(target)}`,
    periodOptions,
  );
  function assign(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const fields = new FormData(form);
    const date = (key: string) => {
      const value = fields.get(key);
      return value ? new Date(`${String(value)}Z`).toISOString() : null;
    };
    const [scopeType, scopeId] = String(fields.get("scope") ?? "").split(":");
    change.mutate(
      {
        path,
        value: {
          membershipId: fields.get("membershipId"),
          roleId: fields.get("roleId"),
          validFrom: date("validFrom"),
          validUntil: date("validUntil"),
          establishmentId: scopeType === "establishment" ? scopeId : null,
          siteId: scopeType === "site" ? scopeId : null,
          employmentPeriodId: fields.get("employmentPeriodId") || null,
        },
      },
      {
        onSuccess: () => {
          form.reset();
          setTarget("");
          setRole("");
        },
      },
    );
  }
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("tenantAssignments")}
      </Title>
      <TenantFeedback
        error={directory.error ?? change.error}
        saved={change.isSuccess}
      />
      {directory.isPending && <Text role="status">{t("loading")}</Text>}
      {directory.isSuccess && (
        <>
          <Paper withBorder p="md">
            <Stack component="form" onSubmit={assign}>
              <SimpleGrid cols={{ base: 1, xs: 2 }}>
                <NativeSelect
                  label={t("tenantAssignmentMember")}
                  name="membershipId"
                  value={target}
                  onChange={(event) => setTarget(event.currentTarget.value)}
                  required
                  data={[
                    { value: "", label: t("tenantChoose") },
                    ...directory.data.memberships
                      .filter(({ id }) => id !== mine)
                      .map(({ id, displayName, accountId }) => ({
                        value: id,
                        label: `${displayName} (${accountId})`,
                      })),
                  ]}
                />
                <NativeSelect
                  label={t("tenantAssignmentRole")}
                  name="roleId"
                  value={role}
                  onChange={(event) => setRole(event.currentTarget.value)}
                  required
                  data={[
                    { value: "", label: t("tenantChoose") },
                    ...directory.data.roles.map(({ id, name }) => ({
                      value: id,
                      label: name,
                    })),
                  ]}
                />
                <TextInput
                  type="datetime-local"
                  name="validFrom"
                  label={t("tenantStart")}
                />
                <TextInput
                  type="datetime-local"
                  name="validUntil"
                  label={t("tenantEnd")}
                />
              </SimpleGrid>
              <Text size="sm">{t("tenantIntervalHelp")}</Text>
              {scopeOptions && (
                <NativeSelect
                  key={role}
                  name="scope"
                  label={t("tenantScope")}
                  data={[
                    { value: "", label: t("tenantWide") },
                    ...directory.data.establishments.map((unit) => ({
                      value: `establishment:${unit.id}`,
                      label: `${t("personnelUnit")} · ${unit.name}`,
                    })),
                    ...(siteOptions
                      ? directory.data.sites
                          .filter((site) => site.active)
                          .map((site) => ({
                            value: `site:${site.id}`,
                            label: `${t("operationsSite")} · ${site.reference} · ${site.name}`,
                          }))
                      : []),
                  ]}
                />
              )}
              {periodOptions &&
                employment.isSuccess &&
                employment.data.length > 0 && (
                  <NativeSelect
                    key={target}
                    name="employmentPeriodId"
                    label={t("personnelEmploymentDependency")}
                    data={[
                      { value: "", label: t("personnelNonEmployment") },
                      ...employment.data.map((period) => ({
                        value: period.id,
                        label: `${period.personnelReference} · ${period.startsOn} – ${period.endsBefore ?? t("personnelOpenEnded")}`,
                      })),
                    ]}
                  />
                )}
              {periodOptions && <TenantFeedback error={employment.error} />}
              <Button type="submit" w="fit-content" loading={change.isPending}>
                {t("tenantAssign")}
              </Button>
            </Stack>
          </Paper>
          {directory.data.assignments.length === 0 && (
            <Text>{t("tenantEmptyAssignments")}</Text>
          )}
          {directory.data.assignments.map((grant) => (
            <Paper key={grant.id} withBorder p="md">
              <Stack gap="xs" align="flex-start">
                <Title order={3} size="h4">
                  {grant.membershipName}
                </Title>
                <Text>
                  {grant.roleName} ·{" "}
                  {grant.siteId
                    ? directory.data.sites.find(
                        (site) => site.id === grant.siteId,
                      )?.name
                    : grant.establishmentId
                      ? directory.data.establishments.find(
                          (unit) => unit.id === grant.establishmentId,
                        )?.name
                      : t("tenantWide")}{" "}
                  · {t(states[grant.status as keyof typeof states])}
                  {grant.employmentPeriodId &&
                    ` · ${t("personnelAssignmentEmployment")}`}
                </Text>
                <Text size="sm">
                  {t("tenantStartLabel", {
                    time: tenantDate(grant.validFrom, i18n.language, "UTC"),
                  })}
                </Text>
                <Text size="sm">
                  {grant.validUntil
                    ? t("tenantEndLabel", {
                        time: tenantDate(
                          grant.validUntil,
                          i18n.language,
                          "UTC",
                        ),
                      })
                    : t("tenantNoExpiry")}
                </Text>
                {grant.membershipId !== mine &&
                  ["active", "future", "inactive", "employment"].includes(
                    grant.status,
                  ) && (
                    <ConfirmAction
                      label={t("tenantRevokeAssignment")}
                      detail={t("tenantConfirmAssignment")}
                      disabled={change.isPending}
                      onConfirm={() =>
                        change.mutate({ path: `${path}/${grant.id}/revoke` })
                      }
                    />
                  )}
              </Stack>
            </Paper>
          ))}
        </>
      )}
    </Stack>
  );
}

function TenantGuardLog({
  path,
  mask,
  hardware,
  available,
  duty = false,
  equipment = false,
}: {
  path: string;
  mask: number;
  hardware: boolean;
  available: boolean;
  duty?: boolean;
  equipment?: boolean;
}) {
  const { t } = useTranslation();
  const query = useQueryClient();
  const proof = useTenantProof(() => {
    void query.invalidateQueries({ queryKey: ["guard"] });
  });
  const control = (
    <Stack align="flex-start" gap="xs">
      <Button
        size="xs"
        onClick={() => proof.mutate()}
        loading={proof.isPending}
      >
        {t("tenantHardwareProve")}
      </Button>
      <TenantFeedback error={proof.error} />
    </Stack>
  );
  const { site, sites, request, picker } = useGuardSite(path, available);
  return (
    <Stack>
      {picker}
      {duty ? (
        site &&
        available &&
        !sites.isError && (
          <DutyEntry
            proofControl={control}
            key={site}
            scope={path + "/" + site}
            request={request}
            available={available}
          />
        )
      ) : equipment ? (
        site &&
        available &&
        !sites.isError && (
          <EquipmentPanel
            key={site}
            scope={path + "/" + site}
            control={control}
            request={request}
          />
        )
      ) : site && !guardDenied(sites.error) ? (
        <GuardLogbook
          key={site}
          scope={`${path}/${site}`}
          request={request}
          hardwareControl={control}
          authorityAvailable={available && !sites.isError}
          exportProof={async (entryId, version, current) => {
            const pack = await request<ApiModels.GuardProof>("proof", {
              entryId,
              version,
            });
            if (current()) {
              await saveBrowserProof(pack);
              return pack.externalAnchor ? "external" : "local";
            }
          }}
        />
      ) : (
        available &&
        !sites.isError &&
        (guardCan(mask, 34) || guardCan(mask, 37)) && (
          <GuardSettings
            company
            companyMask={mask}
            companyHardware={hardware}
            hardwareControl={control}
            scope={path}
            request={request}
          />
        )
      )}
    </Stack>
  );
}

export function TenantWorkArea() {
  const { t, i18n } = useTranslation();
  const { membershipId } = useParams();
  const id = membershipId ?? "";
  const path = `/api/work/tenants/${encodeURIComponent(id)}`;
  const access = useTenantQuery<ApiModels.EffectiveTenantPermission>(
    `${path}/effective`,
    Boolean(id),
    15000,
  );
  const personal = useTenantQuery<ApiModels.PersonalTenant[]>(
    "/api/identity/tenants",
    access.isSuccess,
  );
  const proof = useTenantProof();
  const [tab, setTab] = useState<string | null>("effective");
  const effective = access.isSuccess ? access.data : undefined;
  const mask = Number(effective?.permissions ?? 0);
  const scopes = effective?.establishments ?? [];
  const siteScopes = effective?.sites ?? [];
  const combined = [...scopes, ...siteScopes].reduce(
    (value, scope) => value | Number(scope.permissions),
    mask,
  );
  const equipmentAccess =
    !!effective &&
    [effective, ...scopes, ...siteScopes].some((scope) =>
      guardCan(scope.permissions, 41),
    );
  const companyRights = Boolean(
    mask || Number(effective?.dutyPermissions) || effective?.qualificationUse,
  );
  const personnelAccess = {
    equipment: equipmentAccess && Boolean(combined & 262144),
    tenant: mask,
    organization: combined,
    hardware: Boolean(effective?.hardwareVerified),
  };
  const panels: { key: string; label: string; content: ReactNode }[] = [
    {
      key: "effective",
      label: "tenantEffective",
      content: (
        <Stack>
          <Title order={2} size="h3">
            {t("tenantEffective")}
          </Title>
          {!companyRights && !scopes.length && !siteScopes.length ? (
            <Text>{t("tenantNoPermissions")}</Text>
          ) : (
            <>
              {companyRights && (
                <>
                  <Title order={3} size="h4">
                    {t("tenantWide")}
                  </Title>
                  <PermissionList
                    mask={mask}
                    duty={effective?.dutyPermissions}
                    qualificationUse={effective?.qualificationUse}
                  />
                </>
              )}
              {[...scopes, ...siteScopes].map((scope) => (
                <Stack key={scope.id} gap="xs">
                  <Title order={3} size="h4">
                    {scope.name}
                  </Title>
                  <PermissionList
                    mask={Number(scope.permissions)}
                    duty={scope.dutyPermissions}
                    qualificationUse={scope.qualificationUse}
                  />
                </Stack>
              ))}
            </>
          )}
          {effective?.nextChange && (
            <Text>
              {t("tenantNextChange", {
                time: tenantDate(effective.nextChange, i18n.language, "UTC"),
              })}
            </Text>
          )}
        </Stack>
      ),
    },
  ];
  if (mask & 3)
    panels.push({
      key: "profile",
      label: "tenantProfile",
      content: (
        <Panel
          path={`${path}/profile`}
          permission={mask}
          writable={Boolean(effective?.hardwareVerified)}
        />
      ),
    });
  if (combined & (32 | 64 | 16384))
    panels.push({
      key: "organization",
      label: "personnelOrganization",
      content: (
        <CompanyOrganization
          path={path}
          access={personnelAccess}
          scopes={scopes}
        />
      ),
    });
  if (combined & 128)
    panels.push({
      key: "personnel",
      label: "personnelDirectory",
      content: <PersonnelDirectory path={path} access={personnelAccess} />,
    });
  if (mask & 65536)
    panels.push({
      key: "customers",
      label: "operationsCustomers",
      content: <Customers path={path} access={personnelAccess} />,
    });
  if (combined & 262144)
    panels.push({
      key: "sites",
      label: "operationsSites",
      content: <Sites path={path} access={personnelAccess} />,
    });
  const guardAccess = guardDenied(access.error) ? undefined : access.data;
  if (
    guardAccess &&
    [guardAccess, ...guardAccess.establishments, ...guardAccess.sites].some(
      (a) => Number(a.dutyPermissions) & 1,
    )
  ) {
    panels.splice(1, 0, {
      key: "duty",
      label: "dutyStart",
      content: (
        <TenantGuardLog
          key={id}
          path={path}
          mask={mask}
          hardware={guardAccess.hardwareVerified}
          available={access.isSuccess}
          duty
        />
      ),
    });
  }
  if (
    guardAccess &&
    (guardHasAny(guardAccess.permissions) ||
      [...guardAccess.establishments, ...guardAccess.sites].some((scope) =>
        guardHasAny(scope.permissions),
      ))
  ) {
    panels.push({
      key: "guard",
      label: "guardLog",
      content: (
        <TenantGuardLog
          key={id}
          path={path}
          mask={Number(guardAccess.permissions)}
          hardware={guardAccess.hardwareVerified}
          available={access.isSuccess}
        />
      ),
    });
  }
  if (
    guardAccess &&
    [guardAccess, ...guardAccess.establishments, ...guardAccess.sites].some(
      (a) => guardCan(a.permissions, 41),
    )
  ) {
    panels.push({
      key: "equipment",
      label: "equipmentTitle",
      content: (
        <TenantGuardLog
          key={id}
          path={path}
          mask={Number(guardAccess.permissions)}
          hardware={guardAccess.hardwareVerified}
          available={access.isSuccess}
          equipment
        />
      ),
    });
  }
  if (mask & 1048576)
    panels.push({
      key: "activities",
      label: "operationsActivities",
      content: <Activities path={path} access={personnelAccess} />,
    });
  if (effective?.hardwareVerified) {
    if (mask & 4)
      panels.push({
        key: "memberships",
        label: "tenantMemberships",
        content: <Memberships path={`${path}/memberships`} mine={id} />,
      });
    if (mask & 8)
      panels.push({
        key: "roles",
        label: "tenantRoles",
        content: <Roles path={`${path}/roles`} />,
      });
    if (mask & 16)
      panels.push({
        key: "assignments",
        label: "tenantAssignments",
        content: (
          <Assignments
            path={`${path}/assignments`}
            mine={id}
            canBindEmployment={Boolean(mask & 8192) && Boolean(mask & 512)}
          />
        ),
      });
  }
  const selectedTab = panels.some(({ key }) => key === tab) ? tab : "effective";
  // The verification control unlocks administration panels. Operational
  // workflows present their own notices only at protected actions.
  const protectedActions: Record<string, number> = {
    effective:
      30 |
      64 |
      256 |
      1024 |
      4096 |
      8192 |
      16384 |
      32768 |
      131072 |
      524288 |
      2097152 |
      4194304 |
      8388608,
    profile: 2,
    organization: 64 | 16384,
    personnel: 256 | 1024 | 4096 | 8192 | 16384 | 32768,
    customers: 131072,
    sites: 524288 | 4194304 | 8388608,
    activities: 2097152,
  };
  const name = personal.isSuccess
    ? personal.data.find((entry) => entry.membershipId === id && entry.selected)
        ?.legalName
    : undefined;
  return (
    <Stack gap="lg" className={styles.actions} key={id}>
      <Anchor component={Link} to="/account/tenants">
        {t("tenantSwitch")}
      </Anchor>
      <Title order={1}>{t("tenantWork")}</Title>
      {name && (
        <Text size="lg" fw={600}>
          {name}
        </Text>
      )}
      <TenantFeedback error={access.error ?? proof.error} />
      {access.isPending && <Text role="status">{t("loading")}</Text>}
      {(effective || (tab === "guard" && guardAccess)) && (
        <>
          {Boolean(
            combined & (protectedActions[selectedTab ?? "effective"] ?? 0),
          ) &&
            !effective?.hardwareVerified && (
              <Paper withBorder p="md">
                <Stack align="flex-start">
                  <Text>{t("tenantHardwareRequired")}</Text>
                  <Group>
                    <Button
                      variant="light"
                      onClick={() => proof.mutate()}
                      loading={proof.isPending}
                    >
                      {t("tenantHardwareProve")}
                    </Button>
                    <Anchor component={Link} to="/account/tenants/security">
                      {t("tenantHardware")}
                    </Anchor>
                  </Group>
                </Stack>
              </Paper>
            )}
          <Tabs value={selectedTab} onChange={setTab} keepMounted={false}>
            <Tabs.List className={styles.tabs}>
              {panels.map(({ key, label }) => (
                <Tabs.Tab key={key} value={key}>
                  {t(label)}
                </Tabs.Tab>
              ))}
            </Tabs.List>
            {panels.map(({ key, content }) => (
              <Tabs.Panel key={key} value={key} pt="lg">
                {content}
              </Tabs.Panel>
            ))}
          </Tabs>
        </>
      )}
    </Stack>
  );
}
