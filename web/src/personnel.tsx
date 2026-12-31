// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Anchor,
  Badge,
  Button,
  Checkbox,
  Group,
  NativeSelect,
  Paper,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { useTranslation } from "react-i18next";
import type * as ApiModels from "./api.schema";
import {
  tenantDate,
  TenantFeedback,
  useTenantQuery,
  useTenantWrite,
} from "./tenant-client";
import { PersonalEquipment } from "./equipment-personal";
import { IdentityError } from "./identity-client";
import { PersonalDocuments } from "./personal-documents";
import { HomeSite } from "./operations";
import styles from "./tenants.module.css";

type Unit = ApiModels.EstablishmentSummary;
type Employee = ApiModels.EmployeeInput;
type Employment = ApiModels.EmploymentSummary;
type Terms = ApiModels.EmploymentTermsVersion;
type Qualifications = ApiModels.QualificationSummary;
export type PersonnelAccess = {
  equipment?: boolean;
  tenant: number;
  organization: number;
  hardware: boolean;
};

const field = (form: FormData, key: string) =>
  String(form.get(key) ?? "").trim();
const optional = (form: FormData, key: string) => field(form, key) || null;

function usePersonnelDate() {
  const { i18n } = useTranslation();
  return (value: string) =>
    new Intl.DateTimeFormat(i18n.language, {
      dateStyle: "medium",
      timeZone: "UTC",
    }).format(new Date(`${value}T00:00:00Z`));
}

function PersonnelForm({
  path,
  title,
  action,
  values,
  children,
  reviewVersion,
}: {
  path: string;
  title: string;
  action: string;
  values: (form: FormData) => unknown;
  children: ReactNode;
  reviewVersion?: string;
}) {
  const { t } = useTranslation();
  const write = useTenantWrite();
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    write.mutate({ path, value: values(new FormData(event.currentTarget)) });
  }
  return (
    <Paper withBorder p={{ base: "sm", sm: "md" }}>
      <form
        key={reviewVersion}
        onSubmit={submit}
        className={styles.personnelForm}
      >
        <Stack>
          <Title order={3} size="h4">
            {title}
          </Title>
          {children}
          <TenantFeedback
            error={write.error}
            saved={write.isSuccess}
            reviewEvidence={Boolean(reviewVersion)}
          />
          <Button type="submit" w="fit-content" loading={write.isPending}>
            {t(action)}
          </Button>
        </Stack>
      </form>
    </Paper>
  );
}

function UnitSelect({ units, initial }: { units: Unit[]; initial?: string }) {
  const { t } = useTranslation();
  return (
    <NativeSelect
      name="establishmentId"
      label={t("personnelUnit")}
      defaultValue={initial ?? ""}
      required
      data={[
        { value: "", label: t("tenantChoose") },
        ...units.map((unit) => ({ value: unit.id, label: unit.name })),
      ]}
    />
  );
}

export function CompanyOrganization({
  path,
  access,
  scopes,
}: {
  path: string;
  access: PersonnelAccess;
  scopes: ApiModels.PersonnelScope[];
}) {
  const { t } = useTranslation();
  const directory = useTenantQuery<Unit[]>(
    `${path}/organization`,
    Boolean(access.organization & 32),
  );
  const unitValues = (form: FormData) => ({
    name: field(form, "name"),
    location: optional(form, "location"),
  });
  const unitFields = (unit?: Unit) => (
    <SimpleGrid cols={{ base: 1, xs: 2 }}>
      <TextInput
        name="name"
        label={t("personnelUnitName")}
        defaultValue={unit?.name}
        readOnly={Boolean(unit && !(access.tenant & 64))}
        maxLength={160}
        required
      />
      <TextInput
        name="location"
        label={t("personnelLocation")}
        defaultValue={unit?.location ?? ""}
        maxLength={120}
      />
    </SimpleGrid>
  );
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("personnelOrganization")}
      </Title>
      <TenantFeedback error={directory.error} />
      {directory.fetchStatus === "fetching" && (
        <Text role="status">{t("loading")}</Text>
      )}
      {directory.isSuccess &&
        directory.data.map((unit) => (
          <Stack key={unit.id}>
            <Paper withBorder p="md">
              <Group justify="space-between">
                <Text fw={600}>{unit.name}</Text>
                {unit.isDefault && (
                  <Badge variant="light">{t("personnelDefaultUnit")}</Badge>
                )}
              </Group>
              {unit.location && <Text size="sm">{unit.location}</Text>}
            </Paper>
            {access.hardware &&
              Boolean(
                (access.tenant |
                  Number(
                    scopes.find(({ id }) => id === unit.id)?.permissions ?? 0,
                  )) &
                64,
              ) && (
                <details className={styles.disclosure}>
                  <summary>{t("personnelEditUnit")}</summary>
                  <PersonnelForm
                    path={`${path}/organization/${unit.id}`}
                    title={unit.name}
                    action="personnelSave"
                    values={unitValues}
                  >
                    {unitFields(unit)}
                  </PersonnelForm>
                </details>
              )}
          </Stack>
        ))}
      {access.hardware && Boolean(access.tenant & 64) && (
        <PersonnelForm
          path={`${path}/organization`}
          title={t("personnelNewUnit")}
          action="personnelCreate"
          values={unitValues}
        >
          {unitFields()}
        </PersonnelForm>
      )}
      {access.hardware && Boolean(access.tenant & 16384) && (
        <PersonalPolicy path={path} />
      )}
    </Stack>
  );
}

function PersonalPolicy({ path }: { path: string }) {
  const { t } = useTranslation();
  const route = `${path}/personnel-policy`;
  const policy = useTenantQuery<ApiModels.PersonalEmploymentPolicy>(route);
  if (!policy.isSuccess) return <TenantFeedback error={policy.error} />;
  return (
    <PersonnelForm
      path={route}
      title={t("personnelPolicy")}
      action="personnelSave"
      values={(form) => ({ months: Number(field(form, "months")) })}
    >
      <TextInput
        label={t("personnelAccessMonths")}
        name="months"
        type="number"
        min={0}
        defaultValue={policy.data.months}
        description={t("personnelAccessMonthsHelp")}
        required
      />
    </PersonnelForm>
  );
}

function EmployeeFields({
  employee,
  canEditReference = true,
}: {
  employee?: Employee;
  canEditReference?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <SimpleGrid cols={{ base: 1, xs: 2 }}>
      <TextInput
        name="reference"
        label={t("personnelReference")}
        defaultValue={employee?.reference}
        readOnly={!canEditReference}
        maxLength={40}
        required
      />
      <TextInput
        name="givenName"
        label={t("personnelGivenName")}
        defaultValue={employee?.givenName}
        maxLength={100}
        required
      />
      <TextInput
        name="familyName"
        label={t("personnelFamilyName")}
        defaultValue={employee?.familyName}
        maxLength={100}
        required
      />
      <TextInput
        name="email"
        label={t("personnelEmail")}
        defaultValue={employee?.email ?? ""}
        type="email"
        maxLength={254}
      />
      <TextInput
        name="phone"
        label={t("personnelPhone")}
        defaultValue={employee?.phone ?? ""}
        type="tel"
        maxLength={40}
      />
    </SimpleGrid>
  );
}

function employeeValues(form: FormData): Employee {
  return {
    reference: field(form, "reference"),
    givenName: field(form, "givenName"),
    familyName: field(form, "familyName"),
    email: optional(form, "email"),
    phone: optional(form, "phone"),
  };
}

export function PersonnelDirectory({
  path,
  access,
}: {
  path: string;
  access: PersonnelAccess;
}) {
  const { t } = useTranslation();
  const [detail, setDetail] = useState<string>();
  const [filters, setFilters] = useState({
    search: "",
    establishment: "",
    state: "",
  });
  const [unitFilter, setUnitFilter] = useState("");
  const [offset, setOffset] = useState(0);
  const query = new URLSearchParams(
    Object.entries(filters).filter(([, value]) => value),
  );
  query.set("offset", String(offset));
  const directory = useTenantQuery<ApiModels.PersonnelDirectory>(
    `${path}/personnel?${query}`,
    !detail,
    15000,
  );
  if (detail) {
    return (
      <PersonnelDetail
        key={detail}
        path={path}
        id={detail}
        access={access}
        back={() => setDetail(undefined)}
      />
    );
  }
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("personnelDirectory")}
      </Title>
      <Paper withBorder p="md">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const fields = new FormData(event.currentTarget);
            setFilters({
              search: field(fields, "search"),
              establishment: field(fields, "establishment"),
              state: field(fields, "state"),
            });
            setOffset(0);
          }}
        >
          <Stack>
            <SimpleGrid cols={{ base: 1, sm: 3 }}>
              <TextInput
                label={t("personnelSearch")}
                name="search"
                defaultValue={filters.search}
                maxLength={120}
              />
              <NativeSelect
                name="establishment"
                label={t("personnelUnit")}
                value={unitFilter}
                onChange={(event) => setUnitFilter(event.currentTarget.value)}
                data={[
                  { value: "", label: t("personnelAllUnits") },
                  ...(directory.isSuccess
                    ? directory.data.establishments
                    : []
                  ).map(({ id, name }) => ({ value: id, label: name })),
                ]}
              />
              {Boolean(access.organization & 512) && (
                <NativeSelect
                  name="state"
                  label={t("personnelEmploymentState")}
                  defaultValue={filters.state}
                  data={[
                    { value: "", label: t("personnelAllStates") },
                    ...["current", "planned", "completed", "none"].map(
                      (value) => ({
                        value,
                        label: t(`personnelState_${value}`),
                      }),
                    ),
                  ]}
                />
              )}
            </SimpleGrid>
            <Button type="submit" w="fit-content">
              {t("personnelFilter")}
            </Button>
          </Stack>
        </form>
      </Paper>
      <TenantFeedback error={directory.error} />
      {directory.isPending && <Text role="status">{t("loading")}</Text>}
      {directory.isSuccess && (
        <>
          {!directory.data.employees.length && (
            <Text role="status">{t("personnelNoResults")}</Text>
          )}
          {directory.data.employees.map((employee) => (
            <Paper key={employee.id} withBorder p="md">
              <Group justify="space-between" align="start">
                <div>
                  <Title order={3} size="h4">
                    {employee.givenName} {employee.familyName}
                  </Title>
                  <Text size="sm">
                    {employee.reference} · {employee.establishmentName}
                  </Text>
                  {employee.employmentState && (
                    <Text size="sm">
                      {t(`personnelState_${employee.employmentState}`)}
                    </Text>
                  )}
                </div>
                <Button
                  variant="light"
                  onClick={() => setDetail(employee.id)}
                  aria-label={t("personnelOpenRecordNamed", {
                    name: `${employee.givenName} ${employee.familyName}`,
                  })}
                >
                  {t("personnelOpenRecord")}
                </Button>
              </Group>
            </Paper>
          ))}
          {(offset > 0 || directory.data.hasMore) && (
            <Group>
              <Button
                variant="default"
                disabled={!offset}
                onClick={() => setOffset(offset - 50)}
              >
                {t("personnelPrevious")}
              </Button>
              <Button
                variant="default"
                disabled={!directory.data.hasMore}
                onClick={() => setOffset(offset + 50)}
              >
                {t("personnelNext")}
              </Button>
            </Group>
          )}
          {access.hardware &&
            Boolean(access.tenant & 256) &&
            directory.data.establishments.length > 0 && (
              <PersonnelForm
                path={`${path}/personnel`}
                title={t("personnelNewEmployee")}
                action="personnelCreate"
                values={(form) => ({
                  employee: employeeValues(form),
                  establishmentId: field(form, "establishmentId"),
                  placementStartsOn: field(form, "startsOn"),
                })}
              >
                <EmployeeFields />
                <SimpleGrid cols={{ base: 1, xs: 2 }}>
                  <UnitSelect
                    units={directory.data.establishments}
                    initial={
                      directory.data.establishments.find(
                        ({ isDefault }) => isDefault,
                      )?.id
                    }
                  />
                  <TextInput
                    name="startsOn"
                    type="date"
                    label={t("personnelPlacementStarts")}
                    defaultValue={directory.data.businessDate}
                    required
                  />
                </SimpleGrid>
              </PersonnelForm>
            )}
        </>
      )}
    </Stack>
  );
}

function PersonnelDetail({
  path,
  id,
  access,
  back,
}: {
  path: string;
  id: string;
  access: PersonnelAccess;
  back: () => void;
}) {
  const { t } = useTranslation();
  const date = usePersonnelDate();
  const route = `${path}/personnel/${id}`;
  const profile = useTenantQuery<ApiModels.EmployeeDetails>(route, true, 15000);
  const data = profile.isSuccess ? profile.data : undefined;
  const permitted = (mask: number) =>
    Boolean(access.hardware && data && Number(data.permissions) & mask);
  return (
    <Stack>
      <Button variant="subtle" w="fit-content" onClick={back}>
        {t("personnelBackDirectory")}
      </Button>
      <TenantFeedback error={profile.error} />
      {profile.isPending && <Text role="status">{t("loading")}</Text>}
      {data && (
        <>
          <Title order={2} size="h3">
            {data.employee.givenName} {data.employee.familyName}
          </Title>
          <Text>
            {data.employee.reference} · {data.summary.establishmentName}
          </Text>
          <Group>
            {data.employee.email && (
              <Text>
                {t("personnelEmail")} · {data.employee.email}
              </Text>
            )}
            {data.employee.phone && (
              <Text>
                {t("personnelPhone")} · {data.employee.phone}
              </Text>
            )}
          </Group>
          {access.equipment && (
            <PersonalEquipment
              path={path}
              employee={id}
              hardware={access.hardware}
            />
          )}
          {permitted(256) && (
            <details className={styles.disclosure}>
              <summary>{t("personnelEditRecord")}</summary>
              <PersonnelForm
                path={route}
                title={t("personnelEditRecord")}
                action="personnelSave"
                values={employeeValues}
              >
                <EmployeeFields
                  employee={data.employee}
                  canEditReference={Boolean(access.tenant & 256)}
                />
              </PersonnelForm>
            </details>
          )}
          <Title order={3} size="h4">
            {t("personnelPlacements")}
          </Title>
          {data.placements?.map((place) => (
            <Text key={place.id} size="sm">
              {place.establishmentName} · {date(place.startsOn)} –{" "}
              {place.endsBefore
                ? date(place.endsBefore)
                : t("personnelOpenEnded")}
            </Text>
          ))}
          {permitted(256) &&
            data.transferTargets.some(
              (unit) => unit.id !== data.summary.establishmentId,
            ) && (
              <PersonnelForm
                path={`${route}/transfer`}
                title={t("personnelTransfer")}
                action="personnelSave"
                values={(form) => ({
                  establishmentId: field(form, "establishmentId"),
                  startsOn: field(form, "startsOn"),
                })}
              >
                <SimpleGrid cols={{ base: 1, xs: 2 }}>
                  <UnitSelect units={data.transferTargets} />
                  <TextInput
                    type="date"
                    name="startsOn"
                    label={t("personnelEffectiveOn")}
                    min={data.businessDate}
                    required
                  />
                </SimpleGrid>
                <Text size="sm">{t("personnelTransferHelp")}</Text>
              </PersonnelForm>
            )}
          {access.hardware &&
            (access.tenant & (4194304 | 262144)) === (4194304 | 262144) && (
              <HomeSite path={`${route}/home-site`} />
            )}
          {permitted(8192) && (
            <EmployeeLink
              path={`${route}/membership`}
              current={data.linkedMembershipId}
            />
          )}
          {(data.employment || permitted(1024)) && (
            <EmploymentHistory
              route={`${route}/employment`}
              periods={data.employment ?? []}
              businessDate={data.businessDate}
              canEdit={permitted(1024)}
              canPublish={Boolean(data.linkedMembershipId) && permitted(16384)}
            />
          )}
          {(data.qualifications || permitted(4096)) && (
            <QualificationHistory
              route={`${route}/qualifications`}
              qualifications={data.qualifications ?? []}
              current={data.employment?.find((p) => p.state === "current")}
              canEdit={permitted(4096)}
              canVerify={permitted(32768)}
            />
          )}
        </>
      )}
    </Stack>
  );
}

function EmployeeLink({
  path,
  current,
}: {
  path: string;
  current?: string | null;
}) {
  const { t } = useTranslation();
  return (
    <details className={styles.disclosure}>
      <summary>{t("personnelIdentityLink")}</summary>
      <PersonnelForm
        path={path}
        title={t("personnelIdentityLink")}
        action={current ? "personnelUnlink" : "personnelLink"}
        values={(form) => ({
          membershipId: current ? null : field(form, "membershipId"),
        })}
      >
        {current ? (
          <Text>{current}</Text>
        ) : (
          <TextInput
            label={t("personnelMembershipReference")}
            name="membershipId"
            required
            maxLength={36}
            autoComplete="off"
          />
        )}
        <Checkbox
          label={t(current ? "personnelConfirmUnlink" : "personnelConfirmLink")}
          required
        />
      </PersonnelForm>
    </details>
  );
}

function TermsFields({
  start,
  businessDate,
}: {
  start?: boolean;
  businessDate: string;
}) {
  const { t } = useTranslation();
  const [basis, setBasis] = useState("fixed_weekly");
  return (
    <SimpleGrid cols={{ base: 1, xs: 2 }}>
      <TextInput
        name="effectiveOn"
        type="date"
        label={t(start ? "personnelEmploymentStarts" : "personnelEffectiveOn")}
        min={start ? undefined : businessDate}
        required
      />
      <TextInput
        name="position"
        label={t("personnelPosition")}
        maxLength={120}
        required
      />
      <NativeSelect
        name="workingTimeBasis"
        label={t("personnelWorkingTime")}
        value={basis}
        onChange={(event) => setBasis(event.currentTarget.value)}
        data={[
          { value: "fixed_weekly", label: t("personnelFixedWeekly") },
          { value: "variable", label: t("personnelVariable") },
        ]}
      />
      {basis === "fixed_weekly" && (
        <TextInput
          name="weeklyMinutes"
          type="number"
          label={t("personnelWeeklyMinutes")}
          min={1}
          max={10080}
          required
        />
      )}
    </SimpleGrid>
  );
}

function termsValues(form: FormData) {
  return {
    effectiveOn: field(form, "effectiveOn"),
    position: field(form, "position"),
    workingTimeBasis: field(form, "workingTimeBasis"),
    weeklyMinutes: field(form, "weeklyMinutes")
      ? Number(field(form, "weeklyMinutes"))
      : null,
  };
}

function TermsHistory({
  terms,
  endsBefore,
  applicableOn,
  businessDate,
}: {
  terms: Terms[];
  businessDate: string;
  endsBefore?: string | null;
  applicableOn?: string | null;
}) {
  const { t, i18n } = useTranslation();
  const date = usePersonnelDate();
  return (
    <Stack gap="xs">
      {terms.map((term) => (
        <Paper key={term.effectiveOn} withBorder p="sm">
          <Text fw={600}>{term.position}</Text>
          <Text size="sm">
            {date(term.effectiveOn)} ·{" "}
            {term.workingTimeBasis === "fixed_weekly"
              ? t("personnelMinutes", { count: term.weeklyMinutes ?? 0 })
              : t("personnelVariable")}
          </Text>
          <Text size="sm">
            {endsBefore && term.effectiveOn >= endsBefore
              ? t("personnelTermsOutsidePeriod")
              : applicableOn === term.effectiveOn
                ? t(
                    endsBefore && endsBefore <= businessDate
                      ? "personnelLastTerms"
                      : "personnelCurrentTerms",
                  )
                : term.effectiveOn > businessDate
                  ? t("personnelScheduledTerms")
                  : t("personnelPastTerms")}
            {" · "}
            {t("personnelConfirmedOn", {
              date: tenantDate(term.confirmedAt, i18n.language),
            })}
          </Text>
        </Paper>
      ))}
    </Stack>
  );
}

function EmploymentHistory({
  route,
  periods,
  canEdit,
  canPublish,
  businessDate,
}: {
  route: string;
  periods: Employment[];
  businessDate: string;
  canEdit: boolean;
  canPublish: boolean;
}) {
  const { t } = useTranslation();
  const date = usePersonnelDate();
  return (
    <Stack>
      <Title order={3} size="h4">
        {t("personnelEmploymentHistory")}
      </Title>
      {periods.length === 0 && <Text>{t("personnelNoEmployment")}</Text>}
      {periods.map((period) => (
        <Paper key={period.id} withBorder p="md">
          <Stack>
            <Group justify="space-between">
              <Text fw={600}>
                {date(period.startsOn)} –{" "}
                {period.endsBefore
                  ? date(period.endsBefore)
                  : t("personnelOpenEnded")}
              </Text>
              <Badge variant="light">
                {t(`personnelState_${period.state}`)}
              </Badge>
            </Group>
            <TermsHistory
              terms={period.terms}
              endsBefore={period.endsBefore}
              applicableOn={period.applicableTermsOn}
              businessDate={businessDate}
            />
            {canEdit && period.state !== "completed" && (
              <>
                <details className={styles.disclosure}>
                  <summary>{t("personnelConfirmTerms")}</summary>
                  <PersonnelForm
                    path={`${route}/${period.id}/terms`}
                    title={t("personnelConfirmTerms")}
                    action="personnelRecordTerms"
                    values={termsValues}
                  >
                    <TermsFields businessDate={businessDate} />
                    <Checkbox
                      label={t("personnelTermsConfirmation")}
                      required
                    />
                  </PersonnelForm>
                </details>
                <details className={styles.disclosure}>
                  <summary>{t("personnelEndEmployment")}</summary>
                  <PersonnelForm
                    path={`${route}/${period.id}/end`}
                    title={t("personnelEndEmployment")}
                    action="personnelSave"
                    values={(form) => ({
                      endsBefore: field(form, "endsBefore"),
                    })}
                  >
                    <TextInput
                      name="endsBefore"
                      type="date"
                      label={t("personnelEndsBefore")}
                      min={businessDate}
                      required
                    />
                    <Checkbox label={t("personnelEndConfirmation")} required />
                  </PersonnelForm>
                </details>
              </>
            )}
            {canPublish && (
              <details className={styles.disclosure}>
                <summary>{t("personnelPersonalAccess")}</summary>
                <PersonnelForm
                  path={`${route}/${period.id}/personal-access`}
                  title={t("personnelPersonalAccess")}
                  action="personnelSave"
                  values={(form) => ({
                    enabled: form.has("enabled"),
                    until: form.has("enabled") ? optional(form, "until") : null,
                  })}
                >
                  <Checkbox
                    name="enabled"
                    label={t("personnelPublish")}
                    defaultChecked={period.personalAccess}
                  />
                  {period.endsBefore && (
                    <TextInput
                      name="until"
                      type="date"
                      label={t("personnelExtendUntil")}
                      defaultValue={period.personalAccessUntil ?? ""}
                      description={t("personnelExtensionHelp")}
                    />
                  )}
                </PersonnelForm>
              </details>
            )}
          </Stack>
        </Paper>
      ))}
      {canEdit && (
        <PersonnelForm
          path={route}
          title={t(
            periods.length ? "personnelReemployment" : "personnelNewEmployment",
          )}
          action="personnelRecordTerms"
          values={(form) => ({
            startsOn: field(form, "effectiveOn"),
            endsBefore: optional(form, "endsBefore"),
            terms: termsValues(form),
          })}
        >
          <TermsFields start businessDate={businessDate} />
          <TextInput
            name="endsBefore"
            type="date"
            label={t("personnelEndsBefore")}
            description={t("personnelEndDateHelp")}
          />
          <Checkbox label={t("personnelTermsConfirmation")} required />
        </PersonnelForm>
      )}
    </Stack>
  );
}

function QualificationRequest({
  path,
  record,
  current,
}: {
  path: string;
  record: Qualifications;
  current?: Employment;
}) {
  const { t, i18n } = useTranslation();
  const date = usePersonnelDate();
  const intake = record.intake;
  if (!current || !intake || intake.periodId !== current.id)
    return <Text size="sm">{t("personnelRequestUnavailable")}</Text>;
  const { revision, requestId, deleteAt } = intake;
  if (requestId && deleteAt)
    return (
      <Stack gap="xs">
        <Text className={styles.item}>
          {t("personnelRequested", {
            id: requestId,
            date: tenantDate(deleteAt, i18n.language, "UTC"),
          })}
        </Text>
        <details className={styles.disclosure}>
          <summary>{t("personnelWithdraw")}</summary>
          <PersonnelForm
            key={requestId}
            path={`${path}/${requestId}/withdraw`}
            title={t("personnelWithdraw")}
            action="personnelWithdraw"
            values={() => ({ revision })}
          >
            <Checkbox label={t("personnelWithdrawConfirm")} required />
          </PersonnelForm>
        </details>
      </Stack>
    );
  return (
    <details key={revision} className={styles.disclosure}>
      <summary>{t("personnelRequestEvidence")}</summary>
      <PersonnelForm
        path={path}
        title={record.qualification.title}
        action="personnelRequestEvidence"
        values={(form) => ({
          revision,
          deleteAt: `${field(form, "deleteAt")}:00Z`,
        })}
      >
        <Text>
          {t("personnelRequestHelp", { date: date(current.startsOn) })}
        </Text>
        <TextInput
          label={t("personnelRequestDeadline")}
          description={t("personnelRequestDeadlineHelp")}
          type="datetime-local"
          name="deleteAt"
          required
        />
        <Checkbox label={t("personnelRequestConfirm")} required />
      </PersonnelForm>
    </details>
  );
}

function QualificationHistory({
  route,
  qualifications,
  current,
  canEdit,
  canVerify,
}: {
  route: string;
  qualifications: Qualifications[];
  current?: Employment;
  canEdit: boolean;
  canVerify: boolean;
}) {
  const { t, i18n } = useTranslation();
  const date = usePersonnelDate();
  return (
    <Stack>
      <Title order={3} size="h4">
        {t("personnelQualifications")}
      </Title>
      {qualifications.length === 0 && (
        <Text>{t("personnelNoQualifications")}</Text>
      )}
      {qualifications.map((record) => (
        <Paper key={record.id} withBorder p="md">
          <Stack gap="sm">
            <Group justify="space-between">
              <Text fw={600}>{record.qualification.title}</Text>
              <Badge variant="light">
                {t(`personnelQualification_${record.state}`)}
              </Badge>
            </Group>
            {record.qualification.issuer && (
              <Text>
                {t("personnelIssuer")} · {record.qualification.issuer}
              </Text>
            )}
            {record.qualification.evidenceReference && (
              <Text className={styles.item}>
                {t("personnelEvidence")} ·{" "}
                {record.qualification.evidenceReference}
              </Text>
            )}
            {record.qualification.attainedOn && (
              <Text>
                {t("personnelAttained")} ·{" "}
                {date(record.qualification.attainedOn)}
              </Text>
            )}
            {record.qualification.validThrough && (
              <Text>
                {t("personnelValidThrough")} ·{" "}
                {date(record.qualification.validThrough)}
              </Text>
            )}
            {record.verifiedAt && (
              <Text>
                {t("personnelVerifiedBy", {
                  name: record.verifiedBy,
                  date: tenantDate(record.verifiedAt, i18n.language),
                })}
              </Text>
            )}
            {record.invalidatedAt && (
              <Text>
                {t("personnelInvalidatedBy", {
                  name: record.invalidatedBy,
                  date: tenantDate(record.invalidatedAt, i18n.language),
                })}
              </Text>
            )}
            {canEdit && record.state === "claimed" && (
              <QualificationRequest
                path={`${route}/${record.id}/requests`}
                record={record}
                current={current}
              />
            )}
            {canEdit && ["claimed", "evidence"].includes(record.state) && (
              <details className={styles.disclosure}>
                <summary>{t("personnelRecordEvidence")}</summary>
                <PersonnelForm
                  path={`${route}/${record.id}/evidence`}
                  title={t("personnelRecordEvidence")}
                  action="personnelSave"
                  values={(form) => ({
                    evidenceReference: field(form, "evidenceReference"),
                  })}
                >
                  <TextInput
                    name="evidenceReference"
                    label={t("personnelEvidence")}
                    maxLength={160}
                    required
                    defaultValue={record.qualification.evidenceReference ?? ""}
                  />
                </PersonnelForm>
              </details>
            )}
            {canVerify && record.state === "evidence" && (
              <details className={styles.disclosure}>
                <summary>{t("personnelVerify")}</summary>
                <PersonnelForm
                  path={`${route}/${record.id}/verify`}
                  title={t("personnelVerify")}
                  action="personnelVerify"
                  reviewVersion={record.evidenceVersion}
                  values={() => ({ evidenceVersion: record.evidenceVersion })}
                >
                  <Text className={styles.item}>
                    {t("personnelEvidence")} ·{" "}
                    {record.qualification.evidenceReference}
                  </Text>
                  <Checkbox label={t("personnelVerifyConfirmation")} required />
                </PersonnelForm>
              </details>
            )}
            {canVerify && record.state !== "invalid" && (
              <details className={styles.disclosure}>
                <summary>{t("personnelInvalidate")}</summary>
                <PersonnelForm
                  path={`${route}/${record.id}/invalidate`}
                  title={t("personnelInvalidate")}
                  action="personnelInvalidate"
                  values={() => undefined}
                >
                  <Checkbox
                    label={t("personnelInvalidateConfirmation")}
                    required
                  />
                </PersonnelForm>
              </details>
            )}
          </Stack>
        </Paper>
      ))}
      {canEdit && (
        <PersonnelForm
          path={route}
          title={t("personnelAddQualification")}
          action="personnelCreate"
          values={(form) => ({
            title: field(form, "title"),
            issuer: optional(form, "issuer"),
            evidenceReference: optional(form, "evidenceReference"),
            attainedOn: optional(form, "attainedOn"),
            validThrough: optional(form, "validThrough"),
          })}
        >
          <TextInput
            name="title"
            label={t("personnelQualificationTitle")}
            maxLength={120}
            required
          />
          <SimpleGrid cols={{ base: 1, xs: 2 }}>
            <TextInput
              name="issuer"
              label={t("personnelIssuer")}
              maxLength={120}
            />
            <TextInput
              name="evidenceReference"
              label={t("personnelEvidence")}
              description={t("personnelEvidenceHelp")}
              maxLength={160}
            />
            <TextInput
              name="attainedOn"
              label={t("personnelAttained")}
              type="date"
            />
            <TextInput
              name="validThrough"
              label={t("personnelValidThrough")}
              type="date"
            />
          </SimpleGrid>
        </PersonnelForm>
      )}
    </Stack>
  );
}

export function PersonalEmployment() {
  const { t } = useTranslation();
  const date = usePersonnelDate();
  const own = useTenantQuery<ApiModels.PersonalEmployment[]>(
    "/api/identity/tenants/employment",
    true,
    15000,
  );
  // This poll shares the document rate limit. Keep the draft owner mounted
  // on a transient 429 only, never the stale employment information.
  const limited =
    own.data !== undefined &&
    own.error instanceof IdentityError &&
    own.error.status === 429;
  return (
    <Stack className={styles.actions}>
      <Anchor component={Link} to="/account">
        {t("userAccount")}
      </Anchor>
      <Title order={1}>{t("personnelMyEmployment")}</Title>
      <Text>{t("personnelMyEmploymentHelp")}</Text>
      <TenantFeedback error={own.error} />
      {(own.isSuccess || limited) && <PersonalDocuments limited={limited} />}
      {own.isPending && <Text role="status">{t("loading")}</Text>}
      {own.isSuccess && !own.data.length && (
        <Text>{t("personnelNoPersonalEmployment")}</Text>
      )}
      {own.isSuccess &&
        own.data.map((period) => (
          <Paper
            key={`${period.legalName}:${period.personnelReference}:${period.startsOn}`}
            withBorder
            p="md"
          >
            <Stack>
              <Title order={2} size="h3">
                {period.legalName}
              </Title>
              <Text>
                {period.personnelReference} · {date(period.startsOn)} –{" "}
                {period.endsBefore
                  ? date(period.endsBefore)
                  : t("personnelOpenEnded")}
              </Text>
              {period.personalAccessUntil && (
                <Text>
                  {t("personnelPersonalEnds", {
                    date: date(period.personalAccessUntil),
                  })}
                </Text>
              )}
              {period.terms.map((term) => (
                <Text key={term.effectiveOn}>
                  {date(term.effectiveOn)} · {term.position} ·{" "}
                  {term.workingTimeBasis === "fixed_weekly"
                    ? t("personnelMinutes", { count: term.weeklyMinutes ?? 0 })
                    : t("personnelVariable")}
                </Text>
              ))}
            </Stack>
          </Paper>
        ))}
    </Stack>
  );
}
