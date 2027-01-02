// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Badge,
  Button,
  Checkbox,
  Group,
  NativeSelect,
  Paper,
  SimpleGrid,
  Stack,
  Text,
  Textarea,
  TextInput,
  Title,
} from "@mantine/core";
import { useState, type FormEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type * as ApiModels from "./api.schema";
import {
  tenantDate,
  TenantFeedback,
  useTenantQuery,
  useTenantWrite,
  workApprovalAvailable,
} from "./tenant-client";
import styles from "./tenants.module.css";

type Address = ApiModels.OperationsAddress;
type Access = { tenant: number; hardware: boolean };
const field = (form: FormData, key: string) =>
  String(form.get(key) ?? "").trim();
const optional = (form: FormData, key: string) => field(form, key) || null;

function OperationForm({
  path,
  title,
  action = "personnelSave",
  values,
  children,
  onSaved,
}: {
  path: string;
  title: string;
  action?: string;
  values: (form: FormData) => unknown;
  children: ReactNode;
  onSaved?: (response: Response) => void | Promise<void>;
}) {
  const { t } = useTranslation();
  const write = useTenantWrite();
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    write.mutate(
      { path, value: values(new FormData(event.currentTarget)) },
      {
        onSuccess: (response) => {
          void onSaved?.(response);
        },
      },
    );
  }
  return (
    <Paper withBorder p={{ base: "sm", sm: "md" }}>
      <form className={styles.personnelForm} onSubmit={submit}>
        <Stack>
          <Title order={3} size="h4">
            {title}
          </Title>
          {children}
          <TenantFeedback error={write.error} saved={write.isSuccess} />
          <Button w="fit-content" type="submit" loading={write.isPending}>
            {t(action)}
          </Button>
        </Stack>
      </form>
    </Paper>
  );
}

function FilterForm({
  label = "operationsSearch",
  onFilter,
  children,
}: {
  label?: string;
  onFilter: (form: FormData) => void;
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <Paper withBorder p="md">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onFilter(new FormData(event.currentTarget));
        }}
      >
        <Stack>
          <TextInput name="search" label={t(label)} maxLength={120} />
          {children}
          <Button type="submit" w="fit-content">
            {t("personnelFilter")}
          </Button>
        </Stack>
      </form>
    </Paper>
  );
}

function PageControls({
  offset,
  more,
  onChange,
}: {
  offset: number;
  more: boolean;
  onChange: (offset: number) => void;
}) {
  const { t } = useTranslation();
  return (
    (offset > 0 || more) && (
      <Group>
        <Button
          variant="default"
          disabled={offset === 0}
          onClick={() => onChange(offset - 50)}
        >
          {t("personnelPrevious")}
        </Button>
        <Button
          variant="default"
          disabled={!more}
          onClick={() => onChange(offset + 50)}
        >
          {t("personnelNext")}
        </Button>
      </Group>
    )
  );
}

function Status({ active }: { active: boolean }) {
  const { t } = useTranslation();
  return (
    <Badge variant="default">
      {t(active ? "operationsActive" : "operationsInactive")}
    </Badge>
  );
}

function RecordCard({
  name,
  detail,
  active,
  open,
}: {
  name: string;
  detail: string;
  active: boolean;
  open: () => void;
}) {
  const { t } = useTranslation();
  return (
    <Paper withBorder p="md">
      <Group justify="space-between" align="start">
        <Stack gap="xs" className={styles.item}>
          <Title order={3} size="h4">
            {name}
          </Title>
          <Text size="sm">{detail}</Text>
          <Status active={active} />
        </Stack>
        <Button
          variant="light"
          aria-label={t("operationsOpenNamed", { name })}
          onClick={open}
        >
          {t("operationsOpen")}
        </Button>
      </Group>
    </Paper>
  );
}

function AddressFields({ address }: { address?: Address }) {
  const { t } = useTranslation();
  return (
    <SimpleGrid cols={{ base: 1, xs: 2 }}>
      <TextInput
        name="street"
        label={t("tenantStreet")}
        defaultValue={address?.street}
        maxLength={160}
        required
      />
      <TextInput
        name="postalCode"
        label={t("tenantPostalCode")}
        defaultValue={address?.postalCode}
        maxLength={24}
        required
      />
      <TextInput
        name="city"
        label={t("tenantCity")}
        defaultValue={address?.city}
        maxLength={120}
        required
      />
      <TextInput
        name="country"
        label={t("tenantCountry")}
        defaultValue={address?.country ?? "DE"}
        minLength={2}
        maxLength={2}
        pattern="[A-Za-z]{2}"
        required
      />
    </SimpleGrid>
  );
}

function addressValues(form: FormData): Address {
  return {
    street: field(form, "street"),
    postalCode: field(form, "postalCode"),
    city: field(form, "city"),
    country: field(form, "country"),
  };
}

function AddressView({ address }: { address: Address }) {
  return (
    <Text>
      {address.street}
      <br />
      {address.postalCode} {address.city} · {address.country}
    </Text>
  );
}

function ConfirmOperation({
  path,
  title,
  help,
  confirmation = "operationsConfirmDeactivate",
}: {
  path: string;
  title: string;
  help: string;
  confirmation?: string;
}) {
  const { t } = useTranslation();
  return (
    <details className={styles.disclosure}>
      <summary>{t(title)}</summary>
      <OperationForm
        path={path}
        title={t(title)}
        action={title}
        values={() => undefined}
      >
        <Text size="sm">{t(help)}</Text>
        <Checkbox label={t(confirmation)} required />
      </OperationForm>
    </details>
  );
}

function CustomerForm({
  path,
  detail,
  onCreated,
}: {
  path: string;
  detail?: ApiModels.CustomerDetails;
  onCreated?: (id: string) => void;
}) {
  const { t } = useTranslation();
  const customer = detail?.customer;
  const title = detail ? "operationsEditCustomer" : "operationsCreateCustomer";
  return (
    <details className={styles.disclosure}>
      <summary>{t(title)}</summary>
      <OperationForm
        path={detail ? `${path}/${detail.id}` : path}
        title={t(title)}
        action={detail ? "personnelSave" : title}
        onSaved={
          onCreated
            ? async (response) => {
                onCreated(
                  ((await response.json()) as ApiModels.TenantReference).id,
                );
              }
            : undefined
        }
        values={(form) => ({
          reference: field(form, "reference"),
          legalName: field(form, "legalName"),
          tradingName: optional(form, "tradingName"),
          address: addressValues(form),
          contactName: optional(form, "contactName"),
          email: optional(form, "email"),
          phone: optional(form, "phone"),
          sameContractingParty: form.has("sameParty"),
        })}
      >
        <SimpleGrid cols={{ base: 1, xs: 2 }}>
          <TextInput
            name="reference"
            label={t("operationsCustomerReference")}
            defaultValue={customer?.reference}
            readOnly={!!detail}
            maxLength={40}
            required
          />
          <TextInput
            name="legalName"
            label={t("tenantLegalName")}
            defaultValue={customer?.legalName}
            maxLength={160}
            required
          />
          <TextInput
            name="tradingName"
            label={t("tenantTradingName")}
            defaultValue={customer?.tradingName ?? ""}
            maxLength={160}
          />
        </SimpleGrid>
        <AddressFields address={customer?.address} />
        <SimpleGrid cols={{ base: 1, xs: 2 }}>
          <TextInput
            name="contactName"
            label={t("operationsContact")}
            defaultValue={customer?.contactName ?? ""}
            maxLength={120}
          />
          <TextInput
            name="email"
            label={t("personnelEmail")}
            defaultValue={customer?.email ?? ""}
            maxLength={254}
            type="email"
          />
          <TextInput
            name="phone"
            label={t("personnelPhone")}
            defaultValue={customer?.phone ?? ""}
            maxLength={40}
            type="tel"
          />
        </SimpleGrid>
        {detail && (
          <Checkbox
            name="sameParty"
            label={t("operationsSameParty")}
            required
          />
        )}
      </OperationForm>
    </details>
  );
}

export function Customers({ path, access }: { path: string; access: Access }) {
  const { t } = useTranslation();
  const [detail, setDetail] = useState<string>();
  const [search, setSearch] = useState("");
  const [includeInactive, setInactive] = useState(false);
  const [offset, setOffset] = useState(0);
  const directory = useTenantQuery<ApiModels.CustomerDirectory>(
    `${path}/customers?${new URLSearchParams({ search, includeInactive: String(includeInactive), offset: String(offset) })}`,
    !detail,
    15000,
  );
  if (detail)
    return (
      <CustomerRecord
        key={detail}
        path={path}
        id={detail}
        access={access}
        back={() => setDetail(undefined)}
      />
    );
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("operationsCustomers")}
      </Title>
      <FilterForm
        onFilter={(form) => {
          setSearch(field(form, "search"));
          setInactive(form.has("inactive"));
          setOffset(0);
        }}
      >
        <Checkbox
          name="inactive"
          label={t("operationsIncludeInactive")}
          defaultChecked={includeInactive}
        />
      </FilterForm>
      {access.hardware && Boolean(access.tenant & 131072) && (
        <CustomerForm path={`${path}/customers`} onCreated={setDetail} />
      )}
      <TenantFeedback error={directory.error} />
      {directory.isPending && <Text role="status">{t("loading")}</Text>}
      {directory.isSuccess && (
        <>
          {!directory.data.customers.length && (
            <Text role="status">{t("operationsNoResults")}</Text>
          )}
          {directory.data.customers.map((customer) => (
            <RecordCard
              key={customer.id}
              name={customer.legalName}
              detail={customer.reference}
              active={customer.active}
              open={() => setDetail(customer.id)}
            />
          ))}
          <PageControls
            offset={offset}
            more={directory.data.hasMore}
            onChange={setOffset}
          />
        </>
      )}
    </Stack>
  );
}

function CustomerRecord({
  path,
  id,
  access,
  back,
}: {
  path: string;
  id: string;
  access: Access;
  back: () => void;
}) {
  const { t } = useTranslation();
  const data = useTenantQuery<ApiModels.CustomerDetails>(
    `${path}/customers/${id}`,
    true,
    15000,
  );
  const writable = access.hardware && Boolean(access.tenant & 131072);
  return (
    <Stack>
      <Button w="fit-content" variant="subtle" onClick={back}>
        {t("operationsBack")}
      </Button>
      <TenantFeedback error={data.error} />
      {data.isPending && <Text role="status">{t("loading")}</Text>}
      {data.isSuccess && (
        <>
          <Paper withBorder p="md">
            <Stack>
              <Group justify="space-between">
                <Title order={2} size="h3">
                  {data.data.customer.legalName}
                </Title>
                <Status active={data.data.active} />
              </Group>
              <Text>
                {data.data.customer.reference}
                {data.data.customer.tradingName &&
                  ` · ${data.data.customer.tradingName}`}
              </Text>
              <AddressView address={data.data.customer.address} />
              {[
                data.data.customer.contactName,
                data.data.customer.email,
                data.data.customer.phone,
              ]
                .filter(Boolean)
                .map((value) => (
                  <Text key={value}>{value}</Text>
                ))}
            </Stack>
          </Paper>
          {writable && data.data.active && (
            <>
              <CustomerForm path={`${path}/customers`} detail={data.data} />
              <ConfirmOperation
                path={`${path}/customers/${id}/deactivate`}
                title="operationsDeactivateCustomer"
                help="operationsCustomerDeactivateHelp"
              />
            </>
          )}
          {Boolean(access.tenant & 262144) && (
            <Sites path={path} access={access} customer={data.data} />
          )}
        </>
      )}
    </Stack>
  );
}

function SiteForm({
  route,
  detail,
  customer,
  options,
  access,
  onCreated,
}: {
  route: string;
  detail?: ApiModels.SiteDetails;
  customer?: ApiModels.CustomerDetails;
  options?: ApiModels.SiteSetupOptions;
  access: Access;
  onCreated?: (id: string) => void;
}) {
  const { t } = useTranslation();
  const [unit, setUnit] = useState("");
  const title = detail ? "operationsEditSite" : "operationsCreateSite";
  return (
    <details className={styles.disclosure}>
      <summary>{t(title)}</summary>
      <OperationForm
        path={detail ? `${route}/${detail.summary.id}` : route}
        title={t(title)}
        action={detail ? "personnelSave" : title}
        onSaved={
          onCreated
            ? async (response) => {
                onCreated(
                  ((await response.json()) as ApiModels.TenantReference).id,
                );
              }
            : undefined
        }
        values={(form) => {
          const site = {
            reference: field(form, "reference"),
            name: field(form, "name"),
            location: optional(form, "location"),
            address: addressValues(form),
          };
          return detail
            ? site
            : {
                site,
                customerId: customer?.id ?? field(form, "customerId"),
                establishmentId: unit || null,
                startsOn: optional(form, "startsOn"),
                establishmentAccess: form.has("scopeBoundary"),
              };
        }}
      >
        {!detail && !customer && (
          <NativeSelect
            name="customerId"
            label={t("operationsCustomer")}
            required
            data={[
              { value: "", label: t("tenantChoose") },
              ...(options?.customers ?? []).map((option) => ({
                value: option.id,
                label: `${option.reference} · ${option.legalName}`,
              })),
            ]}
          />
        )}
        <SimpleGrid cols={{ base: 1, xs: 2 }}>
          <TextInput
            name="reference"
            label={t("operationsSiteReference")}
            readOnly={!!detail}
            defaultValue={detail?.site.reference}
            maxLength={40}
            required
          />
          <TextInput
            name="name"
            label={t("operationsSiteName")}
            defaultValue={detail?.site.name}
            maxLength={160}
            required
          />
          <TextInput
            name="location"
            label={t("operationsLocation")}
            defaultValue={detail?.site.location ?? ""}
            maxLength={120}
          />
        </SimpleGrid>
        <AddressFields
          address={detail?.site.address ?? customer?.customer.address}
        />
        {!detail && Boolean(access.tenant & 4194304) && (
          <>
            <NativeSelect
              label={t("operationsEstablishment")}
              value={unit}
              onChange={(event) => setUnit(event.currentTarget.value)}
              data={[
                { value: "", label: t("operationsOptionalTarget") },
                ...(options?.establishments ?? []).map((option) => ({
                  value: option.id,
                  label: option.name,
                })),
              ]}
            />
            {unit && (
              <>
                <TextInput
                  type="date"
                  name="startsOn"
                  label={t("operationsEffectiveDate")}
                />
                {Boolean(access.tenant & 16) && (
                  <Checkbox
                    name="scopeBoundary"
                    label={t("operationsEstablishmentAccess")}
                  />
                )}
              </>
            )}
          </>
        )}
      </OperationForm>
    </details>
  );
}

export function Sites({
  path,
  access,
  customer,
}: {
  path: string;
  access: Access;
  customer?: ApiModels.CustomerDetails;
}) {
  const { t } = useTranslation();
  const [detail, setDetail] = useState<string>();
  const [search, setSearch] = useState("");
  const [establishment, setEstablishment] = useState("");
  const [state, setState] = useState("active");
  const [offset, setOffset] = useState(0);
  const query = new URLSearchParams({ search, offset: String(offset) });
  if (establishment) query.set("establishment", establishment);
  if (state) query.set("state", state);
  if (customer) query.set("customer", customer.id);
  const directory = useTenantQuery<ApiModels.SiteDirectory>(
    `${path}/sites?${query}`,
    !detail,
    15000,
  );
  const canCreate =
    access.hardware &&
    (access.tenant & (524288 | 65536)) === (524288 | 65536) &&
    (!customer || customer.active);
  const setup = useTenantQuery<ApiModels.SiteSetupOptions>(
    `${path}/sites/setup`,
    canCreate && !detail,
  );
  if (detail)
    return (
      <SiteRecord
        key={detail}
        path={path}
        id={detail}
        access={access}
        back={() => setDetail(undefined)}
      />
    );
  return (
    <Stack>
      <Title order={2} size="h3">
        {t(customer ? "operationsCustomerSites" : "operationsSites")}
      </Title>
      <FilterForm
        label="operationsSearchSites"
        onFilter={(form) => {
          setSearch(field(form, "search"));
          setEstablishment(field(form, "establishment"));
          setState(field(form, "state"));
          setOffset(0);
        }}
      >
        <SimpleGrid cols={{ base: 1, xs: 2 }}>
          <NativeSelect
            name="establishment"
            label={t("operationsEstablishment")}
            defaultValue={establishment}
            data={[
              { value: "", label: t("operationsAllEstablishments") },
              ...(directory.isSuccess ? directory.data.establishments : []).map(
                (unit) => ({ value: unit.id, label: unit.name }),
              ),
            ]}
          />
          <NativeSelect
            name="state"
            label={t("operationsStatus")}
            defaultValue={state}
            data={[
              { value: "", label: t("operationsAnyStatus") },
              { value: "active", label: t("operationsActive") },
              { value: "inactive", label: t("operationsInactive") },
            ]}
          />
        </SimpleGrid>
      </FilterForm>
      {canCreate && setup.isSuccess && (
        <SiteForm
          route={`${path}/sites`}
          customer={customer}
          options={setup.data}
          access={access}
          onCreated={setDetail}
        />
      )}
      <TenantFeedback error={directory.error ?? setup.error} />
      {directory.isPending && <Text role="status">{t("loading")}</Text>}
      {directory.isSuccess && (
        <>
          {!directory.data.sites.length && (
            <Text role="status">{t("operationsNoResults")}</Text>
          )}
          {directory.data.sites.map((site) => (
            <RecordCard
              key={site.id}
              name={site.name}
              detail={[
                site.reference,
                site.customerName,
                site.city,
                site.establishmentName,
              ]
                .filter(Boolean)
                .join(" · ")}
              active={site.active}
              open={() => setDetail(site.id)}
            />
          ))}
          <PageControls
            offset={offset}
            more={directory.data.hasMore}
            onChange={setOffset}
          />
        </>
      )}
    </Stack>
  );
}

function History({
  title,
  entries,
  today,
}: {
  title: string;
  entries: ApiModels.OperationalHistory[];
  today: string;
}) {
  const { t, i18n } = useTranslation();
  const formatter = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: "medium",
    timeZone: "UTC",
  });
  const date = (value: string) =>
    formatter.format(new Date(`${value}T00:00:00Z`));
  return (
    <Stack gap="xs">
      <Title order={3} size="h4">
        {t(title)}
      </Title>
      {!entries.length && <Text size="sm">{t("operationsNoHistory")}</Text>}
      {entries.map((entry) => (
        <Group key={`${entry.targetId}:${entry.startsOn}`} gap="xs">
          <Text size="sm">
            {entry.name} · {date(entry.startsOn)} –{" "}
            {entry.endsBefore
              ? date(entry.endsBefore)
              : t("personnelOpenEnded")}
          </Text>
          {entry.startsOn > today && (
            <Badge variant="default">{t("personnelState_planned")}</Badge>
          )}
        </Group>
      ))}
    </Stack>
  );
}

function DatedAssignment({
  path,
  title,
  label,
  today,
  options,
  help,
}: {
  path: string;
  title: string;
  label: string;
  today: string;
  options: { value: string; label: string }[];
  help?: string;
}) {
  const { t } = useTranslation();
  return (
    <details className={styles.disclosure}>
      <summary>{t(title)}</summary>
      <OperationForm
        path={path}
        title={t(title)}
        values={(form) => ({
          targetId: optional(form, "targetId"),
          startsOn: field(form, "startsOn"),
        })}
      >
        <SimpleGrid cols={{ base: 1, xs: 2 }}>
          <NativeSelect
            name="targetId"
            label={t(label)}
            data={[
              { value: "", label: t("operationsOptionalTarget") },
              ...options,
            ]}
          />
          <TextInput
            name="startsOn"
            type="date"
            label={t("operationsEffectiveDate")}
            min={today}
            defaultValue={today}
            required
          />
        </SimpleGrid>
        {help && <Text size="sm">{t(help)}</Text>}
      </OperationForm>
    </details>
  );
}

function SiteRecord({
  path,
  id,
  access,
  back,
}: {
  path: string;
  id: string;
  access: Access;
  back: () => void;
}) {
  const { t } = useTranslation();
  const route = `${path}/sites/${id}`;
  const detail = useTenantQuery<ApiModels.SiteDetails>(route, true, 15000);
  const data = detail.isSuccess ? detail.data : undefined;
  const permissions = Number(data?.permissions ?? 0);
  const canWrite = Boolean(data?.summary.active && access.hardware);
  const ops = useTenantQuery<ApiModels.SiteResponsibilityOptions>(
    `${route}/responsibility-options`,
    canWrite && Boolean(permissions & 4194304),
  );
  return (
    <Stack>
      <Button w="fit-content" variant="subtle" onClick={back}>
        {t("operationsBack")}
      </Button>
      <TenantFeedback error={detail.error ?? ops.error} />
      {detail.isPending && <Text role="status">{t("loading")}</Text>}
      {data && (
        <>
          <Paper withBorder p="md">
            <Stack>
              <Group justify="space-between">
                <Title order={2} size="h3">
                  {data.summary.name}
                </Title>
                <Status active={data.summary.active} />
              </Group>
              <Text>
                {data.summary.reference} · {data.summary.customerName}
              </Text>
              {workApprovalAvailable &&
                canWrite &&
                Boolean(access.tenant & 4) && (
                  <Text size="sm">
                    {t("workOfflineSite")} · {data.summary.id}
                  </Text>
                )}
              <AddressView address={data.site.address} />
              {data.site.location && <Text>{data.site.location}</Text>}
              {data.summary.establishmentName && (
                <Text>
                  {t("operationsEstablishment")} ·{" "}
                  {data.summary.establishmentName}
                </Text>
              )}
            </Stack>
          </Paper>
          {canWrite && Boolean(permissions & 524288) && (
            <SiteForm route={`${path}/sites`} detail={data} access={access} />
          )}
          {canWrite && Boolean(access.tenant & 524288) && (
            <ConfirmOperation
              path={`${route}/deactivate`}
              title="operationsDeactivateSite"
              help="operationsSiteDeactivateHelp"
            />
          )}
          <History
            title="operationsEstablishmentHistory"
            entries={data.establishments}
            today={data.businessDate}
          />
          {canWrite && data.canWithdrawEstablishmentAccess && (
            <ConfirmOperation
              path={`${route}/establishment/access/withdraw`}
              title="operationsWithdrawEstablishmentAccess"
              help="operationsWithdrawEstablishmentAccessHelp"
              confirmation="operationsConfirmAccessWithdrawal"
            />
          )}
          {ops.isSuccess && (
            <DatedAssignment
              path={`${route}/establishment`}
              title="operationsChangeEstablishment"
              label="operationsEstablishment"
              today={data.businessDate}
              help="operationsTransferNotice"
              options={ops.data.establishments.map((unit) => ({
                value: unit.id,
                label: unit.name,
              }))}
            />
          )}
          <History
            title="operationsMemberHistory"
            entries={data.responsibilities}
            today={data.businessDate}
          />
          {ops.isSuccess && (
            <DatedAssignment
              path={`${route}/responsibility`}
              title="operationsChangeMember"
              label="tenantAssignmentMember"
              today={data.businessDate}
              options={ops.data.memberships.map((member) => ({
                value: member.id,
                label: `${member.displayName} · ${member.id}`,
              }))}
            />
          )}
          <SiteActivities
            path={path}
            route={route}
            records={data.activities}
            canWrite={canWrite && Boolean(permissions & 8388608)}
            canChoose={Boolean(access.tenant & 1048576)}
          />
        </>
      )}
    </Stack>
  );
}

function SiteActivities({
  path,
  route,
  records,
  canWrite,
  canChoose,
}: {
  path: string;
  route: string;
  records: ApiModels.SiteActivity[];
  canWrite: boolean;
  canChoose: boolean;
}) {
  const { t, i18n } = useTranslation();
  const write = useTenantWrite();
  const [search, setSearch] = useState("");
  const catalog = useTenantQuery<ApiModels.ActivityDirectory>(
    `${path}/activities?${new URLSearchParams({ search })}`,
    canWrite && canChoose,
  );
  const enabled = new Set(
    records
      .filter((record) => !record.disabledAt)
      .map((record) => record.activityId),
  );
  const options = catalog.isSuccess
    ? catalog.data.activities.filter((record) => !enabled.has(record.id))
    : [];
  return (
    <Stack>
      <Title order={3} size="h4">
        {t("operationsSiteActivities")}
      </Title>
      {!records.length && <Text size="sm">{t("operationsNoActivities")}</Text>}
      <TenantFeedback
        error={write.error ?? catalog.error}
        saved={write.isSuccess}
      />
      {records.map((record) => (
        <Paper key={record.id} withBorder p="sm">
          <Stack gap="xs" align="start">
            <Text fw={600}>
              {record.name} · {record.reference}
            </Text>
            <Text size="sm">
              {t(
                record.disabledAt
                  ? "operationsUnavailable"
                  : "operationsAvailable",
              )}{" "}
              · {tenantDate(record.enabledAt, i18n.language, "UTC")}
              {record.disabledAt &&
                ` – ${tenantDate(record.disabledAt, i18n.language, "UTC")}`}
            </Text>
            {canWrite && !record.disabledAt && (
              <Button
                variant="light"
                onClick={() =>
                  write.mutate({
                    path: `${route}/activities/${record.activityId}`,
                    value: { available: false },
                  })
                }
              >
                {t("operationsRemoveActivity")}
              </Button>
            )}
          </Stack>
        </Paper>
      ))}
      {canWrite && canChoose && (
        <Paper withBorder p="md">
          <form
            onSubmit={(event) => {
              event.preventDefault();
              const activity = field(
                new FormData(event.currentTarget),
                "activity",
              );
              if (activity)
                write.mutate({
                  path: `${route}/activities/${activity}`,
                  value: { available: true },
                });
            }}
          >
            <Stack>
              <TextInput
                label={t("operationsSearchActivities")}
                maxLength={120}
                value={search}
                onChange={(event) => setSearch(event.currentTarget.value)}
              />
              <NativeSelect
                name="activity"
                label={t("operationsActivity")}
                required
                data={[
                  { value: "", label: t("tenantChoose") },
                  ...options.map((record) => ({
                    value: record.id,
                    label: `${record.activity.reference} · ${record.activity.name}`,
                  })),
                ]}
              />
              <Button type="submit" w="fit-content" loading={write.isPending}>
                {t("operationsAddActivity")}
              </Button>
            </Stack>
          </form>
        </Paper>
      )}
    </Stack>
  );
}

function ActivityForm({
  path,
  record,
}: {
  path: string;
  record?: ApiModels.ActivityRecord;
}) {
  const { t } = useTranslation();
  const title = record ? "operationsEditActivity" : "operationsCreateActivity";
  return (
    <details className={styles.disclosure}>
      <summary>{t(title)}</summary>
      <OperationForm
        path={record ? `${path}/${record.id}` : path}
        title={t(title)}
        action={record ? "personnelSave" : title}
        values={(form) => ({
          reference: field(form, "reference"),
          name: field(form, "name"),
          description: optional(form, "description"),
        })}
      >
        <SimpleGrid cols={{ base: 1, xs: 2 }}>
          <TextInput
            name="reference"
            label={t("operationsActivityReference")}
            defaultValue={record?.activity.reference}
            readOnly={!!record}
            maxLength={40}
            required
          />
          <TextInput
            name="name"
            label={t("operationsActivityName")}
            defaultValue={record?.activity.name}
            maxLength={120}
            required
          />
        </SimpleGrid>
        <Textarea
          name="description"
          label={t("operationsDescription")}
          defaultValue={record?.activity.description ?? ""}
          maxLength={400}
          autosize
        />
      </OperationForm>
    </details>
  );
}

export function Activities({ path, access }: { path: string; access: Access }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState("");
  const [inactive, setInactive] = useState(false);
  const [offset, setOffset] = useState(0);
  const route = `${path}/activities`;
  const catalog = useTenantQuery<ApiModels.ActivityDirectory>(
    `${route}?${new URLSearchParams({ search, includeInactive: String(inactive), offset: String(offset) })}`,
    true,
    15000,
  );
  const writable = access.hardware && Boolean(access.tenant & 2097152);
  return (
    <Stack>
      <Title order={2} size="h3">
        {t("operationsActivities")}
      </Title>
      <FilterForm
        onFilter={(form) => {
          setSearch(field(form, "search"));
          setInactive(form.has("inactive"));
          setOffset(0);
        }}
      >
        <Checkbox
          name="inactive"
          label={t("operationsIncludeInactive")}
          defaultChecked={inactive}
        />
      </FilterForm>
      {writable && <ActivityForm path={route} />}
      <TenantFeedback error={catalog.error} />
      {catalog.isPending && <Text role="status">{t("loading")}</Text>}
      {catalog.isSuccess && (
        <>
          {!catalog.data.activities.length && (
            <Text role="status">{t("operationsNoResults")}</Text>
          )}
          {catalog.data.activities.map((record) => (
            <Paper key={record.id} withBorder p="md">
              <Stack gap="xs">
                <Group justify="space-between">
                  <Title order={3} size="h4">
                    {record.activity.name}
                  </Title>
                  <Status active={record.active} />
                </Group>
                <Text>{record.activity.reference}</Text>
                {record.activity.description && (
                  <Text>{record.activity.description}</Text>
                )}
                {writable && record.active && (
                  <>
                    <ActivityForm path={route} record={record} />
                    <ConfirmOperation
                      path={`${route}/${record.id}/deactivate`}
                      title="operationsDeactivateActivity"
                      help="operationsActivityDeactivateHelp"
                    />
                  </>
                )}
              </Stack>
            </Paper>
          ))}
          <PageControls
            offset={offset}
            more={catalog.data.hasMore}
            onChange={setOffset}
          />
        </>
      )}
    </Stack>
  );
}

export function HomeSite({ path }: { path: string }) {
  const { t } = useTranslation();
  const data = useTenantQuery<ApiModels.EmployeeHomeSites>(path, true, 15000);
  return (
    <Stack>
      <Title order={3} size="h4">
        {t("operationsHomeSite")}
      </Title>
      <TenantFeedback error={data.error} />
      {data.isSuccess && (
        <>
          <History
            title="operationsHomeSiteHistory"
            entries={data.data.history}
            today={data.data.businessDate}
          />
          <DatedAssignment
            path={path}
            title="operationsChangeHomeSite"
            label="operationsSite"
            today={data.data.businessDate}
            options={data.data.sites.map((site) => ({
              value: site.id,
              label: `${site.reference} · ${site.name}`,
            }))}
          />
        </>
      )}
    </Stack>
  );
}
