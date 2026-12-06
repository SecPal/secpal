// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

import "@mantine/core/styles.css";
import {
  Anchor,
  AppShell,
  Button,
  Container,
  createTheme,
  Group,
  MantineProvider,
  NativeSelect,
  Paper,
  Stack,
  Text,
  ThemeIcon,
  Title,
  useMantineColorScheme,
  useComputedColorScheme,
} from "@mantine/core";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from "@tanstack/react-query";
import { AlertCircle, Check, KeyRound } from "lucide-react";
import createClient from "openapi-fetch";
import { createRoot } from "react-dom/client";
import { useTranslation } from "react-i18next";
import { BrowserRouter, Link, Route, Routes, useLocation } from "react-router";
import type { paths } from "./api.schema";
import { Administration, SetupIdentity, SignIn } from "./identity";
import { Recovery } from "./recovery";
import {
  PersonalTenants,
  TenantEstablishment,
  TenantHardware,
} from "./tenant-account";
import { PersonalEmployment } from "./personnel";
import { TenantWorkArea } from "./tenant-work";
import {
  PersonalAccount,
  UserAdministration,
  UserEnrollment,
} from "./user-identity";
import { i18n, isLanguage, languages, translations } from "./i18n";
import styles from "./main.module.css";

const theme = createTheme({
  primaryColor: "secpal",
  primaryShade: 7,
  autoContrast: true,
  colors: {
    secpal: [
      "#eff8ff",
      "#d8eeff",
      "#b9e2f9",
      "#86c8ee",
      "#6bb6e8",
      "#4c9ee0",
      "#398ed9",
      "#1d6fa5",
      "#175785",
      "#123f63",
    ],
    dark: [
      "#fafafa",
      "#d4d4d8",
      "#a1a1aa",
      "#71717a",
      "#52525b",
      "#3f3f46",
      "#18181b",
      "#09090b",
      "#060608",
      "#000000",
    ],
  },
  defaultRadius: "md",
  focusRing: "auto",
  fontFamily: "system-ui, sans-serif",
  headings: { fontFamily: "system-ui, sans-serif" },
});
const api = createClient<paths>();
const queryClient = new QueryClient();

function Preferences() {
  const { t, i18n } = useTranslation();
  const { colorScheme, setColorScheme } = useMantineColorScheme();
  const names = new Intl.DisplayNames([i18n.language], { type: "language" });

  return (
    <Group gap="sm" wrap="nowrap">
      <NativeSelect
        label={t("language")}
        size="sm"
        value={i18n.language}
        data={languages.map((language) => ({
          value: language,
          label: names.of(language) ?? language,
        }))}
        onChange={({ currentTarget: { value } }) => {
          if (isLanguage(value)) void i18n.changeLanguage(value);
        }}
      />
      <NativeSelect
        label={t("theme")}
        size="sm"
        value={colorScheme}
        data={[
          { value: "auto", label: t("system") },
          { value: "light", label: t("light") },
          { value: "dark", label: t("dark") },
        ]}
        onChange={({ currentTarget: { value } }) => {
          if (value === "auto" || value === "light" || value === "dark") {
            setColorScheme(value);
          }
        }}
      />
    </Group>
  );
}

function Installation() {
  const { t } = useTranslation();
  const { state } = useLocation();
  const status = useQuery({
    queryKey: ["installation"],
    queryFn: async ({ signal }) => {
      const { data } = await api.GET("/api/installation", { signal });
      if (!data) throw new Error("Installation status unavailable");
      return data;
    },
    retry: false,
    refetchInterval: (query) =>
      query.state.data?.identitySetupRequired ? 5000 : false,
  });
  const required = status.data?.identitySetupRequired;
  const Icon = status.isError
    ? AlertCircle
    : required === false
      ? Check
      : KeyRound;
  const heading = status.isPending
    ? t("loading")
    : status.isError
      ? t("unavailable")
      : required
        ? t("required")
        : t("complete");
  const detail = status.isError
    ? t("unavailableDetail")
    : required === undefined
      ? undefined
      : t(required ? "requiredDetail" : "completeDetail");

  return (
    <Stack gap="xl">
      {state?.userRevoked && <Text role="status">{t("userRevokeSaved")}</Text>}
      {state?.revoked && <Text role="status">{t("revocationSaved")}</Text>}
      <Stack gap="xs">
        <Title order={1} className={styles.title}>
          {t("title")}
        </Title>
        <Text className={styles.secondary} size="lg">
          {t("intro")}
        </Text>
      </Stack>
      <Paper withBorder p={{ base: "md", sm: "xl" }} className={styles.panel}>
        <Group align="flex-start" wrap="nowrap">
          <ThemeIcon
            size={44}
            variant="light"
            color={status.isError ? "red" : undefined}
          >
            <Icon size={22} aria-hidden="true" />
          </ThemeIcon>
          <Stack gap="sm">
            <Text size="sm" fw={600} className={styles.secondary}>
              {t("status")}
            </Text>
            <div role="status" aria-busy={status.isFetching}>
              <Title order={2} size="h3">
                {heading}
              </Title>
              {detail && <Text mt={6}>{detail}</Text>}
            </div>
            {!status.isError && required === true && <SetupIdentity />}
            {!status.isError && required === false && <SignIn />}
            {status.isError && (
              <Button
                variant="default"
                w="fit-content"
                onClick={() => void status.refetch()}
                disabled={status.isFetching}
              >
                {t("retry")}
              </Button>
            )}
          </Stack>
        </Group>
      </Paper>
    </Stack>
  );
}

function App() {
  const { t } = useTranslation();
  const colorScheme = useComputedColorScheme("light", {
    getInitialValueInEffect: false,
  });
  return (
    <AppShell>
      <header className={styles.header}>
        <Container size="md" className={styles.toolbar}>
          <Anchor
            component={Link}
            to="/"
            className={styles.brand}
            underline="never"
          >
            <img
              src={`/brand/logo-${colorScheme}.svg`}
              alt=""
              width={816}
              height={757}
            />
            <Text component="span" size="xl" fw={750}>
              SecPal
            </Text>
          </Anchor>
          <Preferences />
        </Container>
      </header>
      <AppShell.Main className={styles.main}>
        <Container size="md" className={styles.content}>
          <Routes>
            <Route path="/" element={<Installation />} />
            <Route path="/administration" element={<Administration />} />
            <Route path="/recovery" element={<Recovery />} />
            <Route
              path="/administration/tenants"
              element={<TenantEstablishment />}
            />
            <Route
              path="/account/employment"
              element={<PersonalEmployment />}
            />
            <Route path="/account/tenants" element={<PersonalTenants />} />
            <Route
              path="/account/tenants/security"
              element={<TenantHardware />}
            />
            <Route path="/work/:membershipId" element={<TenantWorkArea />} />
            <Route
              path="/administration/users"
              element={<UserAdministration />}
            />
            <Route
              path="/invite"
              element={<UserEnrollment purpose="invite" />}
            />
            <Route
              path="/account/recovery"
              element={<UserEnrollment purpose="recover" />}
            />
            <Route path="/account" element={<PersonalAccount />} />
            <Route
              path="*"
              element={
                <Stack align="flex-start">
                  <Title order={1}>{t("notFound")}</Title>
                  <Anchor component={Link} to="/">
                    {t("home")}
                  </Anchor>
                </Stack>
              }
            />
          </Routes>
        </Container>
      </AppShell.Main>
      <Container component="footer" size="md" pb="xl">
        <Anchor href="https://github.com/SecPal/secpal" size="sm" c="inherit">
          {t("source")}
        </Anchor>
      </Container>
    </AppShell>
  );
}

await translations;
createRoot(document.getElementById("root")!).render(
  <MantineProvider theme={theme} defaultColorScheme="auto">
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </MantineProvider>,
);
