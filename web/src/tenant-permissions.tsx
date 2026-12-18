// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Checkbox, Fieldset, List, Stack } from "@mantine/core";
import { useTranslation } from "react-i18next";
import { dutyPermissions } from "./duty-translations";
import { permissions } from "./tenant-client";

export function readPermissions(form: FormData) {
  function mask(name: string) {
    return form.getAll(name).reduce((n, value) => n + Number(value), 0);
  }
  return { permissions: mask("permission"), dutyPermissions: mask("duty") };
}

export function PermissionFields({ field = false }: { field?: boolean }) {
  const { t } = useTranslation();
  return (
    <Fieldset legend={t("tenantRolePermissions")}>
      <Stack gap="xs">
        {permissions
          .filter(([value]) => !field || value >= 2 ** 24)
          .map(([value, label]) => (
            <Checkbox
              name="permission"
              value={value}
              label={t(label)}
              key={value}
            />
          ))}
        {dutyPermissions.map((name, i) => (
          <Checkbox name="duty" key={name} value={1 << i} label={t(name)} />
        ))}
      </Stack>
    </Fieldset>
  );
}

export function PermissionList({
  mask,
  duty = 0,
}: {
  mask: number;
  duty?: number | string;
}) {
  const { t } = useTranslation();
  return (
    <List>
      {permissions
        .filter(([value]) => Boolean(BigInt(value) & BigInt(mask)))
        .map(([value, name]) => (
          <List.Item key={value}>{t(name)}</List.Item>
        ))}
      {dutyPermissions.map(
        (name, i) =>
          Boolean(Number(duty) & (1 << i)) && (
            <List.Item key={name}>{t(name)}</List.Item>
          ),
      )}
    </List>
  );
}
