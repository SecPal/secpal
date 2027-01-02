// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Text } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { guardPermissions } from "./guard-client";
import { useTranslation } from "react-i18next";
import {
  apiRequest,
  apiWrite,
  IdentityError,
  IdentityFeedback,
} from "./identity-client";

export const workApprovalAvailable =
  window.location.hostname === "android.product.preview.secpal.dev";

export function useTenantQuery<T>(
  path: string,
  enabled = true,
  refresh?: number,
) {
  return useQuery({
    queryKey: ["tenant", path],
    queryFn: async ({ signal }) =>
      (await (await apiRequest(path, { signal })).json()) as T,
    enabled,
    gcTime: 0,
    retry: false,
    refetchInterval: refresh,
  });
}

export function useTenantWrite(success?: () => void) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ path, value }: { path: string; value?: unknown }) =>
      apiWrite(path, value),
    onSuccess: success,
    onSettled: async () => {
      await client.invalidateQueries({ queryKey: ["tenant"] });
    },
  });
}

export function TenantFeedback({
  error,
  saved,
  reviewEvidence = false,
}: {
  error: Error | null;
  saved?: boolean;
  reviewEvidence?: boolean;
}) {
  const { t } = useTranslation();
  const reasons = {
    authority_approval: "tenantAuthorityDenied",
    work_endpoint: "tenantDeniedEndpoint",
    membership: "tenantDeniedMembership",
    permission: "tenantDeniedPermission",
    hardware: "tenantHardwareUnverified",
    delegation: "tenantDeniedDelegation",
    target: "tenantDeniedTarget",
    establishment: "tenantDeniedEstablishment",
  };
  if (error instanceof IdentityError && error.status === 403) {
    const key = Object.hasOwn(reasons, error.reason ?? "")
      ? reasons[error.reason as keyof typeof reasons]
      : "tenantDeniedPermission";
    return (
      <Alert role="alert" color="orange">
        {t(key)}
      </Alert>
    );
  }
  if (error instanceof IdentityError && [400, 409].includes(error.status)) {
    return (
      <Alert role="alert" color="orange">
        {t(
          error.status === 409
            ? reviewEvidence
              ? "personnelReviewEvidenceAgain"
              : "personnelConflict"
            : "tenantInvalid",
        )}
      </Alert>
    );
  }
  if (error)
    return <IdentityFeedback error={error} expired={t("userSignInRequired")} />;
  if (saved) return <Text role="status">{t("tenantSaved")}</Text>;
  return null;
}

export const permissions = [
  [1, "tenantProfileRead"],
  [2, "tenantProfileWrite"],
  [4, "tenantMembershipManage"],
  [8, "tenantRoleManage"],
  [16, "tenantAssignmentManage"],
  [32, "personnelReadOrganization"],
  [64, "personnelManageOrganization"],
  [128, "personnelReadEmployees"],
  [256, "personnelManageEmployees"],
  [512, "personnelReadEmployment"],
  [1024, "personnelManageEmployment"],
  [2048, "personnelReadQualifications"],
  [4096, "personnelManageQualifications"],
  [8192, "personnelLinkPermission"],
  [16384, "personnelPersonalPermission"],
  [32768, "personnelVerifyQualifications"],
  [65536, "operationsReadCustomers"],
  [131072, "operationsManageCustomers"],
  [262144, "operationsReadSites"],
  [524288, "operationsManageSites"],
  [1048576, "operationsReadActivities"],
  [2097152, "operationsManageActivities"],
  [4194304, "operationsManageAssignments"],
  [8388608, "operationsManageSiteActivities"],
  ...guardPermissions,
  [2 ** 41, "equipment41"],
  [2 ** 42, "equipment42"],
  [2 ** 43, "equipment43"],
  [2 ** 44, "equipment44"],
  [2 ** 45, "equipment45"],
  [2 ** 46, "equipment46"],
  [2 ** 47, "equipment47"],
  [2 ** 48, "equipment48"],
  [2 ** 49, "equipment49"],
  [2 ** 50, "equipment50"],
  [2 ** 51, "equipment51"],
  [2 ** 52, "equipment52"],
] as const;

export const states = {
  active: "tenantActive",
  employment: "personnelAssignmentEmploymentInactive",
  locked: "tenantLocked",
  review: "tenantMembershipReview",
  suspended: "tenantSuspended",
  revoked: "tenantRevoked",
  expired: "tenantExpired",
  future: "tenantFuture",
  inactive: "tenantInactive",
} as const;

export function tenantDate(value: string, language: string, timeZone?: "UTC") {
  const formatted = new Intl.DateTimeFormat(language, {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone,
  }).format(new Date(value));
  return timeZone ? `${formatted} ${timeZone}` : formatted;
}
