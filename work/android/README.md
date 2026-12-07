<!--
SPDX-FileCopyrightText: NOASSERTION
SPDX-License-Identifier: AGPL-3.0-only
-->

# Android WORK qualification

The candidate is `io.secpal` for the protected `android.product.preview.secpal.dev` installation. It covers online tenant selection and authorized site reads. The qualification policy accepts StrongBox on a locked Pixel 8 running the official GrapheneOS release. Evaluate WebAuthn and verified Android App Links with the browser and credential provider actually installed on the device. Standard Android support, corporate custody, productive activation and official APK publication require separate evidence and authorization. Track those requirements in [Issue #22](https://github.com/SecPal/secpal/issues/22).

## Build and test

Use the Node version from `.node-version`, JDK 21, the checked Gradle wrapper and the Android SDK platform selected in `app/build.gradle`.

```sh
npm --prefix web ci
npm --prefix web run build:work
work/android/gradlew -p work/android :app:assembleRelease :app:assembleDebugAndroidTest
work/android/gradlew -p work/android :app:connectedDebugAndroidTest
work/android/build-verifier "$PWD/artifacts/android-attestation"
```

The release build produces an unsigned APK. The instrumentation suite can check fail-closed key generation on Android without StrongBox. A hardware run checks that a StrongBox key can perform the operation used by native TLS. Remote policy, trust-chain and operational qualification require the server and the actual device.

The JVM verifier runs only when submitting enrollment evidence. It uses the official [Android Key Attestation Verifier](https://github.com/android/keyattestation/tree/621149c4ebaeeea844d6f43098687c73c4d370a3) for the Android certificate format, chain and challenge. SecPal consumes the verified result and retains the evidence needed for approval and revocation. The verifier's pinned source supplies the Google roots. Review published root transitions before moving the pin and test each intended anchor. The server refreshes the [official restriction list](https://android.googleapis.com/attestation/status) over HTTPS and denies endpoint authority when it cannot establish a fresh list. The [GrapheneOS attestation guide](https://grapheneos.org/articles/attestation-compatibility-guide) identifies the Pixel 8 boot key and explains the `SelfSigned` state.

OpenIddict handles OAuth authorization code and S256 PKCE. The Android app uses AppAuth with the system browser and a verified HTTPS App Link. SecPal uses OpenIddict's [RFC 8705 certificate-bound access tokens](https://documentation.openiddict.com/configuration/mutual-tls-authentication). Ordinary website sign-in uses the existing cookie and passkey flow. OpenIddict does not currently implement DPoP. A certificate-bound token uses the same native key that was verified at enrollment. The Android WebView receives only operation results. The native app keeps its access token in memory and requests a fresh sign-in at expiry.

## Prepare the protected installation

1. Reuse an isolated product slot under the protected preview broker. Confirm its owner and use its own database, origin, RP ID, identity keys and synthetic identities. Publish the exact checked qualification server and the static web build through the broker. Keep the separately built upstream-backed verifier beside the application in the preview artifact. Restore executable permission on the verifier launcher after extracting a workflow artifact. The preview runtime needs JDK 21 to launch it.
2. In the authorized administrative environment configure the existing TLS proxy to request an optional client certificate for this HTTPS origin. Forward the leaf DER selected by the completed TLS handshake to the application over its protected Unix socket. The backend accepts `SecPal-Work-Client-Cert` only on the configured listener. The proxy must always discard caller-provided values and set the header from `{http.request.tls.client.certificate_der_base64}`. A missing TLS client certificate must yield an absent or empty header. Use the existing WireGuard and DNS boundaries. This change requires verification at the proxy before exposing the capability. [Caddy client authentication](https://caddyserver.com/docs/caddyfile/directives/tls)
3. Set `SECPAL_ANDROID_WORK_ENABLED=1` only for this qualification build with the configured HTTPS identity origin and socket. Point `SECPAL_ANDROID_WORK_VERIFIER` at the installed verifier launcher. Set `SECPAL_ANDROID_WORK_SIGNER_SHA256` to the isolated APK signer in hex. Configure `SECPAL_ANDROID_WORK_MIN_APP_VERSION`, `SECPAL_ANDROID_WORK_MIN_OS_VERSION`, `SECPAL_ANDROID_WORK_MIN_PATCH_MONTH` (`YYYYMM`), `SECPAL_ANDROID_WORK_MIN_VENDOR_PATCH` and `SECPAL_ANDROID_WORK_MIN_BOOT_PATCH` (both `YYYYMMDD`). Use approved minimums for the actual test device. Certificate expiry and a seven-day evidence limit bound this exercise.
4. Provision the preview's separate OAuth signer PFX, password file and raw 32-byte encryption key using `SECPAL_ANDROID_WORK_OAUTH_SIGNING_CERTIFICATE`, `SECPAL_ANDROID_WORK_OAUTH_SIGNING_PASSWORD_FILE` and `SECPAL_ANDROID_WORK_OAUTH_ENCRYPTION_KEY_FILE`. Keep these and the installation credentials outside the artifact. Apply migration 018 through the existing migration role and verify readiness. The runtime requires outbound HTTPS to the official attestation status endpoint.
5. Set up a synthetic personal identity and a current membership with `ReadSites` scoped to one active site. Set up a routine endpoint operator with an explicitly awarded tenant-wide `ManageMemberships` role and the existing qualified tenant authenticator pair. Record the participant and operator membership references. The installation administrator uses the existing qualified administrator authenticators for the first endpoint approval. Use the existing identity and tenant provisioning workflows and the isolated fixture in `tests/seed-android-work-preview.sql` for site data.

## Sign and install

On 840G11 use a dedicated qualification signing key in local custody. Verify the unsigned artifact's source SHA and digest against the exact checked build before signing. Keep the signer separate from the official WORK signing authority. Use the Android SDK `apksigner` to create the installable APK and verify its signing certificate. Record the full source SHA, unsigned and signed SHA-256 digests, signed certificate SHA-256, application ID and version code. The preview's verified App Link and attestation policy use the test certificate identity.

```sh
apksigner sign --ks "$WORK_QUALIFICATION_KEYSTORE" --out secpal-work-qualification.apk app-release-unsigned.apk
apksigner verify --verbose --print-certs secpal-work-qualification.apk
sha256sum secpal-work-qualification.apk
adb install secpal-work-qualification.apk
adb shell pm get-app-links io.secpal
```

## Physical exercise

1. Connect the Pixel 8 to the protected preview. Confirm the recorded APK digest and certificate, the verified exact App Link, the OS build and patch levels. In the native app choose **Enroll this device** and record the screen's endpoint reference and key fingerprint.
2. In a separate browser session at `/work/endpoint-approval`, use **First endpoint in an organization** and inspect the server-verified evidence for that reference and fingerprint. Check StrongBox, the locked bootloader, the official Pixel 8 GrapheneOS key, the isolated signer, the exact version and patch levels. Record the acceptance result with the deployment and source revision.
3. In the app sign in with the existing synthetic person's passkey in the system browser. Confirm that the endpoint shows pending approval and that site access is denied. Use the installation administrator's qualified security key to approve the exact reference, fingerprint and membership after independently confirming them. Refresh the native app's approval status and select the approved organization.
4. Open the allowed site. Confirm that the second synthetic site is absent. The automated site and tenant checks cover direct requests outside the authorized scope. Record the observed results without embedding tokens or personal data in the record.
5. Use routine approval under the selected tenant's scoped administrator account to suspend and then permanently revoke the endpoint for the target membership. Confirm that a subsequent native site request fails after each change. To retire a lost key across the installation, use the installation administrator's **Revoke a lost endpoint across this installation** with the independently confirmed endpoint reference and fingerprint. Exercise a fresh enrollment on separately qualified hardware, or clear this app's data and enroll a new key after the old endpoint has been revoked. A new endpoint starts pending. Ordinary USER access remains available. Keep unrelated memberships and approved endpoints intact.
6. Verify sender constraints by exercising the same token with the authorized mTLS client and a client without its key as part of the isolated transport test. The browser request and a request bearing only caller-provided certificate or endpoint headers must fail. Keep copies of access tokens out of qualification records.

Record the actual outcomes and attach the proof and artifact identities to [Issue #28](https://github.com/SecPal/secpal/issues/28). [Issue #22](https://github.com/SecPal/secpal/issues/22) retains remaining physical and organizational criteria. A run with a personal device and synthetic data does not establish a general BYOD policy or productive custody.
