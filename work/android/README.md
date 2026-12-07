<!--
SPDX-FileCopyrightText: NOASSERTION
SPDX-License-Identifier: AGPL-3.0-only
-->

# Android WORK qualification

The `io.secpal` candidate covers online tenant selection and authorized site reads at `https://android.product.preview.secpal.dev/`. Use the dedicated Samsung Galaxy XCover7 SM-G556B with stock Android 17 (API 37), assessed at build `CP2A.260605.016` and firmware `G556BXXSKFZK1`. Its independently verified hardware key used TEE for both attestation and KeyMint. StrongBox is unavailable on this device. The separate `grapheneos-pixel8-strongbox` profile retains the official GrapheneOS Pixel 8 boot key and locked `SelfSigned` state. Keep the Product Owner's productive Pixel 8 out of this exercise. [Hardware and administrative handoff](https://github.com/SecPal/secpal/issues/28#issuecomment-7483374647)

## Build and test

Use the Node version from `.node-version`, JDK 21, the checked Gradle wrapper and the Android SDK platform selected in `app/build.gradle`.

```sh
npm --prefix web ci
npm --prefix web run build:work
work/android/gradlew -p work/android :app:assembleRelease :app:assembleDebugAndroidTest
work/android/gradlew -p work/android :app:connectedDebugAndroidTest
work/android/build-verifier "$PWD/artifacts/android-attestation"
```

The release build produces an unsigned APK, version code `2026120702`, targeting API 36. Instrumentation exercises explicit profile selection, rejection of unavailable StrongBox and the signing operations when a TEE key is available. Remote attestation and the end-to-end TLS path require the actual qualification handset.

The JVM verifier runs only when submitting enrollment evidence. It uses the official [Android Key Attestation Verifier](https://github.com/android/keyattestation/tree/621149c4ebaeeea844d6f43098687c73c4d370a3) for the Android certificate format, chain and challenge. SecPal consumes the verified result and retains the evidence needed for approval and revocation. The verifier's pinned source supplies both current Google roots published by Android, the legacy RSA root (SHA-256 `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc`) and ECC Key Attestation CA1 (`6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0`). Check the published roots when updating the pin. The verifier requires hardware-enforced `GENERATED` origin, EC P-256, signing-only purpose and the SHA-256 and NONE digests. [Official roots](https://android.googleapis.com/attestation/root) · [Android chain and restriction guidance](https://developer.android.com/privacy-and-security/security-key-attestation)

The server refreshes the [official restriction list](https://android.googleapis.com/attestation/status) over HTTPS, rejects both `REVOKED` and `SUSPENDED` certificates across the presented chain and the configured anchor and denies endpoint authority when it cannot establish a fresh list. The [GrapheneOS attestation guide](https://grapheneos.org/articles/attestation-compatibility-guide) identifies the Pixel 8 boot key and explains the `SelfSigned` state.

OpenIddict handles OAuth authorization code and S256 PKCE. The Android app uses AppAuth with the system browser and a verified HTTPS App Link. SecPal uses OpenIddict's [RFC 8705 certificate-bound access tokens](https://documentation.openiddict.com/configuration/mutual-tls-authentication). Ordinary website sign-in uses the existing cookie and passkey flow. OpenIddict does not currently implement DPoP. A certificate-bound token uses the same native key that was verified at enrollment. The Android WebView receives only operation results. The native app keeps its access token in memory and requests a fresh sign-in at expiry.

## Prepare the protected installation

1. Use the authorized 840G11 handoff to preserve the completed tenant preview in a verified cold archive before reassigning its slot. Preserve its database, credentials, protected key material, exact artifact and configuration. Give Android a fresh database, origin, RP ID, identity keys and synthetic identities in the protected preview broker. Publish the exact checked qualification server and the static web build through the broker. Keep the separately built upstream-backed verifier beside the application in the preview artifact. Restore executable permission on the verifier launcher after extracting a workflow artifact. The preview runtime needs JDK 21 to launch it.
2. In the authorized administrative environment use the staged Android-only HTTPS route in the existing TLS proxy. Request an optional client certificate on this origin. Forward the leaf DER selected by the completed TLS handshake to the application over its protected Unix socket. The backend accepts `SecPal-Work-Client-Cert` only on the configured listener. The proxy must always discard caller-provided values and set the header from `{http.request.tls.client.certificate_der_base64}`. A missing TLS client certificate must yield an absent or empty header. Use the existing WireGuard and DNS boundaries. Repeat the handoff’s duplicate-header spoofing checks with and without a genuine client certificate on the activated route. [Caddy client authentication](https://caddyserver.com/docs/caddyfile/directives/tls)
3. Load these values through the protected preview configuration. Point `SECPAL_ANDROID_WORK_VERIFIER` at the installed verifier launcher. The Samsung profile pins the verified boot key `21f1b58b82167db4494530f9403191e74c6ed214454f44e6a00f7d0405274cff`, locked `VERIFIED` boot and both hardware levels at `TRUSTED_ENVIRONMENT`. The app uses the server-selected key generation profile. The server independently checks the evidence. The boot key identifies the verified-boot signing authority. Identify the individual endpoint by its fresh attested public key and explicit organizational approval. Certificate expiry and a seven-day evidence limit bound the exercise.

   | Protected setting | XCover7 qualification value |
   | --- | --- |
   | `SECPAL_ANDROID_WORK_ENABLED` | `1` |
   | `SECPAL_ANDROID_WORK_PROFILE` | `samsung-xcover7-tee` |
   | `SECPAL_ANDROID_WORK_SIGNER_SHA256` | `2a962cccfc6708cac088804703f11704cf0c2568b563d925c42957f58899f7d2` |
   | `SECPAL_ANDROID_WORK_APP_VERSION` | `2026120702` (exact) |
   | `SECPAL_ANDROID_WORK_MIN_OS_VERSION` | `170000` |
   | `SECPAL_ANDROID_WORK_MIN_PATCH_MONTH` | `202611` |
   | `SECPAL_ANDROID_WORK_MIN_VENDOR_PATCH` | `20261105` |
   | `SECPAL_ANDROID_WORK_MIN_BOOT_PATCH` | `20261105` |

4. Provision the preview's separate OAuth signer PFX, password file and raw 32-byte encryption key using `SECPAL_ANDROID_WORK_OAUTH_SIGNING_CERTIFICATE`, `SECPAL_ANDROID_WORK_OAUTH_SIGNING_PASSWORD_FILE` and `SECPAL_ANDROID_WORK_OAUTH_ENCRYPTION_KEY_FILE`. Keep these and the installation credentials outside the artifact. Apply migrations through 019 using the existing migration role and verify readiness. The runtime requires outbound HTTPS to the official attestation status endpoint.
5. Set up a synthetic personal identity and a current membership with `ReadSites` scoped to one active site. Set up a routine endpoint operator with an explicitly awarded tenant-wide `ManageMemberships` role and the existing qualified tenant authenticator pair. Record the participant and operator membership references. The installation administrator uses the existing qualified administrator authenticators for the first endpoint approval. Use the existing identity and tenant provisioning workflows and the isolated fixture in `tests/seed-android-work-preview.sql` for site data.

## Retest browser return on the existing Android preview

The [physical report](https://github.com/SecPal/secpal/issues/28#issuecomment-7484552942) recorded a verified App Link and an authorization response rendered in Chrome Custom Tabs and Samsung Internet. The browsers completed WebAuthn but did not dispatch the callback to the AppAuth receiver. The token exchange never started. Android's domain association and intent resolution establish which app can receive a link. The browser independently decides whether a navigation leaves its tab. AppAuth targets the selected browser package, and Chromium considers both an explicit browser target and the same-host navigation when deciding how to dispatch. The former asynchronous sign-in navigation gave the user no direct continuation gesture and the callback page had no return link. [AppAuth browser selection](https://github.com/openid/AppAuth-Android/blob/0.11.1/library/java/net/openid/appauth/AuthorizationService.java#L549-L576) · [Android App Link verification](https://developer.android.com/training/app-links/verify-applinks) · [Chromium external navigation](https://chromium.googlesource.com/chromium/src/+/main/components/external_intents/README.md)

1. After independent review and both workflows pass, update the active Android preview with the checked server and browser files. Retain the previous verifier and exact installed `io.secpal` APK version `2026120702`, signed APK SHA-256 `88d3ebadccb6e491888b2813d138884838865d5ddd1dbf472152a4c649d6164a` from source `0288414bd694f672b23ad95a29e4ae0a30b84157`. Verify the server/verifier digests before activating the pair. Keep the existing database, keys, authenticators, pending endpoint and preview origin.
2. Confirm that the Android-only TLS route still forwards the certificate from the completed handshake. Confirm access logging excludes `/work/oauth/authorize`, `/work/oauth/token`, `/work/sign-in` and `/work/android/callback` on this host. If access logging is enabled, use the existing proxy's path matcher and `log_skip`, or equivalent query redaction with request bodies and redirect headers excluded. Verify with a harmless sentinel and record the result without a real callback URL or token. [Caddy access log exclusion](https://caddyserver.com/docs/caddyfile/directives/log_skip)
3. Keep the endpoint pending. Begin a fresh sign-in in the app on the XCover7, complete the passkey prompt and tap **Continue to SecPal WORK**. The unchanged server redirect gives the browser a chance to open the app directly. If it displays the callback page, tap **Return to SecPal WORK** in that same tab. This sends the exact HTTPS callback through a package-restricted Android intent to the existing browsable receiver. State, PKCE and certificate binding still control whether the callback can open a session. [Chrome intent links](https://developer.chrome.com/docs/android/intents)
4. Verify that the app returns to its sign-in result, the server records exactly one redemption and one native session for the successful attempt, and business access remains denied before approval. Repeat in Chrome Custom Tabs and Samsung Internet using a new flow per attempt. Close a tab before return and exercise a delayed return after the two-minute code lifetime. With the browser in front, exercise activity recreation and process termination. A lost native transaction requires a fresh sign-in from the app. Record browser versions, automatic or tapped return, and redemptions/session counts without parameter values.
5. Continue the approved synthetic tenant and site exercise below. Keep the current endpoint key for this retest. The evidence and software changes leave factory reset and reinstall outside the retest scope.

## Sign and install

For a new native candidate, after independent security review accepts the exact revision and both CI workflows pass, use the isolated qualification signing key on 840G11. Verify the unsigned artifact's source SHA and digest against the exact checked build before signing. Keep the signer separate from the official WORK signing authority. Use the Android SDK `apksigner` to create the installable APK and verify its signing certificate. Record the full source SHA, unsigned and signed SHA-256 digests, signed certificate SHA-256, application ID and version code. The preview's verified App Link and attestation policy use the test certificate identity.

```sh
apksigner sign --ks "$WORK_QUALIFICATION_KEYSTORE" --out secpal-work-qualification.apk app-release-unsigned.apk
apksigner verify --verbose --print-certs secpal-work-qualification.apk
sha256sum secpal-work-qualification.apk
adb install secpal-work-qualification.apk
adb shell pm get-app-links io.secpal
```

## Physical exercise

1. Connect the dedicated XCover7 to the protected preview. Confirm the recorded APK digest and certificate, the verified exact App Link, the OS build and patch levels. In the native app choose **Enroll this device** and record the screen's endpoint reference and key fingerprint.
2. In a separate browser session at `/work/endpoint-approval`, use **First endpoint in an organization** and inspect the server-verified evidence for that reference and fingerprint. Check both TEE levels, hardware origin `GENERATED`, locked `VERIFIED` boot, the approved Samsung boot key, exact package, isolated signer, version and patch levels. Record the acceptance result with the deployment and source revision.
3. In the app sign in with the existing synthetic person's passkey in the system browser. Confirm that the endpoint shows pending approval and that site access is denied. Use the installation administrator's qualified security key to approve the exact reference, fingerprint and membership after independently confirming them. Refresh the native app's approval status and select the approved organization.
4. Open the allowed site. Confirm that the second synthetic site is absent. The automated site and tenant checks cover direct requests outside the authorized scope. Record the observed results without embedding tokens or personal data in the record.
5. Use routine approval under the selected tenant's scoped administrator account to suspend and then permanently revoke the endpoint for the target membership. Confirm that a subsequent native site request fails after each change. To retire a lost key across the installation, use the installation administrator's **Revoke a lost endpoint across this installation** with the independently confirmed endpoint reference and fingerprint. Exercise replacement by clearing this app's data on the dedicated handset and enrolling a new key after revocation. A factory reset requires explicit authorization for the dedicated XCover7 and is reserved for a physical recovery check that needs it. Confirm account recovery and Factory Reset Protection readiness before any reset. The productive Pixel 8 and other devices are outside that authorization. A new endpoint starts pending. Ordinary USER access remains available. Keep unrelated memberships and approved endpoints intact.
6. Verify sender constraints by exercising the same token with the authorized mTLS client and a client without its key as part of the isolated transport test. The browser request and a request bearing only caller-provided certificate or endpoint headers must fail. Keep copies of access tokens out of qualification records.

Record the actual outcomes and attach the proof and artifact identities to [Issue #28](https://github.com/SecPal/secpal/issues/28). [Issue #22](https://github.com/SecPal/secpal/issues/22) retains remaining physical and organizational criteria. This exercise uses synthetic data on one dedicated handset. Production WORK, general Android compatibility and organizational custody require separate evidence and authorization.
