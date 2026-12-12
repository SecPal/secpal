<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Android WORK qualification

The online `io.secpal` WORK path was physically qualified for the isolated [Android preview](https://android.product.preview.secpal.dev/) on a dedicated Samsung Galaxy XCover7 SM-G556B with stock Android 17 (API 37), assessed at build `CP2A.260605.016` and firmware `G556BXXSKFZK1`. Its hardware-generated key and attestation used TEE. The separate `grapheneos-pixel8-strongbox` profile retains the official GrapheneOS Pixel 8 boot key and locked `SelfSigned` state. [XCover7 qualification evidence](https://github.com/SecPal/secpal/issues/28#issuecomment-7487560574)

## Qualification record

- On the handset, remote attestation accepted a hardware-generated, non-exportable endpoint key with both security levels at TEE and locked verified boot. Chrome Custom Tabs and Samsung Internet completed the passkey flow, launched AppAuth and established a certificate-bound native session. Cancellation, stale return, activity recreation and process interruptions granted no new WORK session. The expired fallback opened AppAuth and the token exchange failed closed.
- The pending endpoint exposed no business scope. After explicit approval, the app selected the authorized synthetic tenant, listed the granted site and opened its details. Suspension denied the previously working site. Tenant and installation revocation withdrew authority. A fresh hardware key required a new enrollment and explicit approval. The previous revocation remained recorded and ordinary USER passkey access continued.
- Accepted automated coverage uses the same issued access token with its matching, missing or different client certificate. It also checks direct requests for unauthorized sites and tenants through the shared authorization layer. On the handset the unauthorized site was absent from the list. The physical exercise used only absent credentials and a dummy bearer for direct unbound requests. Native access tokens stayed in the release app.
- A guarded database fixture created only the named participant's synthetic membership in the isolated preview. The reviewed site seed granted `ReadSites` on one of two fixture sites. Platform and tenant approvers used the product flow to approve the exact endpoints. The membership fixture is exclusively qualification data setup.
- One operator facilitated the synthetic exercise. Productive use still requires independent organizational and custody evidence, the remaining recovery and backup exercises, and explicit activation authority. General Android compatibility and the separate GrapheneOS profile require their own physical evidence. [Issue #22](https://github.com/SecPal/secpal/issues/22)

| Retained component | Qualified identity |
| --- | --- |
| Installed APK | `io.secpal`, version code `2026120702`, source `0288414bd694f672b23ad95a29e4ae0a30b84157` |
| Signed APK SHA-256 | `88d3ebadccb6e491888b2813d138884838865d5ddd1dbf472152a4c649d6164a` |
| Isolated signing certificate SHA-256 | `2a962cccfc6708cac088804703f11704cf0c2568b563d925c42957f58899f7d2` |
| Verifier | Source `0288414bd694f672b23ad95a29e4ae0a30b84157`, archive SHA-256 `16204bbf8f79728292585c98d299da2b1149452059958d92272ae20864da0254` |

The accepted physical exercise ran against server revision `c02dcd48ff7c6389a922d5fe0d51823b81e55b75` with the temporary administrative logging override. [Deployment and physical PR evidence](https://github.com/SecPal/secpal/pull/29#issuecomment-7487561099)

## Build and test

Use the Node and native pnpm setup in the [development instructions](../../README.md#development), JDK 21, the checked Android Gradle wrapper and the SDK platform selected in `app/build.gradle`. The standalone verifier uses its own pinned wrapper for both the build and dependency inventory.

```sh
pnpm --dir web install --frozen-lockfile --ignore-scripts
pnpm --dir web run build:work
work/android/gradlew -p work/android :app:processReleaseMainManifest :app:assembleDebugAndroidTest
work/android/gradlew -p work/android :app:connectedDebugAndroidTest
work/android/build-verifier "$PWD/artifacts/android-attestation"
```

The Android workflow checks the merged release manifest and runs debug instrumentation. It covers AppAuth and explicit hardware profiles. The qualification server workflow also runs the logging and certificate-bound OAuth regressions on Chromium and PostgreSQL. Reuse the identified signed APK for server-only updates.

## Offline guard logbook qualification

Use the isolated Android qualification installation and synthetic accounts. The version pinned by that installation must match the new APK attestation. Record the previous qualified APK and endpoint references independently before enrolling a fresh qualification endpoint. Preserve any pending evidence when handling endpoint replacement.

In WORK device approval, verify the enrolled device, choose the offline logbook approval, bind the scope to the synthetic site, and set the qualification window. Entering zero withdraws that site's approval. The approved device prepares its snapshot over the existing certificate-bound transport. Active employment, memberships and effective role assignments at the approved site determine the initial roster. Set up two synthetic employees with independently assigned, discoverable ES256 credentials. The initial local method uses [YubiKit 3.4.0](https://github.com/Yubico/yubikit-android/tree/3.4.0), licensed Apache-2.0. The native authenticator PIN prompt is authorized for this isolated qualification.

Exercise A → B → A with both radios disconnected and NFC available. Include USB-C, rejected credentials, cancellation, an unsent draft and an explicitly submitted ordinary entry. The authorized site reader can see ordinary pending entries at the same site. The predecessor's session, draft and held records are private. Reconnect with the other employee active or signed out. Verify that the server records the original author and returns the same receipt for an exact retry.

Provision twelve hours of modeled use within the explicitly approved qualification window. Exercise process death in the same boot, expiry, an observed credential or approval withdrawal, and rollback of only the encrypted app files. The grant deadline uses Android elapsed time and the boot count. The hardware-backed key protecting the active authority rotates on replacement and is removed after an authoritative denial. Pending evidence uses a different key. Test an offline reboot and show that the device requires online approval refresh before resuming protected work. Verify sealed outbox survival separately. The clock model assumes an intact Android installation and Keystore.

For [confidential offline reporting](../../docs/guard-logbook.md#confidential-reporting-while-disconnected), use the same qualified credential and storage path. Check both named routes and preserve the device whenever a routing or authority change prevents reconciliation. Ordinary reviewers have no confidential disposition authority.

The handset retains the original event time, local wall-clock capture and a bounded capture interval. The server appends accepted evidence in its current receipt order. New submissions received after authority expiry, with inconsistent clock evidence, without current authority, or in conflict remain sealed on the endpoint. A valid retry can recover a previously committed receipt while current authorization remains valid. Ordinary upload has no authority to disposition a held record.

The qualification server validates endpoint and personal signatures before using the transaction-scoped guard-logbook policies. PostgreSQL then restricts the transaction to its approved site and original author. Its runtime role trusts the application process for transport and signature verification. The v3 evidence document commits to the original signed payload, signatures and public verification material alongside the existing author, endpoint, content and receipt fields. The independent evidence verifier checks that the signed payload and append-only display record agree.

The JVM verifier runs only when submitting enrollment evidence. It uses the official [Android Key Attestation Verifier](https://github.com/android/keyattestation/tree/621149c4ebaeeea844d6f43098687c73c4d370a3) for the Android certificate format, chain and challenge. SecPal consumes the verified result and retains the evidence needed for approval and revocation. The verifier's pinned source supplies both current Google roots published by Android, the legacy RSA root (SHA-256 `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc`) and ECC Key Attestation CA1 (`6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0`). Check the published roots when updating the pin. The verifier requires hardware-enforced `GENERATED` origin, EC P-256, signing-only purpose and the SHA-256 and NONE digests. [Official roots](https://android.googleapis.com/attestation/root) · [Android chain and restriction guidance](https://developer.android.com/privacy-and-security/security-key-attestation)

The server refreshes the [official restriction list](https://android.googleapis.com/attestation/status) over HTTPS, rejects both `REVOKED` and `SUSPENDED` certificates across the presented chain and the configured anchor and denies endpoint authority when it cannot establish a fresh list. The [GrapheneOS attestation guide](https://grapheneos.org/articles/attestation-compatibility-guide) identifies the Pixel 8 boot key and explains the `SelfSigned` state.

OpenIddict handles OAuth authorization code and S256 PKCE. The Android app uses AppAuth with the system browser and a verified HTTPS App Link. SecPal uses OpenIddict's [RFC 8705 certificate-bound access tokens](https://documentation.openiddict.com/configuration/mutual-tls-authentication). Ordinary website sign-in uses the existing cookie and passkey flow. OpenIddict does not currently implement DPoP. A certificate-bound token uses the same native key that was verified at enrollment. The Android WebView receives only operation results. The native app keeps its access token in memory and requests a fresh sign-in at expiry.

## Static NFC qualification

Run this exercise on the dedicated XCover7 with the reviewed qualification build and isolated synthetic installation. Standard WORK remains available through its existing passkey methods. The employer must explicitly enable static NFC for the attested shared endpoint and its synthetic site. Each employee also needs an active membership, an employment link, site permissions and personal approval for the endpoint. Offline requires the existing bounded site approval.

Use the browser's WORK device approval screen to enable static NFC and prepare an assignment for an eligible employee. Confirm the exact action with the approved tenant hardware authenticator. On the named handset, start the pending assignment and present the employee's dedicated badge. Verify the resulting assignment in the browser before handing it to the employee. The pending assignment expires and is usable once on that handset while the issuing authority remains valid. Suspend or permanently revoke through the same browser screen. For replacement, revoke the old assignment before scanning the replacement. Assign a recovered badge to a new employee only under the employer's authorized issuance policy. Before moving the endpoint’s badge policy to a different site, withdraw its approvals for employees with issued badges or revoke those badge assignments.

For at least one badge-only employee, have the installation administrator verify the identity and create the existing enrollment invitation. Keep personal enrollment pending. After the tenant enables badges, add the membership, link the employee, assign an ordinary role scoped to the site, and give personal endpoint approval. Complete badge assignment on the handset. Verify the employee can work while the personal account remains pending and has no passkey. The separate personal enrollment still requires its usual verified passkey ceremony.

Online badge sessions can use the assigned site, read and create ordinary logbook entries, correct their own entries, and read ordinary history when the role grants each action. Evidence export, confidential access to others’ records, and privileged actions use the existing stronger personal authentication. Offline badge sessions cover ordinary logbook work only. After an offline FIDO2 employee seals a confidential report, switch to a badge and check that neither the named routes nor any private pending status, original or draft appears. Repeat with the same employee using a separately approved badge. Confirm ordinary pending visibility and return to FIDO2 with fresh personal verification.

The initial reader accepts seven-byte NFC-A identifiers with no chip-model check. Verify dedicated **NTAG213** and **MIFARE Ultralight EV1** stock. Throughout the exercise, use two independently assigned badges and an unassigned control. Leave deployed patrol checkpoint tags untouched. Record the exact reviewed commit, CI artifact, APK and server identity, endpoint attestation, device build, tag models, and outcome. Keep raw tag identifiers and enrollment or session material outside any qualification record or export.

| Exercise | Verify |
| --- | --- |
| Policy and issuance | Default denial, exact hardware confirmation, one-shot assignment, unapproved endpoint and employee denial, duplicate assignment rejection, and no authority at another site, tenant, USER, management or recovery. |
| Online and offline login | Explicit tap in a fresh native prompt for each model, cancellation, invalid and unassigned media, A → B → A and mixed permitted NFC/FIDO2. Record elapsed time from initiating sign-in to the usable site or logbook, including PIN or touch when applicable. Retain the prior complete FIDO2 measurements of 19–20 seconds over NFC and 38 seconds over USB-C with the workstation unplug included as comparison. |
| Ordinary operations and isolation | Equivalent site logbook read and create permissions under the same effective role. An authorized successor sees ordinary shared pending entries, while drafts, personal totals and held evidence stay private. Verify original actor, request identity, method and one receipt after reconnection. |
| Withdrawal and custody | Suspend, resume, revoke and replace. Verify existing online sessions fail on their next protected request after withdrawal. After the handset observes changed authority, verify old sessions, grants and copied app data cannot restore withdrawn access. A disconnected endpoint can use its lastly issued authority only within the original time limit. Reconfirm elapsed expiry, same-boot fresh sign-in, offline reboot lock, reconnect and authorized review of held evidence. |

Static NFC records observed presentation of a copyable identifier on the qualified handset. Its offline evidence carries the endpoint signature and credential provenance. Independent cryptographic proof of personal possession, personal verification and cloning or relay resistance are absent. Review packages must reflect those assurance properties.

## Prepare a fresh isolated preview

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

## Verify the logging correction on 840G11

The Android qualification server sets `Microsoft.AspNetCore.Http.Result.RedirectResult` to Warning. ASP.NET Core otherwise logs the complete redirect destination at Information. The qualification server keeps the existing hosting diagnostics and OpenIddict restrictions. Ordinary application Information diagnostics remain available. [ASP.NET Core redirect implementation](https://github.com/dotnet/aspnetcore/blob/v11.0.0/src/Http/Http.Results/src/RedirectHttpResult.cs)

1. Verify the corrected server's reviewed source and archive digest and publish it to the existing protected Android preview using the broker. Keep the existing verifier, signed APK, database, users, authenticators, endpoint approval and revocation records, and installation credentials. Remove the temporary `RedirectResult` administrative override as part of activating the corrected server. Confirm the override is absent from the effective slot configuration and readiness returns HTTP 204. Keep any rollback to the earlier server paired with its administrative protection.
2. Keep proxy access logging disabled for the four OAuth paths `/work/oauth/authorize`, `/work/sign-in`, `/work/android/callback` and `/work/oauth/token`. If access logging is enabled on the host, use path-specific exclusion such as Caddy's `log_skip`. Keep OAuth query strings, request bodies, authorization and cookie headers, and redirect destinations out of proxy logs, including diagnostic capture. Keep the existing Android-only TLS forwarding and network boundaries. [Caddy access log exclusion](https://caddyserver.com/docs/caddyfile/directives/log_skip)
3. Use an unauthenticated authorization request for the enrolled synthetic endpoint with the registered redirect URI, a syntactically valid S256 challenge, and a fresh dummy state. Confirm HTTP 302 to `/work/sign-in` and presence of the dummy state in its Location header. Probe the sign-in GET and callback GET with distinct harmless sentinels. The callback probe uses dummy code and state and the configured issuer. Probe the token POST with distinct dummy query and form markers and no TLS client key. Confirm the sign-in and callback respond and the token request is rejected.
4. Search the application and proxy log windows for all sentinels without printing matching lines. Record only the source and artifact identity, absence of the override, response statuses and match counts. The expected count is zero in both places. Keep existing application operational diagnostics visible. The logging check uses no real OAuth parameters, native token export, reinstall, device reset or repeat of the physical exercise.

## Sign and install

For a new native candidate, after independent security review accepts the exact revision and both CI workflows pass, use the isolated qualification signing key on 840G11. Verify the unsigned artifact's source SHA and digest against the exact checked build before signing. Keep the signer separate from the official WORK signing authority. Use the Android SDK `apksigner` to create the installable APK and verify its signing certificate. Record the full source SHA, unsigned and signed SHA-256 digests, signed certificate SHA-256, application ID and version code. The preview's verified App Link and attestation policy use the test certificate identity.

```sh
apksigner sign --ks "$WORK_QUALIFICATION_KEYSTORE" --out secpal-work-qualification.apk app-release-unsigned.apk
apksigner verify --verbose --print-certs secpal-work-qualification.apk
sha256sum secpal-work-qualification.apk
adb install secpal-work-qualification.apk
adb shell pm get-app-links io.secpal
```
