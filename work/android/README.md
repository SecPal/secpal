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

## Disconnected duty declaration candidate

The earlier online qualification covers its recorded build and scope only. Use synthetic workers on an approved isolated deployment. Before any handset change, follow the signing and installation preflight below. Match the candidate source revision, APK digest, code and approved signing identity. Check for pending originals on the existing registration first.

### Current checks

Build code `2026121718` distinguishes an unfinished personal offline sign-in from an unavailable sign-in. In German and English, disconnect the approved test handset and close the personal sign-in dialog without completing it. Check the message on the sign-in screen and when continuing a draft. It must not identify a credential, suggest a cause or prompt a network retry. Use the packaged bridge tests for both rejection codes. Return to a valid notice list during a delayed refresh. Check that the progress message is visible and confirmation stays unavailable until the list is checked again. Verify that an unchanged list restores the review and a changed list requires reassessment.

Build code `2026121714` adds selection of a pending local movement for an ordinary journal action. Prepare a general book with movement journaling enabled and a checklist with an entry rule. Record a movement and select its **Pending on this device** option. Check that the summary describes matching after synchronization. Transfer the declaration first, verify the open task, then transfer the movement and match it twice. Confirm a single equipment entry and the same link. Repeat with a different book and with ambiguous stock. Neither may offer the local movement. Confirm that the independent report and open matter rules remain in force.

Build code `2026121713` places the decision, scope, incomplete checks, stock observations, planned actions and offline transfer limit at the top of the review. Compare the numbers with the detailed checks before confirming. The packaged test uses a simulated bridge. Check the same flow on the handset during offline qualification.

Build code `2026121712` requires reassessment of changed or removed checklist answers when resuming an authorized draft. In the packaged client test, verify that a changed reporting purpose retains the observation, clears the optional report selection and blocks review until removed answers are resolved. Exercise the transfer from an online draft on the handset separately.

Build code `2026121717` adds cleanup of withheld duty statuses. With an approved endpoint, prepare a synthetic withheld receipt. Restart while disconnected. Verify that pending originals, photo-only closures, unresolved cases and held cases remain protected. After independent final erasure, prepare again while signed out. Only an exact one-way reference in the matching live device and site response may remove a local status. Interrupt the reply and retry. Repeat under a different registration and check isolation. The native test uses simulated responses. Verify the actual maintenance and restore cycle separately with the matching server and migration 070.

Build code `2026121716` adds a personal receipt extract and reasoned amendments. Run `OfflineStartupTest.dutyHistoryRequiresOwnGrantAndThePreparedChangeHead` in the separate test package. Prepare A with duty read and amendment permission alone in addition to the required site and logbook access. Use an archived and a site-wide source. Disconnect and sign in personally. Verify a correction, supplement and cancellation on different originals. Check the separate expiry of stock access, amendment permission and history. Switch to B and check absence of A’s private receipts. Interrupt the reply, retry after restart and compare the signed request and resulting receipt. Concurrent changes require review. Check the current extract after preparation. The packaged browser test simulates the native bridge. The integration fixture enters after personal proof verification. Neither qualifies a handset, a hardware credential or background scheduling.

Build code `2026121715` adds the latest standalone event per category and explicit notice freshness. Use two ordinary categories with identical event times and titles, one linked contribution and a later private event. Verify labels and grouping on both clients. Open the public details online and disconnect. Only the prepared summary is available offline. Run `OfflineStartupTest.backgroundNoticeRefreshSurvivesLostReceiptAndRestart` on the separate handset test package. During a real job, withhold the response to a withdrawal, restart offline and check the warning in the affected area only. Review again and compare the signed receipt. Return to the foreground online and verify replacement using the active approval. Confirm that a historical registration never prepares access.

Build code `2026121711` reduces a local duty upload to a private receipt after explicit server custody. Run `OfflineStartupTest.dutyCustodyReceiptRetainsTheOriginalScopeAndRetryBinding` and the handset check `OfflineStartupTest.dutyCustodyKeepsOnlyAPrivateReceiptAfterExactAcknowledgement`. Check that a missing status or mismatched version preserves the original and the photo. Restart after a matched withholding response, verify private status without the upload and check that a changed retry conflicts. On the handset run `OfflineStartupTest.foregroundNoticeAcceptanceRefreshesThePreparedView` to check the second grant request after acceptance. A background transfer cannot issue a grant.

Build code `2026121710` keeps individual observations in the [same open declaration](../../docs/duty-handover.md#recheck-a-changed-expectation). Prepare a radio F07 in cabinet A and one material at cabinets A and B. Repeat the following sequence online and disconnected.

1. In **Take over duty**, record the identity, condition and function of F07. Count the material separately at both cabinets. Keep the declaration unconfirmed. Verify that inspection alone made no movement.
2. Open the separate movement. Require a signature, check the missing evidence block and cancel. Issue the radio on personal assignment with a touchscreen signature. Interrupt the reply and retry the unchanged request. Compare the original movement ID and verify one issue.
3. Return to inspection. Compare the proposed values, the changed storage scope and any count that no longer applies. Verify that review is blocked until the affected observation is rechecked or discarded. Recheck without booking anything.
4. Receive F07 into cabinet B. Change the material balance at A only. Recheck the radio and the affected count separately. Verify that B retains its own count. Check one observation for the returned device, one issue and one return. Repeat with a discarded declaration and compare the independent movement receipts.

Build code `2026121709` accompanies separate [photo erasure](../../docs/duty-handover.md#shorter-photo-periods). Verify the unchanged receipt, removal of photo access and the independent closure on the authorized server. Previously issued exports, withheld material and device-local copies need their own checks.

For notice and receipt changes through `2026121708`, prepare different expiry times for writing notices and declaring duty. Check each separately. Resume a private draft after a short outage under the same worker. Correct and withdraw a notice with a private reason. On a second worker's offline sign-in, verify the provisional status, competing changes and expiry without disclosing reasons or drafts. Verify distinct UTC offsets across the repeated local hour. Compare the worker's decision, capture interval and later server status. Repeat with refusal and a withheld original.

### Test boundaries

The packaged browser test **offline F07** drives the equipment and duty forms with a simulated bridge. The online integration case uses a real database and a synthetic signature. Record each result separately. Native instrumentation includes `OfflineStartupTest.dutyWriterAndDeclarantReviewTheSamePendingChangesAfterRestart` and `OfflineStartupTest.persistentDutyTransferCarriesNoPersonalState`. A separate test package with a simulated receiver can establish restart and retry behaviour for that package. Physical product acceptance requires the exact candidate, real network disconnection, independent sign-ins, camera, label readers, touchscreen and a verified server receipt.

Check process termination and reboot separately. Restore the network while signed out and keep the app closed. Allow for Android job scheduling. Verify receipt under the original author and no renewed session. Repeat after changing registrations and verify separate delivery for the earlier binding. Record any fall back to foreground reconciliation as a distinct result.

### Earlier candidate coverage

Build code `2026121614` adds pending logbook actions for configured discrepancies. Prepare a new grant, disconnect, confirm a new observation, and verify pending status. After the worker leaves and the original synchronizes, use a separately authorized handler to review and record it exactly once. Confirm that the queue excludes the worker’s note and photos.

Build code `2026121613` adds checklist references for previously reported matters. Prepare a linked open matter with two synthetic workers. On the second sign-in verify the title and individual observation requirement. Check that the first worker's private notes are absent. Repeat after closure and reopening with fresh snapshots.

Build code `2026121612` supports versioned functional checks. Configure a duty area requiring radio function tests. Prepare the grant and verify that identity alone leaves the test open. Record a failure offline and check the discrepancy, the original rule and the separate movement status on reconnection. Repeat after changing the rule and compare the earlier receipt.

Build code `2026121611` separates required storage checks, expected stock and observations. Verify a set with two members as one identity and count its two registered keys. Compare a personal loan and a regular issue outside the cabinet. Run `OfflineStartupTest.dutyQuantitiesRespectTheConfiguredCustodyUnit` and confirm that changing custody does not change the earlier declaration.

Build code `2026121610` keeps the separate equipment result visible after a change of custody. Check the function of a radio, then issue it on personal assignment from the inspection screen. Verify that missing evidence blocks issue, cancellation makes no movement and a retry after an interrupted response returns one booking. Capture the required signature on the touchscreen. Check that the duty declaration remains independent.

Build code `2026121609` adds duty stock inspection. Follow the same preflight and verify the exact revision and digest. Run `OfflineStartupTest.dutyStockPreservesEveryOtherPlaceAndBindsTheOriginalMovement`. Prepare two locations with one material. Consume at the first while disconnected. Verify the second retains its amount and previous source. Check the provisional label in review and the personal receipt. Reconnect and verify that the movement references reconcile independently of arrival order. Repeat with an unavailable predecessor, a changed scope, and a transfer between locations. Check an individual issue separately from the observation and compare the receipt after signing in again.

Build code `2026121608` adds versioned checklists. Prepare an authorized snapshot with a company default and a direct area version. Check the version after disconnecting. Confirm a group with one individual discrepancy, leave another required point unchecked and test a missing photo. Assign the second of two distinct captures, remove the first and compare the remaining bytes through the authorized export. Repeat with the assigned image removed and with a discarded draft while the camera is open. Verify the second worker's empty draft, the independent decision and the original ordered answers after reconciliation. Follow the same preflight and build verification as below.

Build code `2026121607` adds duty photos, explicit local text sharing and an Android network job for pending duty originals. Verify the archive and signing identity against this exact revision. Use two synthetic workers with separate credentials. Give only the first worker notice rights. Confirm a text with sharing enabled, a private text and a photo while disconnected. After switching users, check the selected area and confirm the second declaration. Check the original photo only through the authorized personal receipt. Repeat with the app backgrounded and signed out before reconnecting. Verify one server receipt per original and an unchanged photo after retry. Repeat after process restart. Reboot while offline, unlock the device and reconnect without starting WORK. Check the server receipt and that protected work still requires a fresh grant. The [persisted Android job](https://developer.android.com/reference/android/app/job/JobInfo.Builder#setPersisted(boolean)) requires the normal `RECEIVE_BOOT_COMPLETED` permission. There is no boot receiver. Repeat with a previous registration in the isolated recovery environment. Check the earlier certificate and custody result separately from the active binding.

Build code `2026121606` adds personal offline duty declarations to the online candidate below. Apply the same preflight and exact build policy. Inspect existing pending originals before any update. The previous registration and its encrypted files must remain available. No update, replacement or environment change is implied by a successful build.

On an isolated approved endpoint, prepare a grant with ordinary logbook read, site read, duty read and declaration rights. Disconnect, authenticate personally and open **Take over duty**. Test a site without a book, multiple books and an area too large for offline use. Interrupt an unsent online draft, continue with the same person offline and repeat with another person. Confirm that a lost online reply can only be retried under the existing online request. Verify the signed original after restart and the unchanged retry after loss of the server receipt. Check the historical capture interval and the server timestamp separately.

Run `OfflineStartupTest.dutyUsesTheActiveSubsetAndNeverRenewsExpiredNotices` and the handset-only `OfflineStartupTest.dutyOriginalStaysPrivateAcrossRestartAndLostReceipt`. These checks use synthetic data. They do not establish physical acceptance, photo support or unattended background delivery.

## Online duty handover candidate

Build code `2026121605` identifies the online duty handover candidate after stock build `2026121604`. Earlier development archives with the stock build number are unsuitable for this update. Match the exact reviewed CI source revision, archive digest and unsigned APK checksum. Verify the signed package, version and signer independently before any authorized in-place update. Check outstanding originals under the old binding and confirm a recovery path first. Follow the replacement procedure below only in the approved synthetic environment.

Check the site action, personal declaration, notice expiry, resume and unchanged retry after an interrupted reply. Compare the original area and timestamp when amending an archived receipt. The online candidate does not qualify disconnected duty capture.

## Replace a saved registration after an app update

For a synthetic qualification update, keep the same app, Android profile, signing identity and data. Match the isolated server policy to the exact new APK version. Do not clear storage, uninstall, revoke the earlier endpoint, relax the version check or use a different user to get past a saved registration.

1. Record the pre-update endpoint and synthetic evidence independently. End personal sessions, finish or cancel outstanding pickers, and install the reviewed update in place. On the signed-out screen choose **Replace device registration** and confirm the native prompt. Cancel once to verify that the binding is unchanged. No registration starts on launch, failed sign-in, failed refresh or upgrade alone.
2. The app stages a fresh hardware key before posting its attestation. If the response is lost, leave the app data intact. After restarting, choose **Resume device registration** and confirm again. The same key and challenge are used. A consumed challenge cannot register twice. Only the matching client certificate can recover its currently eligible registration. An explicit terminal refusal ends the attempt. A separate confirmation is then needed to start again. On a storage failure, stop and verify the durable binding after process restart. Do not delete keys or edit preferences.
3. Independently verify the new endpoint, attested version, signer, security levels and boot state. Confirm the previous registration is still recorded and no approval, personal session, grant or site transferred. Sign in afresh, perform the normal device and offline site approvals and refresh before an offline authentication. No approval follows from possession of the old key.
4. The regular connected preparation cycle also retries retained evidence outside the interactive session. Each prior binding uses only its own certificate, encrypted directory and original requests. No historical grant is fetched. The active UI receives no old drafts, records, counts, identifiers or recovery notifications. Confirm this after switching employees, process death and reboot. The normal reboot refresh requirement remains in force.
5. Check uncertain receipts against the exact originals. Ordinary uploads from old bindings can only use an existing authorized custody window. Confidential originals require their existing case-specific sealed recovery decision. A version mismatch alone does not establish an eligible withdrawal or authorize a transfer. If no approved path exists, keep the sealed evidence in place and report the blocked case privately. Compare request identity, author, digest and original bytes after controlled recovery. Verify a lost response does not duplicate evidence. A replacement is neither an endpoint revocation nor an evidence disposition.

## Online passkey receipt qualification

Use `io.secpal` version code `2026121602` for recipient selection on a multi-account key. The previous receipt build `2026121601` stopped on every multiple-account response. Before installation, match the reviewed revision, CI archive digest and unsigned APK checksum. Verify the signed APK digest, package, version and existing qualification signer independently. Require that exact version and signer in the isolated attestation policy.

Inventory the existing endpoint and outstanding evidence before proceeding. Use the [in-place replacement procedure](#replace-a-saved-registration-after-an-app-update) in the same synthetic profile. Preserve app data, the prior endpoint record and its evidence. Perform one authorized replacement after preflight. If interrupted, resume that attempt. Stop on a mismatch or terminal refusal. Verify the attested identity, pending state, independent approval and evidence continuity before testing receipts. Never infer approval from the previous registration.

This exercise uses the isolated native CTAP2 client. Only the authenticated WORK response supplies the challenge for the pinned relying party and origin. The recipient reviews the statement and explicitly starts the reader. The native dialog collects the security key PIN for local user verification by the authenticator. The WebView and server never receive the PIN. Never log the PIN, account handles, key responses or account lists. The native client submits the assertion directly for server verification without opening a recipient session.

Use the matching server revision. Only the authenticated Android receipt request opts into receiving the intended employee’s WebAuthn user handle. The native client returns only the statement to the WebView. With multiple discoverable accounts for the relying party, the client selects the unique matching handle through YubiKit and checks the final response handle even for a single account. Missing, duplicate or wrong matches must stop the attempt. The server independently verifies the current employee, credential, assertion, user verification and transaction.

Test with a USB key carrying both the intended account and an unrelated account for the same relying party. Check that the statement remains unchanged and that only one issue is recorded. Repeat with no matching account and with ambiguous candidates in the instrumented fixture. Check that no account details appear. If Android stops the activity, the previous statement must disappear. Return to WORK, review the details and give fresh consent. A reader interruption alone does not establish a PIN or account error. If submission may already have reached the server, check stock and history before starting again. After a lost response in the same live attempt, retry unchanged and check for a single booking.

On an approved synthetic WORK endpoint, configure [passkey receipts](../../docs/key-equipment.md#online-passkey-receipt) for a single key, set and radio. Use separate operator and employee credentials. Confirm an issue, a group and a personal assignment. Compare the full statement, order, seal checks and return deadlines to the saved proof. Confirm that the operator and session remain unchanged. Repeat with the wrong key, multiple accounts, a cancelled PIN prompt, an unplugged key, a changed item, a revoked recipient credential and an interrupted connection. Check stock before retrying. Switch operators and verify the prior declaration and proof are unavailable. Disconnect after a grant refresh and verify that a required passkey issue cannot enter the offline queue. Check return and discrepancy recording independently. Record physical USB and NFC results separately from JVM and virtual browser results. Mark unavailable transports as untested. Qualification of one transport does not qualify the other or establish vendor approval.

## Offline batch issue and return qualification

Use synthetic stock and two personally authenticated operators on the approved XCover7. Preserve its registration and any older queued originals during the in-place update. Record the app version, grant scope and device state. Repeat in German and English.

1. Disconnect after a fresh equipment grant. Select a key manually, add a set and a radio using labels, then repeat a scan and try a contained key. Verify each unit appears once and all required checks, seal observations, deadlines and exceptions apply independently. Change one line after signing and require a new signature. Verify a draft exceeding the signed payload budget cannot be confirmed.
2. Issue the three units under one declaration. Repeat with a personal assignment to a registered employee. Restart WORK without rebooting and switch to a second authorized operator. Check the pending units and personal status remain visible without the first operator's recipient, declaration or signature. Return one unit and then the remainder without identifying a returner. Confirm only returned units become stored.
3. Reconnect with the author signed out. Exercise competing custody on one unit, a lost receipt and an interrupted stock refresh. Verify retries preserve the signed original, return events follow their respective loans, and a mixed receipt leaves only unresolved units protected after refresh. Check each outcome and the journal mapping online. Record any remaining conflict and repeat after authorized disposition.

## Offline stock qualification

Build code 2026121604 introduces stock capture. Use an in-place update with the existing isolated signing authority. Keep any earlier outbox and refresh the grant for the new actions. Run the focused instrumentation on the authorized synthetic endpoint with the debug test build.

```sh
work/android/gradlew -p work/android :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=io.secpal.work.OfflineStartupTest#consumablesSurviveRestartHandoverAndLostReceipt
```

Record the exact APK, server revision, device, grant and outcome separately from JVM results. Verify the [consumable scenarios](../../docs/key-equipment.md#consumables) with two authorized operators. Disconnect, confirm an offline movement, restart and switch operators. Check that the signed author remains unchanged and that personal evidence stays private. Interrupt the reply after intake, restart and retry. Compare receipt IDs and both locations after refresh. Repeat with a normally ended grant, a revoked assignment and uncertain capture time. Confirm that later transfer gives no new capture rights. Review withheld originals on the authorized browser. A pending movement or a balance awaiting synchronization is provisional.

## Offline equipment seal qualification

Use synthetic stock and a fresh [offline approval](../../docs/key-equipment.md) on the isolated installation. Preserve the previous outbox across the app update. Record the APK, endpoint, site, test accounts, network state and media used. Keep the following results separate.

1. With simulated reads, check exact numbers including leading zeroes, policy requirements and permission changes. Apply seals to a key, a set, a contained key and a storage place. Opening the place must leave all other seals and custody unchanged. Check that a read alone never records an inspection.
2. On the XCover7, test printed QR and barcode labels and ordinary static NFC tags. Include cancellation, duplicate reads, unrelated, retired and conflicting identifiers. Read an unprinted tag twice, removing it between presentations. Try a different tag on the second read and confirm rejection. Use a matching pair of reads to assign a tag as both the seal medium and the item label. Replace it offline, switch employees and verify that the replacement identifies the same item. The old tag must stop selecting it. Check the original operator, reason and raw UID are absent from the shared pending view.
3. Repeat with actual numbered closures. Record the model and attachment, physical opening, unexplained break, missing closure, number mismatch and replacement. Inspect the closure independently of tag readability. Exercise delayed checks, competing replacements on disconnected devices, process restart, a lost response and repeated delivery. Verify historical evidence, stable receipts and the latest assignment after refresh. Review conflicts online.

A simulated read cannot qualify a reader. An ordinary tag test cannot qualify a physical closure or establish tamper detection.

## Offline guard logbook qualification

Use the isolated Android qualification installation and synthetic accounts. The version pinned by that installation must match the new APK attestation. Record the previous qualified APK and endpoint references independently before enrolling a fresh qualification endpoint. Preserve any pending evidence when handling endpoint replacement.

In WORK device approval, verify the enrolled device, choose the offline logbook approval, bind the scope to the synthetic site, and set the qualification window. Entering zero withdraws that site's approval. The approved device prepares its snapshot over the existing certificate-bound transport. Active employment, memberships and effective role assignments at the approved site determine the initial roster. Set up two synthetic employees with independently assigned, discoverable ES256 credentials. The initial local method uses [YubiKit 3.4.0](https://github.com/Yubico/yubikit-android/tree/3.4.0), licensed Apache-2.0. The native authenticator PIN prompt is authorized for this isolated qualification.

Exercise A → B → A with both radios disconnected and NFC available. Include USB-C, rejected credentials, cancellation, an unsent draft and an explicitly submitted ordinary entry. The authorized site reader can see ordinary pending entries at the same site. The predecessor's session, draft and held records are private. Reconnect with the other employee active or signed out. Verify that the server records the original author and returns the same receipt for an exact retry.

Provision twelve hours of modeled use within the explicitly approved qualification window. Exercise process death in the same boot, expiry, an observed credential or approval withdrawal, and rollback of only the encrypted app files. The grant deadline uses Android elapsed time and the boot count. The hardware-backed key protecting the active authority rotates on replacement and is removed after an authoritative denial. Pending evidence uses a different key. Test an offline reboot and show that the device requires online approval refresh before resuming protected work. Verify sealed outbox survival separately. The clock model assumes an intact Android installation and Keystore.

For [confidential offline reporting](../../docs/guard-logbook.md#confidential-reporting-while-disconnected), use the same qualified credential and storage path. Check both named routes and preserve the device whenever a routing or authority change prevents reconciliation. Ordinary reviewers have no confidential disposition authority.

For [ordinary matters](../../docs/guard-logbook.md#ordinary-matters-while-disconnected), use the same scoped approval and fresh personal authentication. Submitted ordinary events can continue across a handover. Reconciliation follows their signed dependencies while independent records retain the normal rotation.

The handset preserves event time, local wall-clock capture and a bounded capture interval under the [offline time contract](../../docs/guard-logbook.md#evidence-received-after-a-normal-deadline). An original-bound receipt can confirm a committed change after withdrawal without renewing operational access. The endpoint keeps unconfirmed evidence protected. The server can retain conflicting changes as unpublished proposals through authorized custody. Ordinary upload cannot decide their disposition.

The qualification server validates endpoint and personal signatures before using the transaction-scoped guard-logbook policies. PostgreSQL then restricts the transaction to its approved site and original author. Its runtime role trusts the application process for transport and signature verification. The v3 evidence document commits to the original signed payload, signatures and public verification material alongside the existing author, endpoint, content and receipt fields. The independent evidence verifier checks that the signed payload and append-only display record agree.

The JVM verifier runs only when submitting enrollment evidence. It uses the official [Android Key Attestation Verifier](https://github.com/android/keyattestation/tree/621149c4ebaeeea844d6f43098687c73c4d370a3) for the Android certificate format, chain and challenge. SecPal consumes the verified result and retains the evidence needed for approval and revocation. The verifier's pinned source supplies both current Google roots published by Android, the legacy RSA root (SHA-256 `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc`) and ECC Key Attestation CA1 (`6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0`). Check the published roots when updating the pin. The verifier requires hardware-enforced `GENERATED` origin, EC P-256, signing-only purpose and the SHA-256 and NONE digests. [Official roots](https://android.googleapis.com/attestation/root) · [Android chain and restriction guidance](https://developer.android.com/privacy-and-security/security-key-attestation)

The server refreshes the [official restriction list](https://android.googleapis.com/attestation/status) over HTTPS, rejects both `REVOKED` and `SUSPENDED` certificates across the presented chain and the configured anchor and denies endpoint authority when it cannot establish a fresh list. The [GrapheneOS attestation guide](https://grapheneos.org/articles/attestation-compatibility-guide) identifies the Pixel 8 boot key and explains the `SelfSigned` state.

OpenIddict handles OAuth authorization code and S256 PKCE. The Android app uses AppAuth with the system browser and a verified HTTPS App Link. SecPal uses OpenIddict's [RFC 8705 certificate-bound access tokens](https://documentation.openiddict.com/configuration/mutual-tls-authentication). Ordinary website sign-in uses the existing cookie and passkey flow. OpenIddict does not currently implement DPoP. A certificate-bound token uses the same native key that was verified at enrollment. The Android WebView receives only operation results. The native app keeps its access token in memory and requests a fresh sign-in at expiry.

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
