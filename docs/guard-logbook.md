<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Guard logbook

The online workflow belongs to WORK. The Android qualification build uses the existing certificate-bound transport and checks the live endpoint, membership, grants and site on each request. The ordinary reference artifact keeps WORK closed. The separate loopback integration build exercises the same logbook handlers through the existing synthetic browser authority.

## Authority and visibility

The guard permissions extend the existing tenant role mask at bits 24–38. Existing roles retain their exact permissions. Site access requires the existing **Read sites** permission. Writing an event has its own permission and requires an active site and book. Correcting or supplementing an entry checks current access, then uses the distinct own-entry or other-entry permission. Changes reference the last confirmed version. Competing changes based on that version produce a conflict. An error report adds evidence to the same entry. It leaves the operative content intact.

Use the general book to initialize a site. Other books belong to the same site and have independent entries. The combined view filters the existing entries. Archiving a book closes it to new entries while preserving history and authorized changes. The current view uses the latest full content version. History identifies the authenticated author of each change, its reason and server receipt. The event timestamp includes the original numeric offset, so a repeated hour at the end of daylight saving time remains unambiguous. The site chronology orders by event instant and uses the entry UUID to break ties. Backdated events retain the position at which the server received them within their entry’s evidence stream.

A confidential submission addresses exactly one named tenant membership. Each site can configure distinct primary and alternate memberships. A recipient must hold a live direct site grant that includes **Read sites** and **Read addressed confidential guard reports**. The submitter sees the eligible route and recipient and submits the recipient identity along with that choice. A changed or unavailable route leaves the operation unconfirmed. Assignment changes affect current eligibility. Changing the route affects future reports. The regular chronology always excludes confidential entries. The confidential inbox requires a direct eligible grant and matches the immutable recipient. This applies to history, search, keyset paging and proof export. Any linked matter uses the identical recipient boundary. A route manager gains access only if they independently meet that same recipient condition.

## Independent evidence

An entry has its own ordered evidence stream. This scope keeps sequence positions, sibling paths and checkpoint sizes local to one authorized entry. Each successful append records an event and creates an immutable new checkpoint in the same PostgreSQL transaction as the current projection and the request receipt. The existing per-tenant WORK lock serializes authorization and writes. The first event has position 1. Every subsequent event increments that entry’s position. A late submission creates a new position and leaves all earlier checkpoints intact.

A client creates a fresh UUIDv7 for a submission and reuses it when retrying the same payload. The UUID time is admitted from 12 hours before to five minutes after the server’s intake time. This is a replay window for a request identifier. An event’s occurrence may be recorded retrospectively under a fresh request identifier. The server salts and hashes the effective request. A membership’s duplicate request with the same payload returns its original receipt and a different payload yields a conflict. The shortest retention policy is 24 hours from the latest receipt, so an expired and purged identifier cannot be replayed as a new event.

### v1 bytes

The format field is `secpal-guard-evidence-v1` and the algorithm field is `sha256-rfc9162`. Hashes, nonces and siblings in JSON exports use lowercase hexadecimal. All format strings here are literal ASCII. A terminating zero byte is written as `NUL`.

The document is a fixed-length JSON array. Indices count from zero.

| Indices | Values in order |
| --- | --- |
| 0–7 | Format, tenant UUID, site UUID, book UUID, entry UUID, event UUID, position as decimal string, event kind |
| 8–14 | Authenticated account UUID, membership UUID, endpoint UUID or null, source marker, event time with offset, device-reported capture time or null, server receipt in UTC |
| 15–19 | Category UUID, template version UUID, recipient membership UUID or null, matter root entry UUID or null, matter state or null |
| 20–23 | Reason or null, structured content or null, capture form snapshot, client request UUID |

UUID strings use lowercase hyphenated representation. The source markers are `android-work` and `synthetic-browser-work`. Time strings include six fractional digits. Occurrence and reported capture time use signed offsets. UTC server receipts end in `Z`. Decimal answers are strings with preserved precision. Unanswered fields are absent from the answers object. The three recorded ternary values are `yes`, `no` and `unknown`.

The binary encoding uses one tag byte per value. Lengths and counts use unsigned 32-bit big-endian integers. Strings use strict UTF-8 without a BOM or Unicode normalization. Object keys sort by unsigned UTF-16 code units and are unique. Objects encode the tagged key then its value, in order. Array elements retain their order.

| Tag | Encoding |
| --- | --- |
| `00` | null |
| `01` | false |
| `02` | true |
| `03` | UTF-8 byte length, then UTF-8 bytes |
| `04` | Element count, then the encoded elements |
| `05` | Member count, then the encoded pairs |

RFC 8785 represents JSON numbers using binary64 serialization. This format instead carries exact decimal answers, positions and timestamps as strings. SecPal uses the RFC 9162 §2.1 binary tree, with a 32-byte cryptographic nonce in each leaf input and separate domains. [RFC 8785](https://datatracker.ietf.org/doc/html/rfc8785#section-3.2.2.3) · [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1)

- Leaf is SHA-256 over `00`, `SecPal guard evidence v1`, NUL, the 32-byte nonce, then the encoded document.
- Internal node is SHA-256 over `01`, the left 32-byte child and the right 32-byte child. A subtree splits at the largest power of two strictly smaller than its size. An empty tree hashes empty bytes.
- Checkpoint digest is SHA-256 over `SecPal guard checkpoint v1`, NUL, the 16-byte entry UUID in network order, the 64-bit big-endian leaf count, the 32-byte root and the 32-byte previous checkpoint digest. The first checkpoint’s predecessor is 32 zero bytes.
- Inclusion siblings run from the leaf toward the selected checkpoint root. Their direction derives from the one-based document position and the checkpoint size. The package uses the current checkpoint and can open any selected retained version.

Verify a package on another machine with Python 3 and the repository’s independent verifier. The expected digest must come from a trusted copy that predates the suspected modification.

```sh
scripts/verify-guard-evidence proof secpal-guard-evidence.json "$trusted_digest"
```

A matching proof establishes an opening under the supplied checkpoint. Independent operational assurance depends on retaining checkpoint references under separate custody. Until a reference is captured, an administrator with access to the primary database can recompute and fork a stream. An older valid digest only attests the earlier prefix. A verifier that wants rollback detection uses the latest independently known digest for the comparison scope. Neither authorship metadata nor hashes establish factual truth.

An operator runs the [tenant snapshot query](../deploy/guard-evidence-snapshot.sql) while connected as the backup authority. Treat the full opening file like a backup and clear it or retain it according to that schedule. Select a dedicated mode-0700 directory on the existing independent backup custody host. The primary and the web runtime must have no access to this directory or its libpq secrets. The verifier retains opaque checkpoint digests associated with keyed stream handles. The stored handles do not contain tenant resource UUIDs. Hold the state and key under the same independent authority and include them in its protected backup.

```sh
umask 077
psql -XAtq -v ON_ERROR_STOP=1 -d "service=$guard_backup_service" -v guard_tenant="$tenant" \
  -f deploy/guard-evidence-snapshot.sql > guard-snapshot.json
scripts/verify-guard-evidence initialize guard-snapshot.json "$guard_custody" "$tenant"
scripts/verify-guard-evidence advance later-snapshot.json "$guard_custody"
scripts/verify-guard-evidence snapshot restored-snapshot.json "$guard_custody"
scripts/verify-guard-evidence authorize-retention "$guard_custody" "$guard_backup_service"
```

**Initialize once**, after independently trusting the initial scope. If an earlier custody process already holds a trusted digest list for the same scope, use `initialize ... --adopt trusted-digests.json`. This requires exact agreement before creating the reference. Never use initialization as recovery from an existing reference mismatch.

**Advance** validates all openings and checkpoint chains and requires each previously confirmed digest as a prefix in the same bound stream. It accepts new streams and suffixes. A changed, recalculated, rolled-back or missing trusted prefix stops advancement. References are kept under an exclusive process lock and written with a durable atomic replacement. A pending deletion prevents advancement outside the retention reconciliation command. Keep previously trusted digest values under independent custody for as long as needed to verify any previously exported packages. An older package remains verifiable with its older trusted digest after a legitimate append. A normal current user export proves inclusion in the current checkpoint of the requested entry only.

**Authorize retention** binds the custody state to the admitted database authority and the exact non-personal retention-policy rows returned through the backup connection. Run it once before scheduled deletion and again after a hardware-authorized policy change. A policy difference blocks routine maintenance until this independent approval. The command validates all evidence before replacing the reference. It cannot resolve a pending deletion.

### External existence proofs in the synthetic installation

The optional OpenTimestamps job runs in independent custody. It checks the admitted database and approved retention policy and validates the checkpoint chains before queuing the latest checkpoint of each entry. Earlier recorded anchors stay available while the entry is retained. The job saves a fresh 32-byte random opening for each queued checkpoint before attempting network submission and retries with the same commitment after a restart. In each hourly run it processes up to eight due commitments. SecPal sends a separate blinded request per checkpoint. The calendar receives each request and then aggregates commitments for the public chain. SecPal's exports disclose no membership in a shared SecPal batch across entries, tenants or confidentiality boundaries.

The only submitted value is the 32-byte SHA-256 digest of ASCII `SecPal guard OpenTimestamps v1`, NUL, the 32-byte random opening, and the 32-byte checkpoint digest, in that order. The calendar never receives identifiers, openings, event data, encrypted reports or the checkpoint digest. Upgrades request the opaque promise from the same configured HTTPS calendar. The server sends no timestamp requests. Guard writes and local proof exports work without the custody timer, the calendar, or Bitcoin Core.

#### Configuration and monitoring

1. Use a dedicated synthetic browser installation and the existing custodian's approved database binding. The worker accepts only evidence marked `synthetic-browser-work`. Keep the daily retention timer and its separate login. Run the new hourly user timer from the same private custody directory and account so the two jobs share the existing custody lock and atomic reference.
2. Install the optional Python 3.11+ environment with the hashed [x86-64 and AArch64 Linux requirements](../deploy/guard-opentimestamps-requirements.txt) and `pip install --only-binary=:all: --require-hashes -r deploy/guard-opentimestamps-requirements.txt`. Install `scripts/guard_opentimestamps.py` next to `scripts/verify-guard-evidence`. The library is [python-opentimestamps 0.5.0](https://github.com/opentimestamps/python-opentimestamps/tree/python-opentimestamps-v0.5.0) under LGPL-3.0-or-later, with [python-bitcoinlib 0.12.2](https://github.com/petertodd/python-bitcoinlib/tree/python-bitcoinlib-v0.12.2) under LGPL-3.0-or-later and [PyCryptodomex 3.24.2](https://github.com/Legrandin/pycryptodome/tree/v3.24.2x) under the BSD and public-domain terms in that source. The upstream CLI is available independently as [OpenTimestamps client 0.8.0](https://github.com/opentimestamps/opentimestamps-client/tree/opentimestamps-client-v0.8.0). The custody job uses the smaller library API. The selected wheel hashes pin artifacts whose PyPI release pages do not show publisher provenance. Review the matching source tag and advisory status before changing a pin.
3. Use a currently synchronized, independently administered Bitcoin Core mainnet node for consensus verification. Lookup and publication of portable material work with the custody node setting empty. A pruned node can provide historical headers. Install its supported `bitcoin-cli` wherever verification runs. Use a protected data or client configuration directory and local RPC at 127.0.0.1. Limit the RPC user to `getblockchaininfo`, `getblockhash` and `getblockheader`. A separately administered node needs a pre-existing authenticated local forwarding path if it runs on another host. [Bitcoin Core RPC](https://bitcoincore.org/en/doc/32.0.0/rpc/blockchain/getblockheader/)
4. For automatic export inclusion, provision the optional `secpal_guard_ots_publisher` credential under the existing database administration boundary. Migration 021 grants that role access only to the scoped publication function. An operator provisioning it after migration grants schema usage and execute on `secpal.guard_publish_ots(uuid,jsonb,jsonb)`. Configure a dedicated protected libpq service using psql 16 or later. Disable SQL parameter logging for that connection. The role can replace or withdraw a copy for an exact retained synthetic checkpoint in the currently admitted database. It cannot change evidence, grant export authority or process deletion.
5. In the private `guard-opentimestamps.env` for the [service](../deploy/systemd/secpal-guard-opentimestamps.service), set `SECPAL_GUARD_CUSTODY`, `SECPAL_GUARD_BACKUP_SERVICE` and `SECPAL_GUARD_OTS_CALENDAR`. Set `SECPAL_GUARD_BITCOIN_DIRECTORY` for optional custody rechecks and `SECPAL_GUARD_OTS_PUBLISHER_SERVICE` for export publication. The calendar is one independently approved HTTPS origin without a trailing slash. For a manual run, `anchor-synthetic` accepts optional `--bitcoin-datadir` and `--publisher-service`. Start the [timer](../deploy/systemd/secpal-guard-opentimestamps.timer) only for the authorized synthetic scope. The service bounds each run. Bitcoin confirmation follows its own schedule.

Observe hourly service completion and failure in existing systemd monitoring. In the private custody session run `verify-guard-evidence anchor-status "$guard_custody"` with the optional environment. It distinguishes unconfigured custody, locally protected work, pending promises, available material awaiting verification, material that passed its last independent chain check, and failure. `available-check-failed` means portable material remains available while an operation failed or a previous check is stale. A Core outage or a recheck that loses confirmation clears the cached successful check and leaves the portable material available. Work awaiting verification continues to retry approved promises, with backoff from one hour up to one day. Pending work and last successful checks older than two days trigger failure reporting. A configured job may also fail on missing dependencies, a mismatched authority, a pending deletion, or an inaccessible publication connection. Scheduled logs omit protected scope counts, commitments and opening data.

#### Verification and recovery

The same authorized export includes an optional `externalAnchor` for its exact checkpoint. It carries every Bitcoin attestation path using SHA-256, append or prepend operations from the bounded detached proof, with calendar promises and unrelated branches removed. The browser reports availability and directs the recipient to verify independently. Run the independent Python verifier for a current consensus result together with original inclusion.

```sh
/opt/secpal/guard-ots-venv/bin/python -B scripts/verify-guard-evidence \
  proof secpal-guard-evidence.json "$trusted_digest" --bitcoin-datadir "$bitcoin_client_directory"
```

The `externalAnchor` format is `secpal-guard-opentimestamps-v1`. Its `nonce` is the lowercase hexadecimal 32-byte opening. Its `proof` is the Base64 serialization of a standard detached `.ots` file for the domain-and-opening bytes described above. Treat both the opening and proof as protected export material. The SecPal verifier accepts any included path whose Merkle root matches the active Bitcoin mainnet chain at the attested height with at least six confirmations. It rejects an unsynchronized node and contacts no calendar. Recheck a proof after a possible reorganization. Optional daily custody rechecks update the recorded check result. The package carries no consensus result.

A successful independent Bitcoin verification establishes prior existence under the Bitcoin header time model. The event time, factual truth, authorship, canonical completeness and qualified electronic timestamps are outside that claim. Continue to obtain the latest admissible digest independently to detect rollback or an incomplete stream. Existing v1 packages still verify with the original command.

For the public interoperability check on synthetic evidence, give the upstream browser verifier the detached `.ots` file and its stamped input. If you have only the JSON export, decode `externalAnchor.proof` from Base64 to get the `.ots` file. Reconstruct the stamped input by concatenating the ASCII bytes `SecPal guard OpenTimestamps v1`, one zero byte, the 32 bytes decoded from hex `externalAnchor.nonce`, and the 32 bytes decoded from hex `checkpoint.digest`, in that order. Operators may optionally self-host the upstream calendar separately from SecPal infrastructure. Public explorer observations rely on the provider's view of chain state, confirmation depth and reorganizations. They are interoperability evidence only. Independent consensus acceptance and SecPal's verified status require the independent Bitcoin Core check. [OpenTimestamps browser verifier](https://opentimestamps.org/#stamp-and-verify) · [OpenTimestamps calendar server](https://github.com/opentimestamps/opentimestamps-server)

Back up the custody directory and key with its existing protected backups. The openings, pending promises, and portable proofs are committed in the same reference file. A reconciled retention deletion removes the stream's openings and proof bytes from that file and the database deletes the export copies in the same transaction as the evidence. Keep deletion receipts until the last recoverable copy of the deleted opening has expired or been remediated. Reconcile against current custody before readmitting a restored database. A stale copy from a backup or prior authorized export can still link to the public timestamp while its opening survives. Treat recipients and backup horizons as part of erasure planning. Historic public commitments cannot be erased.

#### Privacy boundary

Calendar-side aggregation limits on-chain attribution. The operator receives a separate blinded request per checkpoint and can observe the submitting network address, submission count, retry patterns and timing before aggregation. Holders of several exports can compare Bitcoin or calendar paths. Long-lived openings, retained exports, incident logs and backups can preserve linkage. The Greenfield external batching and metadata condition for real data still requires controller review in full. Synthetic qualification covers only disposable evidence. Enabling real-data anchoring requires the controller to document necessity relative to the existing independent custody, the applicable Article 6 basis, the calendar operator's role and logs, any Chapter V transfers and safeguards, data-subject transparency and an effective erasure process including recipients and backup expiry. Assess whether the residual correlation and confidentiality risks permit processing and whether a DPIA or consultation is required. [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/) · [Final EDPB Guidelines 02/2025 v2, §§4.4–4.9 and 5.2](https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf)

For a live synthetic browser export, run the existing `scripts/integration-test` with the reference and loopback synthetic publications of the reviewed head, a private `SECPAL_TEST_TMPDIR`, and an unused `SECPAL_TEST_PORT`. In a disposable harness copy, pass `--headed` to the guard Playwright invocation, set that case's timeout to zero, and add `await a.page.pause()` after the initial local proof and before `publishProofFixture(receipt.entryId)`. Write the tenant, site, entry, selected version and checkpoint into the private fixture directory before pausing. While the harness keeps its application and database alive, bind a separate custody directory to the disposable database, authorize retention policy, and use the actual backup and publisher logins with the approved calendar. Provision the publisher password only in that disposable database if the fixture has left the role unconfigured. Wait for a portable proof and use the existing browser authorization to request the same version again before the stub publisher runs. Use a fresh synthetic sign-in and tenant selection if the browser session expired. Resume or terminate the harness through its ordinary cleanup. Keep the pause and live verification edits local to the disposable harness.

For consensus qualification, check that same export with an approved, already synchronized independent node at six mainnet confirmations and repeat the affected scoped export and deletion checks. Simulated calendar and RPC fixture runs exercise serialization and failure handling. Live Bitcoin confirmation requires the independent check.

## Retention and recovery

Set the default in the tenant or configure an explicit site or category rule. A combined site and category rule has priority. Otherwise distinct site and category durations require an explicit resolution. Without an effective rule, recording and deletion for the combination stay blocked. Evaluate current rules at deletion time. Whole entry streams expire at the latest server receipt plus the applicable duration in 24-hour days. A matter and its linked entries form a deletion cohort. Every member must be eligible. A reasoned hold stops expiry deletion for that cohort until an authorized release. Set and release actions create immutable history.

### Scheduled retention and reference custody

The normal runtime can append evidence and update restricted projections. The backup login reads. The dedicated retention login can execute `secpal.guard_purge(tenant_id, maximum_cohorts)` and has no table access. Purge derives category, matter cohort, hold and last receipt from immutable evidence. It rejects any inconsistent projection before deleting the target requests, projections, evidence and opening data in one tenant-serialized transaction. The batch limit is 1–1,000 cohorts.

Run the following command on the independent custody host. Configure two libpq service names for the **same authenticated live primary** and tenant scope, using the existing protected PostgreSQL backup transport and separate credentials for the backup and retention logins. Use an authenticated database connection with server identity verified across hosts. Keep connection settings and secrets in the existing protected service and password files. Install the script and its sibling `deploy/guard-evidence-snapshot.sql` at the paths used by the service.

```sh
scripts/verify-guard-evidence maintain "$guard_custody" "$guard_backup_service" "$guard_retention_service"
```

The command first requires the backup snapshot's admission token, installation, origin, database identity and retention policy to equal the independently approved values. It validates the evidence and independently calculates the complete eligible cohort set from its openings, last server receipts, hold events and approved policy. It then opens a bounded purge transaction with the retention login. The returned database authority, policy, decision time and exact deletion plan must match that calculation. A manipulated projection, unapproved policy or known checkpoint without this eligibility evidence rolls the database transaction back and leaves custody unchanged.

For a matching plan, the command durably writes a protected, authenticated prepare receipt before sending COMMIT. The receipt binds the originating database authority, PostgreSQL transaction and exact independently confirmed heads. Reconciliation checks the transaction only after a fresh admitted snapshot proves the same authority. It then verifies the resulting evidence set. A committed batch must remove exactly its authorized streams. An aborted batch can clear the pending receipt when every trusted stream still agrees. A missing, incomplete or invalid receipt, mixed state, unknown transaction outcome, authority difference or expired transaction-status history leaves reconciliation blocked. Preserve the reference and investigate using protected operational evidence. A failed operation must never become a reason to initialize new trust.

Use the existing systemd and monitoring model on the independent host. The [custody service](../deploy/systemd/secpal-guard-custody.service) and [timer](../deploy/systemd/secpal-guard-custody.timer) provide a daily batch. Set `SECPAL_GUARD_CUSTODY`, `SECPAL_GUARD_BACKUP_SERVICE` and `SECPAL_GUARD_RETENTION_SERVICE` in its private environment file. Alert on service failure, a missing successful run inside the custodian's approved interval, or a pending batch beyond that interval. Observe the service exit and the completion log, rather than relying on a reference file modification time. Admit a backup as a recovery candidate only after its restored snapshot passes exact comparison with the corresponding independently retained reference and outstanding deletions are reconciled. Use the existing backup freshness and failure monitors. The deployment still requires provisioning of the independent host, secrets, timer, backup catalog and monitoring thresholds. The synthetic qualification does not activate any productive custody or retention service.

The reference keeps authenticated opaque receipts for committed deletions and rejects resurrection of their streams during the reconciliation horizon. Keep receipts until backups capable of restoring those streams have expired or are remediated. Once that fact is independently confirmed, the custodian may run `prune-receipts "$guard_custody" YYYY-MM-DD` with the approved cutoff. This removes receipts prepared before the cutoff. Keep opening files and previous references under their corresponding data minimization schedule.

A permanently ineligible confidential recipient loses access immediately on the next authorized operation. The immutable routing of an existing report stays fixed. The retention service applies that report's effective retention policy without exposing the content. An existing hold continues to prevent purge and survives restore. If legal disposition requires access or a change to an inaccessible hold, the controller must use an independently authorized, documented case-specific process. Routine WORK and retention authorities have no transfer, reassignment, or confidential emergency-read capability in this slice. Preserve such evidence under its hold until that process is qualified. A route change affects future submissions.

There is no default legal duration. § 21 BewachV specifies particular records and supporting documents. Set durations and access policies for the actual processing under the controller’s documented basis and obligations. GDPR storage limitation, erasure and applicable restrictions inform the retention and backup schedule. [§ 21 BewachV](https://www.gesetze-im-internet.de/bewachv_2019/__21.html) · [GDPR Articles 5 and 17](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/)

The existing logical backup excludes unlogged authority. The additional `guard_logbook_admission` token also disappears on logical restore and crash recovery. The administrative workstation reconciles the isolated restore with the independently kept checkpoint manifest and deletion receipts. Reconcile pending transactions on the original authenticated primary before switching services to a restored instance. A transaction identifier from another database never resolves that pending state. Compare the latest active set, confirm pending holds and purges, and use the [projection check](../deploy/guard-logbook-projection.sql) to detect discrepancies. Reconcile current user, tenant, employment, scope and endpoint authorities through their existing recovery procedures. Keep admission disabled when any necessary independent reference, current authority or deletion evidence is missing.

After the controlled recovery has established a new admission token, run `authorize-retention ... --recovery`. This accepts a changed database authority only when the active evidence heads and approved retention policy exactly match custody and no deletion is pending. Qualification in this slice covers logical PostgreSQL restore. Other recovery methods must establish the same authority loss and reconciliation properties before use.

Runtime permissions, forced RLS, append-only triggers and the evidence-derived purge protect ordinary operation. Projection verification catches accidental inconsistencies and privileged projection changes. Independent policy approval and eligible-set comparison stop a database authority from turning a known checkpoint into a deletion authorization. The separate custody key and database-authority binding detect an unrelated or restored database. A compromise of the independent custody host can approve a policy or recovery binding. Simultaneous control of the admitted primary and independent custody remains outside this integrity claim.

## Personal assurance and client lifecycle

Changes to confidential routes, retention rules and releases of holds require scoped authority and the existing short-lived tenant hardware proof. The server checks the approved authenticator set and the current session on every such write. Placing a hold and normal event operations retain their scoped operational permissions. The qualified synthetic browser has the existing personal proof ceremony. Android currently supports event and hold placement but cannot change routes, retention rules or release a hold. Those Android operations fail closed until an appropriate personal authenticator ceremony is qualified for the native session. The reference artifact continues to deny WORK.

The follow-up form keeps only an in-memory matter reference and reevaluates that exact resource. It hides protected content when authorization is unavailable, including on connectivity changes, and waits for a new check on reconnect. An own unsent draft can stay in memory while the same session reconnects. A native proof export begins with authorized proof access for the selected version and invokes the document picker with a neutral filename. The app retains the reference and original session binding in memory. It retrieves the actual proof only after the picker returns, using the original token and endpoint with current site, membership, confidential and export checks. The provider receives bytes after this fresh authorization. On denial no proof bytes are written. A picker may already have created an empty destination. An already authorized prior export remains outside SecPal's control.

## Synthetic activation and Android handoff

The assigned operator on 840G11 can continue with the existing Android preview once the current owner has verified the checkouts, active revision, backup and access to the JDK verifier. Keep the previously qualified build 2026120702 and current state available for fallback. Build 2026120801 from the exact reviewed commit with the checked-in Gradle wrapper, JDK 21, the pinned Android platform and the WORK web build. Verify the unsigned APK hash and source, sign locally with the isolated test key, then verify the signed APK and certificate fingerprint. Retain the package ID `io.secpal`. Keep the private key in local custody.

The existing Android endpoint policy pins an exact build number and signer. Existing attestations for 2026120702 remain historical. Use the existing synthetic identities and authenticators for 2026120801.

1. Retrieve the Android qualification server and verifier from successful jobs for the reviewed head. Verify their source revision files and workflow artifact digests. Keep the existing protected Android origin, database, RP ID, verifier and certificate-forwarding contract in the [WORK runbook](../work/android/README.md). The workflow publishes the qualification server with `SecPalAndroidWork=Qualification` and `SecPalSyntheticWork=Preview`. Browser WORK is available only at the fixed Android qualification origin with the Android policy enabled. The protected HTTPS listener accepts ordinary browser sessions without a native client certificate. The native API still requires its certificate-bound token and current endpoint approval.
2. In the maintenance window preserve the old server output, policy and verified backup before applying migration 020. Set `SECPAL_ANDROID_WORK_APP_VERSION=2026120801` on the isolated Android preview. Confirm the trusted signer fingerprint and the existing XCover7 hardware profile. The old build loses admission under this policy.
3. Verify that only the designated Samsung Galaxy XCover7 is connected. Update the app with the locally signed APK. Clear only `io.secpal` test application state on that handset if its previous endpoint prevents reenrollment. Use the existing enrollment and named tenant approval with the existing security keys. Verify the fresh endpoint ID, certificate, build and signer against the accepted server evidence. Retain the prior approval and revocation evidence according to policy.
4. Qualify new enrollment, denial before approval, the authorized site and workflow after approval, and fail-closed behavior after suspension or revocation. A factory reset requires a concrete device blocker. The personally owned handset is outside the test pool.

For the provisioning follow-up, preserve the activation and physical evidence for build `2026120801`. The missing-retention feedback changes the packaged Android client. Qualify build `2026120802` with the same isolated signer and the exact version pin, using the existing users, tenant and data. Its fresh attestation and approvals are required. The reviewed qualification server also supports browser provisioning while the preview is still pinned to `2026120801`, so the administrator can stage the server and verify the browser path before changing the APK and version pin. The older APK displays its original conflict message.

On the protected Android origin, sign in through the ordinary website with the existing synthetic tenant operator. In **My tenants**, select the admitted tenant, open **WORK**, and use **Verify with a hardware security key**. In **Roles** and **Access assignments**, issue the intended site-scoped worker, named confidential-recipient and proof-export rights as separate grants so each can be withdrawn independently. In **Guard logbook**, choose the site and open **Company settings** for the company retention rule or **Logbook settings** for site retention and **Confidential reporting recipients**. Save the effective rule and choose distinct primary and alternate site recipients. For a held entry, use its chronology and **Release retention hold** with fresh personal proof and a reason. Repeat the relevant assignment withdrawals from that same browser tenant while checking the native session.

For the session lifecycle follow-up, preserve the signed `2026120802` APK, its deployment and approval records, and the [physical logbook and export evidence](https://github.com/SecPal/secpal/pull/31#issuecomment-7520914355). Locally sign `2026120803` from the exact reviewed candidate, pin the new version and qualify its signer, attestation and endpoint approvals on the XCover7. Check expiry followed by same-employee sign-in, explicit logout, another employee and tenant selection including switching back. Each new session starts with a fresh organization chooser. During a transient connection loss on a valid session, ensure the protected view is hidden when validation fails and the unsent draft can return on reconnect.

Use the established browser tenant lifecycle if a second synthetic tenant is needed. A second tenant with no effective rule also allows a handset check of missing-retention feedback, retained draft and absence of a confirmation without changing policies for previously confirmed evidence. Check a successful proof and verify it against independently held evidence. While a picker is open, use normal navigation and record whether it cancels without a destination or the provider receives zero proof bytes. The single-task launcher cancelled the original picker on the previous physical build. Completion of that same picker after a replacement session or tenant switching remained physically unverified. Pair reachable handset transitions with Android instrumentation of launcher cancellation and native export authorization invalidation after tenant and session changes.

Provision the optional `secpal_guard_retention` login through the database administrator before migration on a fresh instance, or grant it schema usage and execute on the specific purge function through the migration authority after provisioning an existing installation. Use a separate credential. Apply migration 020 through the established migration service. Explicitly approve the initial logbook role and named member through the protected operator path, then use ordinary scoped delegation for subsequent assignments. The chosen company delegate needs the standing role and assignment authorities together with exactly the logbook privileges that they may delegate. A recipient grant is a separate direct site assignment. Existing memberships retain their permissions. To introduce the first delegable guard role into the isolated synthetic tenant, the approved migration operator binds `tenant`, `member`, `role_name` and the explicitly approved `permission_mask` in psql. The mask includes the existing **Manage roles** and **Manage assignments** bits plus the exact rights the named member may delegate. Include **Read sites** for site-scoped delegation. A tenant-wide confidentiality bit alone cannot read addressed reports. Subsequent assignments use the existing WORK role and assignment endpoints.

```sql
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(:'tenant'::uuid), 'hex'), 0));
WITH approved_member AS (
    SELECT t.id AS tenant_id, m.id AS membership_id, t.authority_epoch AS tenant_epoch, u.authority_epoch AS user_epoch
    FROM secpal.tenant t
    JOIN secpal.tenant_continuity live ON live.tenant_id = t.id
    JOIN secpal.tenant_membership m ON m.tenant_id = t.id AND m.tenant_epoch = t.authority_epoch
    JOIN secpal.live_user_identity u ON u.account_id = m.account_id
    WHERE t.id = :'tenant'::uuid AND m.id = :'member'::uuid AND m.state = 'active' AND u.state = 'active'
        AND secpal.has_standing_tenant_authority(t.id, m.id, t.authority_epoch, u.authority_epoch, 24)
), role AS (
    INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
    SELECT tenant_id, :'role_name', :'permission_mask'::bigint FROM approved_member
    RETURNING tenant_id, id
)
INSERT INTO secpal.tenant_assignment
    (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
SELECT m.tenant_id, m.membership_id, r.id, m.tenant_id, m.user_epoch, m.tenant_epoch, statement_timestamp()
FROM approved_member m JOIN role r USING (tenant_id);
COMMIT;
```

**Authority lifecycle boundary.** This is a controlled synthetic bootstrap in the existing database administration boundary. Ordinary scoped delegation works after that initial grant. Automatic extension of existing role masks and native enrollment of the first guard delegate are outside this slice. Identity or tenant recovery changes the relevant epochs and does not restore the old guard grants by itself. Complete the existing tenant recovery with fresh registered hardware first, reconcile revocations against current independent authority evidence and explicitly approve any synthetic guard re-grants. The guard admission table remains a separate restore gate.

Confirm exactly one assignment was inserted for the independently approved target before continuing. Run the initial admission or a reconciled recovery admission as `secpal_migration` under the same tenant advisory lock used by WORK. Use the agreed tenant UUID via a bound psql variable.

```sql
BEGIN;
SELECT pg_advisory_xact_lock(hashtextextended('secpal.tenant:' || encode(uuid_send(:'tenant'::uuid), 'hex'), 0));
INSERT INTO secpal.guard_logbook_admission (tenant_id)
SELECT tenant_id FROM secpal.tenant_continuity WHERE tenant_id = :'tenant'::uuid;
COMMIT;
```

Exercise the mobile sequence with synthetic data, including an alternate report hidden from its primary recipient, loss of a confidential follow-up grant while editing, interruption with a retry, and current endpoint revocation. Test a valid proof export on the device. While the document picker is open, separately exercise token expiry, sign-out or tenant change, site scope loss, confidential recipient withdrawal, export grant withdrawal and endpoint revocation. Verify that every affected provider receives zero proof bytes, including if access returns under a new session. Check Activity recreation, log output and application state for protected payloads. Record the signed APK digest, server revision, route, actual actor and site outcomes, and each denied case. Use the existing reference release workflow after independent review and protected integration. Leave productive WORK closed.
