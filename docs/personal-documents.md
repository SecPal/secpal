<!--
SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Personal documents: server integration boundary

The ordinary server includes personal document intake, disabled by default. Use only in protected installations with synthetic data until independently qualified. No register connection, WORK review, original download, release of a qualification or permission to work. A technical `Accepted` is not a business decision. No original, text, search or export rights follow from it.

## Regular host and USER API

Use the regular product publish and its matching isolated `guard-page` converter. The
[isolated OCR worker](../tests/DocumentOutput/README.md) is optional. Its absence
or failure never changes technical acceptance. No test sign-in, synthetic converter,
self-grant or request provisioning endpoint is added by the host.

On a **fresh, isolated Linux installation** configure regular USER identity,
protected HTTPS and the runtime DB as in the [deployment runbook](../deploy/README.md).
Migrate separately. Only the USER server needs these two additional settings:

- `SECPAL_DOCUMENT_DIRECTORY`: canonical absolute path to a dedicated local directory
  containing only `control/` and `content/`. All three directories must be private
  (0700). At first setup provision an empty writable `control/.lock` (0600).
- `SECPAL_DOCUMENT_KEY_FILE`: canonical absolute path to a separate file (0400 or
  0600, mount read-only) containing **exactly 32 raw CSPRNG bytes**, no encoding or
  newline. Do not reuse the identity, attachment, database or backup secrets.

Provision as the unprivileged application UID with umask 077. Keep both paths
outside the static tree, identity and guard storage and separate from one another.
Use trusted parents, no links or alias mounts, no other writers or automatic
backups. The server checks Linux ownership, modes, file types and links, not
randomness, mount provenance or backup policy. Retain the same wrapping key,
lease and directories across restarts; **never** initialize them from a startup
script. See [storage and recovery](#storage-erasure-and-recovery) before any
restore, interruption or decommissioning.

Omit **both** settings to leave the service, sweep and routes absent. Supplying
just one, blank values, missing USER identity, unsafe storage or a failed recovery
blocks startup. No temporary store, generated key or fallback login. Removing
settings is not erasure: while stopped or disabled no sweep runs. Keep cleanup
operational until outstanding retention and erasure obligations are resolved.

On the employment screen an initial collection 404 leaves the document panel absent. A later 404 after a successful list clears the panel and warns of lost access; 403 and service errors are not an absent feature. A missing conversion worker leaves a protected submission retryable; it never produces an accepted view. The host reconciles before serving and runs the same singleton as a hosted service. Don't expose the listener directly; disable proxy body spooling, caching and sensitive request logging.

Apply the guard cutover through 073 as documented in [the logbook runbook](guard-logbook.md). The personal document migrations follow as 074–085 (access, request, release, review, qualification intake, use, exact selection, scoped filtering, bounded qualification pages, latest-request selection, use mandates and their authority checks). **Upgrading from 084:** 085 closes all outstanding mandates and requests because 084 cannot establish uninterrupted target membership. Apply it with the matching server and repeat first issuance where needed. History and individual document releases remain intact. Recreate disposable databases of earlier drafts that used overlapping numbers; never rename applied migrations or rewrite `secpal.schema_migrations`.

### Request evidence in Personnel (WORK)

New requests require the corresponding USER document service, not a feature flag
on WORK. Run one such host per installation. After recovery and listener startup,
the host holds a PostgreSQL session lock for the live installation and exact
configured origin. Allow one dedicated, non-pooled runtime connection in
addition to the normal pool; no transaction-pooling proxy for this connection.
Each successful sweep refreshes it. A stopped service, disconnected session or
failed sweep loses the announcement; PostgreSQL closes an idle session after
45 seconds. WORK checks when offering **and** issuing, including when it runs
in another process on the same database. This signals service readiness, not
external routing, availability of a particular employee's device, document
conversion, or a delivery receipt. Verify the actual protected USER route
through the installation proxy separately.

For the regular online path, use an enrolled device approved for the organization and a personal account with its own approved hardware key set. Start sign-in in **SecPal WORK**, select **Request documents or manage qualification document use**, sign in with the personal passkey, check the device reference and verify with the separate hardware key. Continue to the app. Verification lasts five minutes from the assertion, not from code exchange. Sign in again to renew. The sign-in browser grants no personnel access.

Select the organization and **Manage qualification requests**. No site permission is required. Choose the employee reference, employment and existing qualification claim. Check the recipient, title and UTC submission/deletion deadline before requesting. To withdraw, select the active request and check its deadline. After an uncertain response reload before acting. No submission status, contents, recognition or usage rights are included. The Android request routes are limited to listing actionable choices under `/api/work/android/tenants/{membership}/qualification-requests`, issuing at `/{employee}/{qualification}` and withdrawing at `/{employee}/{qualification}/{requestId}/withdraw`. Writes use the revision and, for issuance only, the UTC deadline described below. Certificate-bound OAuth, live session, endpoint approval and personal proof are independent requirements. A separate WORK process does **not** need the USER vault or its key. It can withdraw an existing request even if USER is down or the recipient's personal access is suspended. It cannot grant or revoke use of a document served elsewhere.

For synthetic browser integration only, in the selected employer's **Personnel directory**, open the employee, record a qualification claim **without** an evidence reference and choose **Request qualification evidence**. For a renewal, use a new claim, not a change to an already verified record. Check the recipient and title (shown to the employee), the current employment and the explicitly authorised UTC submission/deletion deadline. No default duration or post-employment access period applies. The resulting reference identifies the request, not a receipt. The employee signs in independently and opens **My employment information** in USER. No WORK endpoint is needed to submit.

The existing WORK endpoint gate, selected membership, hardware proof, CSRF and transaction apply. An ordinary browser on the standard server is **not** a qualified WORK endpoint. Use the existing isolated WORK integration environment for qualification. The requesting role needs ReadPersonnel, ReadEmployment, ReadQualifications and ManageQualifications at this employee's current establishment or company. No self-request. The current link to another active account and personal access to this employment must already be in place; requesting does not grant either. No onboarding or former employment here. No content or submission status is disclosed to staff. Recording an independent evidence reference and verifying that exact version remain separate actions. No deployment approval follows.

`POST /api/work/tenants/{membershipId}/personnel/{employee}/qualifications/{qualification}/requests` takes the current `intake.revision` from the employee detail and `deleteAt` in UTC (`Z`). The server fixes the request ID, recipient, link, period, qualification version, issuer and authority epochs. Stale forms and duplicates require refresh. `POST …/requests/{requestId}/withdraw` takes the current revision. Withdrawal blocks further access; a replacement request has a new ID. Staff with all four current permissions can still withdraw while the recipient's personal access or membership is suspended or the USER host is unavailable. Restoring access cannot undo withdrawal. Within an open case, obtain a fresh USER confirmation after discard, definitive rejection or pending receipt expiry. A changed link, different evidence version or invalidated qualification cannot take over a submission. Withdrawal is not a deletion receipt. The original deletion deadline still applies even without access. Early lifecycle erasure remains a trusted `EraseAsync` action, not a row deletion.

Migration 078 deliberately fails if unattributable fixture requests remain. Recreate disposable databases with an earlier draft of 078 before testing this revision. Use a fresh disposable test database; do not fabricate historical assignments or delete required evidence. Direct runtime table privileges remain denied. `exercise-personal-documents` runs a scoped WORK assignment through `TenantStore` and submits it over the USER HTTP interface. Isolated storage and browser fixtures may separately prepare synthetic cases; they grant no application authority.

### USER API

Under `/api/identity/documents`:

- GET the collection or `/{id}` for the caller's requests. Each has `id, employer, purpose` (qualification), `qualification` (title), `deleteAt, retentionUntil, status, pageCount, confirmation, attempt, reviewId`. `deleteAt` is the current deadline: while queued, interrupted or awaiting review it is the earlier of receipt + 15 minutes and the case deadline. `retentionUntil` is the unchanged case deadline, also the deletion time after acceptance. Show the employer, purpose, case and selected input for explicit confirmation. Refresh after returning from file selection. The opaque confirmation expires in ten minutes and binds the live session and exact case; do not log or persist it.
- POST `/{id}/submit` with that value in `X-Document-Confirmation`, a known-length raw `application/octet-stream` body, no content encoding. POST `/{id}/resume` without a body **with the selected submission’s `X-Document-Confirmation`** to process a queued or retryable submission. The server checks its attempt under the processing lock; an earlier attempt cannot start processing a replacement. Both require the ordinary same-origin session and fresh `X-CSRF-Token` from `/api/identity/csrf`. Success returns the current request. States: `open` → `queued` → `retry`, `legibilityUnclear` or `accepted`. Only `queued` and `retry` offer processing. Busy: 429. Refresh after 409; definitive rejection: 422, no rejection archive. No status or page disclosure for closed or unauthorized ids.
- GET `/{id}/pages/{page}` for one 1-based accepted page: JSON `page, pageCount, width, height, bytes` (Base64 zlib RGB8). Authorization is rechecked after authenticated decryption, immediately before the bounded response. No reusable blob URLs. All responses are no-store.

### Several photos, one submission

Use the same confirmation, submit and resume calls for one ordered set of
photos. Review all pages, replacements, removals, order and turns before
sending. Web checks the whole proposed set on every change and again at
submission: up to 16 million pixels per camera frame, 200 million in total
**before** scaling, plus the independent rendered RGB and framed byte limits.
An addition or replacement over budget leaves the previous pages for
review, not a silently truncated submission. These local previews use only
the camera's own JPEGs. Imported files are identified by name, type and
size; they are neither rendered directly nor uploaded for preview.

An explicit 429 can pause a camera draft in memory, hidden. Refresh checks
the list and the original session and case binding before showing it again.
Confirm again before sending. A different employer cannot take over a draft.
Loss of access, leaving the page or expiry of the original binding clears it.
Never automatically replay a POST, especially after an unknown outcome.
This is not a recovery path for imported files.

The body for one unturned photo remains the original JPEG. For
multiple photos or a single turned photo, submit exactly:

| Field | Encoding |
| --- | --- |
| Version | Eight ASCII bytes `SPCAP001` |
| Page count | One byte, 1–100 |
| For each page in confirmed order | One byte of clockwise quarter-turns (0–3, after EXIF orientation), four bytes of unsigned big-endian length, then exactly that many original JPEG bytes |

No other fields, padding, archives, nested submissions or trailing data.
The 32 MiB limit includes all headers. This framing is **not** evidence of
camera provenance. It does not confer any rights. The protected original is
the exact whole sequence, including metadata, order and turns. Reopening it
internally authenticates the whole object before reading the JPEG slices.
Do not rotate or re-encode originals. The views, OCR and PDF use the separate
oriented pages, not original file metadata. Resubmitting different order or
turns is a different submission, not a retry.

One queue slot, deadline, conversion budget and deletion apply to the entire
case. The [confined conversion](guard-page.md#complete-document-conversion-separate-from-guard-admission)
limits input to 25 million pixels per photo and 200 million across the set;
rendered RGB is limited to 128 MiB total. A definitive page or limit
rejection erases the entire submission. A worker outage, interruption or
incomplete protocol keeps the original retryable within its retention
period. Unclear legibility after a complete conversion is different: do
not retry. Neither state provides a partial view or fallback to raw photos.

## Personal legibility check

The converter cannot attest to reliable recognition, even when it finds sharp strokes. The only available OCR is a later, separately authorized **uncertain** reading aid. Therefore all fully converted personal qualifications from this worker require one visual decision. Do not start OCR to decide whether to ask. Do not ask again if OCR completes or changes. A trusted conversion that does not flag uncertain recognition still requires review if any page has unclear detail. Neither test can override a missing or unusable page, a source restriction or an unsafe conversion.

- Only the authenticated submitter with current personal access can open the review. The case is resolved again for each page and write. The session-bound confirmation and each page receipt pin the review version, attempt and current authority generation. A personal access change, membership suspension, or change of the employer or period binding invalidates the outstanding proof even if reversed between checks. After reauthorization the person can review the same still-pending raster afresh within its original deadline. No original, text, search, copy, export, recognition or third-party access. The ordinary accepted-page route remains unavailable.
- Under `/{id}/review/{reviewId}`, send `X-Document-Confirmation` on every call. GET `/pages/{page}` returns the verified passive page plus `X-Document-View` and a short-lived `X-Document-Review` receipt for this session, case, rendition and page. The Web viewer counts only successfully displayed full pages, not thumbnails. Receipts prove delivery authorization, not that a person actually read the page. A changed context, failed recheck, expiry or hidden document clears the viewer. Reopen explicitly under current authority; never persist the receipts.
- POST `/readable` with the ordered JSON array of receipts for **all** pages, or POST `/discard` without a body. Both require the ordinary origin and antiforgery checks. Under the storage gate only the current pending version may transition. For either decision, seal and flush the candidate slot before rechecking live authority. Immediately before atomic replacement check the pending intake deadline, the confirmation and, for acceptance, the earliest signed page expiry together. Expired proof alone leaves the review unchanged; expired intake erases the original and view together. The ten-minute confirmation window can end before the intake deadline; refreshing does not extend intake. Readable requires the complete authenticated content and retains that exact view as accepted until the original case deadline. This is not a qualification decision.
- Discard commits by atomically replacing the sealed slot with a keyless, content-free `Replacing` intent. This drops the old wrapped key and binds one fresh `attempt` to the same case. Remove all content immediately. The attempt cannot be used or offered until cleanup succeeds and the case and access are checked again. An old picker or late decision cannot fill or discard it. No original or page is reused. The new receipt gets its own processing window bounded by the unchanged case deadline. On interruption before or after unlink the sweep finishes the same intent, without minting another attempt. Final erasure and case expiry take precedence. No empty slot is ever reopened. A failed intent write is not a committed decision; failed cleanup is not acknowledged as deletion. Refresh after an unknown outcome rather than replaying a write.
- Pre-review unclear slots without a raster are migrated at recovery to explicit technical resume to reconstruct a complete view from the protected original. Their old deadline is unchanged. Normal review slots retain the verified pages across restart. Neither pending state grants ordinary use or survives its deletion deadline.

## Explicit use of an accepted view

The raster response also identifies the visible revision in `X-Document-View` (UUID). This is not a capability. A different view requires a new release. No partial-page grants: authorize the exact **entire** visible page set or do not grant. There is no operation granting access to native source text, metadata or the original.

Migration 079 leaves every existing role unchanged. The separate right is `qualificationUse` (bit 62, not part of the 53-bit JSON number or duty actions). Neither initial administration nor the [company and personnel extensions](../deploy/README.md#company-organization-and-personnel) include it. The existing role editor requires a single independently covering assignment for delegation. It is not available through these routes. Do not copy fixture roles or provision this right by editing data.

### First mandate (084–085)

Use the qualified online Android WORK client and the installation administration on the same origin. This procedure grants **only management of submitters’ use of accepted qualification documents**, for one named member at one establishment until a specific instant. It grants no read rights, no delegation authority and no access to documents for the confirming administrator.

1. As standing company-wide personnel administrator, sign in with the personal hardware step and select the company. Under `/api/work/android/tenants/{membership}/qualification-mandates`, GET `/members` and `/units` list candidates. The base GET lists pending and active mandates. Use `?after={next}` for further pages. POST `/preview` with `memberId`, `establishmentId` and a future `validUntil` (UTC, whole seconds). Check the other member by name **and** ID, the company, establishment, sole right and exact end. A preview has no effect.
2. Submit the unchanged preview as `mandate` to POST `/options` with `action: "request"` and `checked: true`. Open the same-origin system browser at `/work/mandate-proof` with the one-time ticket in the fragment only. Never copy, log or forward that ticket. Compare the action and full fingerprint with WORK. Use a fresh approved personal hardware key. The browser only hands back an assertion through `/api/identity/work-mandate/{options,verify}`; it cannot read the directory, submit the request or revoke authority. Return to the **same** Android session, endpoint and membership within two minutes. POST `/verify` with the ticket. Only this response confirms submission. Do not replay an uncertain operation.
3. Give the request ID and fingerprint to a different installation administrator over a trusted channel. Keep the originating WORK session active and selected. Before the displayed approval deadline (at most 15 minutes), the administrator must independently check the requester, target member, company, establishment, right, deadline and fingerprint. Under `/api/identity/tenant-establishment/qualification-mandates`, POST `/review` with `requestId` and `fingerprint`, then `/options` with the same pair and `checked: true`. POST `/verify` with this exact request and a fresh personal security-key assertion. Login or device approval alone is insufficient. Neither the requester nor the beneficiary may confirm, even in a different session.
4. To withdraw a pending or active mandate, a competent standing personnel administrator selects it from the base GET and repeats step 2 with `action: "revoke"`. No beneficiary cooperation is necessary. A successful request or withdrawal consumes the personal proof; sign in afresh before further personnel operations. After recovery start again, including independent confirmation.

At confirmation the server rechecks the exact requesting device, its organizational approval and its evidence against the current Android policy and attestation status. A restricted chain or unavailable current status prevents activation. Check the pending state before obtaining a fresh confirmation. The requester's one-time proof has already been consumed; the administrator can still confirm after 30 seconds, within the displayed deadline.

Every use requires current scope, personal hardware proof, a qualified and approved endpoint and separate ReadPersonnel, ReadEmployment and ReadQualifications rights at the employee's actual establishment. The mandate cannot cover role definition or assignment, even in combination with other grants.

Suspending or revoking the **recipient's membership** permanently ends all its pending and active mandates in that company. Reactivating the membership and reassigning read rights does not restore them. A temporary **account suspension** blocks approval and use but does not itself terminate the mandate. A mandate that expires or ends no longer authorizes even an open selection. Individual document releases already made remain in effect.

### Grant or withdraw use

**Android WORK:** Configure USER and qualified Android WORK on the **same server process** for decisions and USER output, with one registered document service, one protected vault and the existing key. No second mount, cross-process content lookup or key distribution. A requests-only WORK host omits the use action and rejects decision routes with 503. Sign in with the separate hardware step above. Select the organization and **Manage document use**. This is independent of permission to request documents. Choose the employee, employment and qualification; compare the request, exact accepted version, page count and deletion deadline. Select text, search and copying together; add PDF only if permitted. Independently establish that source use is lawful for all selected purposes and explicitly confirm it after choosing them. If in doubt, do not release. Choose **Grant use to the submitter**. To end use, reopen the granted version and choose **Revoke use**. No source confirmation is needed to revoke. The grant neither accepts a qualification nor clears the employee for duty.

In either Android directory, enter the **Exact personnel reference** and choose **Apply filter**. To go straight to an existing request, also enter the full **Request ID** shown with the selected case, not the qualification or accepted version ID. **Show all** clears both fields. Editing clears the selection and previous page history. Filtering does not renew the five-minute proof.

POST to the directory itself with JSON `{reference, requestId?, cursor?}` for this read, keeping personnel references out of URLs. The server matches the complete reference using the directory's case-insensitive uniqueness rule and, if supplied, the exact request. Both conditions and the current scoped rights apply before pagination. No access follows from knowing either identifier.

Under `/api/work/android/tenants/{membership}/qualification-use`, GET lists only scoped choices with accepted sealed manifests. Both Android directories return up to 25 choices and an opaque `next` cursor. Follow **Next** (`?cursor=…` for unfiltered GET, same filter and `cursor` in the body for POST) even on an empty page: a batch of authorized requests may have no eligible manifests. The cursor is bound to the session, endpoint, membership, directory and filter, not an access grant. The requests list advances by qualification ID, the use list by request ID. Reopen to include newly eligible earlier entries. GET `/{employee}/{qualification}/{requestId}` resolves the current option and POST there submits the decision. After re-employment a previous request with a release may still be selected for revocation, never for a new grant. No release transfers to the new request. A list item is not proof of intact content. Selection and grant both recheck the complete stored view; a missing page blocks a grant but does not prevent revocation. After loss of confirmation reload before doing anything else. No offline decisions or automatic retries.

The server methods for qualified Android WORK are not browser routes. The caller must pass the personally authenticated WORK session and verified endpoint, selected membership, employee, qualification and request ID to `PersonalDocuments.QualificationUseAsync` outside a tenant transaction. Current endpoint approval, personal hardware proof, ReadPersonnel, ReadEmployment, ReadQualifications and ManageQualificationUse are required at the employee's actual unit. No self-grant, document content, original or verification authority. Only the exact accepted request, period, view, page count, deadline, decision status and opaque revision are returned. The server verifies the sealed source and every page before granting. The trusted converter must separately attest unrestricted technical use; unknown or missing evidence denies use.

For `ChangeQualificationUseAsync`, submit the current view and revision with separate affirmative `SourceChecked` (lawful source use independently established) and `Words` (text, search and copy together). `Pdf` is an additional explicit choice. For withdrawal set only `Withdraw` and clear all three choices. Withdraw before changing a grant; refresh after a conflict or unknown outcome. A new decision has a new identity even for identical choices. Neither change alters the deletion deadline. No direct runtime table privileges or USER grant route.

All single-document use routes require the current request's `X-Document-Confirmation`. All writes, including search, require the same CSRF and origin checks as submission. Treat 404 as no access and 409 as a changed binding; discard stale state, never offer a cached fallback. Requests, responses, searches, headers and bodies must not be logged, spooled or persisted by the client or proxy.

- GET `/{id}/use` → `viewId, export, binding`. Pin all three at selection; match the raster header. The opaque binding identifies continuity of the session, case, attempt, accepted view, release and personal authority generation. It is not a capability. Send it unchanged in `X-Document-Use` for text, OCR and PDF. For search and search checks join the bindings in request order with a single period. The server independently resolves current rights and checks the original attempt, generation, expiry and bindings inside the output barrier.
- Check `/use` against the pinned values again before showing a released view, copying selected text or handing the complete PDF to the browser. Discard changed selections and pending output; require deliberate reselection even after an identical regrant or a brief suspension. Already released clipboard contents or downloads cannot be recalled.
- GET `/{id}/use/{viewId}/pages/{page}` → `status` (`missing` or `uncertain`), `retry`, and `words` (`text, order, left, top, width, height`, order from zero, raster pixels). Only if `retry`, POST the same URL with no body to perform/retry OCR. A blank result is distinct from a busy or unavailable worker. At most one conversion or OCR runs; back off on 429/503 or `retry`. The worker receives only decoded pixels of a sealed, accepted page. Never treat OCR as reliable evidence.
- POST `/search` with known-length JSON (≤64 KiB), `query` (1–128 UTF-16 units, nonblank), `documents` (1–16 distinct `{id, viewId, confirmation}` objects per batch instead of a confirmation header). Never put queries in the URL. NFC, invariant lowercase, collapsed query whitespace, literal substring. `hits` gives the first match per matching page (`id, viewId, page, first, last` with inclusive word indices); `missing` gives pages without words (`id, viewId, page, retry`). No partial answer on denied documents. No automatic OCR. Scan authenticated per-page text in memory, not a persistent search index.

  Before showing list results and while they remain visible, POST `/search/check` with the same `documents` and binding header but without the query. Match the returned `binding` against the entire ordered header, including documents without hits. This checks all selections together without repeating the search.

  The released viewer uses the same search POST with just its bound document. It checks the returned word range against the loaded page, continues within a page and wraps once. A miss returns to the starting page. Neither a miss nor a failed search triggers a scan of every raster. Recheck `/use` before showing results. The 90 requests/minute limit still applies.
- POST `/{id}/use/{viewId}/pdf` without a body for a derived attachment. `X-Document-Text` is `uncertain` or `incomplete` if any page has no words. Uses only the common PDF writer, which may decline a large document (422) rather than truncate it. No export file is stored.

A single authorization barrier checks the complete selection again just before output, holding lifecycle, tenant, request, session and release locks through the bounded write. OCR runs outside this barrier and must reacquire the same release before storing or returning results. Completed OCR is sealed with the document key and a distinct page/view-specific binding, published by rename inside the view directory. Interrupted temporary files are swept; regeneration uses the raster, not the original. Erasure covers the whole tree and drains active work. Managed strings are transient, not a guarantee of forensic memory erasure.

## Calling the service

- Use one `PersonalDocuments` instance per deployment, also as a hosted service for recovery and expiry. Supply the application's runtime data source, `IdentityProcess`, configured origin, clock, logger, converter and exclusively leased `DocumentStorage`. Do not start a second worker or use shared network storage. Run `SweepAsync` successfully before serving requests after restart. Keep the sweeper running even without a logged-in user.
- The owning server workflow must resolve an **already authorized** case: a unique, random, never recycled request `Id`, intended tenant, exact employee-membership link, employment period, account, purpose and UTC deletion deadline. Bind it to the employer, purpose and case the user saw and confirmed. Re-resolve on every operation. Never bind `DocumentCase`, a session, a verifier or a retention decision from request data. The storage service does not issue cases, decide who may request one, or create a personnel grant. Only a current explicitly enabled own USER employment is supported; no pre-start, post-employment, administrative, selected WORK or inferred access. Migration 074 checks the live session, origin, process, account, tenant continuity, membership and epoch, exact live link, personal access and current local period under the existing lifecycle and tenant locks.
- Supply a fresh managed USER session to `SubmitAsync`, `StatusAsync` and `ResumeAsync`. Bound the request **before** buffering; no multipart disk spill. One live original per case, at most 32 MiB. The caller owns and clears its input buffer. Same attempt and bytes retry idempotently. Never automatically resubmit; obtain the current attempt and confirm again after discard, refusal or pending expiry. `Queued` is protected receipt, `Busy` means no slot taken (32 pending per instance), `Retry` is unfinished technical work. The workflow schedules `ResumeAsync` while authorized, including after interrupted work; reauthenticate after a process restart. No bearer saved, no unattended acceptance on stale authority. At most one conversion runs. Only explicit resume processes a queued or technically interrupted case.
- `IDocumentConverter.ConvertAsync(byte[], CancellationToken)` receives the exact original, never a password. Use [`DocumentConverter`](guard-page.md#complete-document-conversion-separate-from-guard-admission) with the matching confined worker beside the application. The trusted adapter owns isolated decoding, content identification, source restrictions, a minimum visible-detail check, completeness checks and hard time/resource limits. It must honor cancellation, drain the worker, dispose temporary data and return only owned buffers. No parser fallback. `Pending` preserves the encrypted input; `Rejected` erases. `Success` requires PDF/JPEG/PNG identification and 1–100 ordered, consistently counted RGB8 pages (zlib, edges 1–1600, total raw ≤128 MiB; JPEG and PNG exactly one page). The server checks bounds, sequence and exact frames, not the source's true page count independently. The service wipes borrowed bytes and rechecks authorization before publishing the complete view. The page set has its own identity, bound to the immutable original through the sealed manifest. No OCR dependency.
- Every page counts, including backs: there is no trusted optional-page designation. A single row or column, a 2×2 tile or a solid field with at most one different pixel definitively fails intake. Otherwise the converter looks for [resolved strokes](guard-page.md#complete-document-conversion-separate-from-guard-admission) in the final visible pixels. If no page definitively fails but **any** page lacks the stroke signal, the qualification stays at `legibilityUnclear`, neither accepted nor rejected. The encrypted receipt still counts towards the 32-slot bound. Its `deleteAt` shows the earlier of receipt + 15 minutes and the case deadline. Normal expiry erases it. A refresh, restart, duplicate submission of the same bytes or explicit resume cannot restart conversion or extend this deadline. Current authority is still required even to see the status.
- A review decision affects only this version. Neither the stroke check nor OCR decides whether a qualification is valid. Review and acceptance do not change the uncertainty of recognition.

## Internal raster export

`PersonalDocuments.ExportAsync` is not a USER endpoint or a permission provider. Only an owning server workflow may supply the exact accepted `ViewId` and a current policy for the **entire unredacted view**. The policy must check source and business rights to both export and copy for that session, case and revision. Deny when unknown, partial, redaction-dependent or not independently authorized. No such grant is installed here. The callback runs under the lifecycle and storage locks: use a bounded local decision, never re-enter the service.

The service authenticates and decodes each stored page in manifest order under the same RGB limits as intake. It passes only those pixels to `ReleasedPage.FromSubmission` and [the PDF writer](../tests/DocumentOutput/README.md), never PDF strings, OCR, embedded metadata or source streams. All text statuses are pending. A session, case, expiry or policy failure yields no file; a damaged page fails the whole operation. The service rechecks authority before returning. The caller must enforce current rights at delivery and clear the returned buffer afterwards. No persisted export, original download or independent retention. Qualify memory use, lock duration, delivery and deletion before enabling any real workflow.

## Storage, erasure and recovery

Use two dedicated, private, non-overlapping local directories, no symlinks, no other writers, restrictive umask and bounded encrypted storage. Provision an empty, writable `control/.lock` **only at initial setup**. It is both the exclusive lease and persistent deletion state. Do not truncate, replace, rotate or restore it, even after a clean stop. Never create a fresh control directory as recovery. Use a separate deployment document wrapping key (32 random bytes, outside both directories and the DB). A sealed slot holds context, source digest, receipt time, state, random 256-bit document key and view manifest. In **content** the original and each page are encrypted before writing. AES-256-GCM v1 uses random 96-bit nonces, 128-bit tags and domain/slot/representation binding. Publication is by same-directory manifest rename. No payloads in PostgreSQL, WAL or application logs. No backups, snapshots, indexers, crash dumps or other copies of immediate-erasure data or control keys.

Before writing a first or fresh qualification original, reserve its slot with a sealed, keyless `Receiving` record. Only publishing the queued slot commits receipt. On interruption, erase the temporary slot, original and reservation; a bare folder or empty slot is **never** evidence of permission to try again. A replacement after discard already has its own keyless reservation.

An interrupted reservation, definitive conversion rejection (422) or pending expiry before the qualification request deadline closes that receipt permanently. For these transitions the lease records an authenticated retry intent (old slot and request IDs) before erasure. After cleanup, publish `control/<request>.next` by rename, binding the closed and fresh opaque slots to the request. A failed pointer write does not delay deletion or count as success. The sweep retries from the lease only if the destination still matches the predecessor. Replay cannot advance a newer destination. A trusted purpose end settles pending retirements first and closes even an unused successor. Only current USER authority and a fresh confirmation allow another submission. The request ID, staff-visible revision and authorized retention deadline do not change. No retry after acceptance, final purpose end or request expiry, or for register copies.

Pending lifetime is at most 15 minutes from receipt, never extended by retries. The case deadline also applies to accepted documents. Access checks enforce expiry; the hosted sweep runs every 15 seconds. Only the authorized lifecycle owner may call `EraseAsync` for rejection, purpose end or retention, after resolving legal holds. For final erasure (not the explicit replacement transition), before invalidating the slot and wrapped key, storage appends the opaque slot id to `.lock` and flushes it to disk. A recorded intent denies access as soon as the store reopens, even if clearing the slot failed. The sweep retries cleanup. Only retire intents after the empty slot marker, temporary slot cleanup and removal of the entire content tree. Empty opaque slots deny replays. The service also waits for active conversion or OCR buffers to drain before acknowledging erasure.

A failed write or unlink is not success. Preserve the current control state, keep access blocked, correct storage faults and retry. A malformed or incomplete record blocks opening; never skip it. Even if recording fails, storage still attempts to invalidate the slot. If neither write succeeds there is no reliable on-disk denial across restart. If both the retry intent and pointer fail to persist, a tombstone alone cannot restore the offer. If control storage is unavailable or inconsistent, stop serving, reconcile outstanding deletion requests with the owner and recheck before reopening. Never roll back control with content. A logical restore of synthetic qualifications is exercised below. This does **not** qualify host loss, control rollback or loss, forensic erasure, backup custody, power-loss durability, PITR or distributed recovery.

`RegisterUploadedAsync` is a deletion event only. Disabled without `IRegisterUploadVerifier`; a qualified adapter must authenticate an actual successful register upload bound to the exact case and original digest. Neither selection, a transfer attempt, a client boolean nor later administrative approval is the trigger. The event source must replay outstanding confirmed uploads until erasure is verified, including after interruption. Never retain either side in evidence. No adapter is furnished or claimed. No sensitive use until these contracts, custody, trusted time, access, failure recovery, immediate deletion across all copies and independent review are qualified.

### Restart with older content

Keep the application and workers stopped, the recovered database quarantined and ingress closed. Establish the current independent control directory (including `.lock` and closed slots), wrapping key, outstanding erasures, trusted time and compatible application version **before** opening any content. Never copy, recreate or roll back control from the recovery set. Missing or unverifiable authority is a stop condition; the store cannot detect a substituted control history. An old request, release or identity row is not evidence of current access. Do not populate continuity or session tables to make a restored database live.

Open the recovered content under the exclusive lease. The first `SweepAsync` must succeed before serving. It removes closed trees, applies deadlines and authenticates remaining originals, all accepted pages and any saved OCR against the slots. Absent OCR is retryable. If a required object is missing or authentication fails, keep access blocked, reconcile against a compatible permitted copy and retry the full startup check. Do not clear slots, fabricate pages or resubmit. Later periodic sweeps are for cleanup, not continuous integrity scans. Independently reconcile current identity, employment, assignments and use decisions before considering any access. The probe does not perform that authority recovery.

### Isolated logical restore probe

Use a new private offline PostgreSQL 19 test cluster with the roles and freshly migrated `secpal` database from the integration check below. No other writers, credentials or application traffic. Use a private disposable directory `$scratch`, restrictive umask and the Release fixture. Supply separate migration and runtime connection files `$scratch/{secpal,secpal_recovery}.{migration,runtime}` for the two databases in this cluster. PostgreSQL tools use its private socket. Run once, stopping on any error; discard the entire cluster and scratch area even on failure. Never use these fixture commands on existing installations.

```bash
set -eu
umask 077
export SECPAL_TEST_FIXTURE="$scratch/probe"
mkdir "$SECPAL_TEST_FIXTURE"
probe() {
  SECPAL_MIGRATION_CONNECTION_FILE="$scratch/$1.migration" \
  SECPAL_RUNTIME_CONNECTION_FILE="$scratch/$1.runtime" \
    dotnet tests/IdentityFixture/bin/Release/net11.0/SecPal.IdentityFixture.dll document-recovery "$2"
}
probe secpal prepare
pg_dump -U secpal_backup -d secpal --schema=secpal --format=custom \
  --enable-row-security --no-unlogged-table-data > "$scratch/old.dump"
cp -r "$SECPAL_TEST_FIXTURE/live" "$scratch/old-content"
probe secpal erase
createdb -T template0 -O secpal_migration secpal_recovery
psql -X -v ON_ERROR_STOP=1 -d postgres -c 'REVOKE ALL ON DATABASE secpal_recovery FROM PUBLIC; GRANT CONNECT ON DATABASE secpal_recovery TO secpal_runtime'
pg_restore -U secpal_migration -d secpal_recovery --exit-on-error \
  --single-transaction --no-owner < "$scratch/old.dump"
mv "$scratch/old-content" "$SECPAL_TEST_FIXTURE/restored"
probe secpal_recovery restore
dropdb secpal_recovery
probe secpal current
```

Only two already accepted synthetic qualifications are copied, before purpose end. No register copies, rejected or pending submissions, document keys, control, sessions or immediate-erasure material in the snapshots. Conversion and OCR outcomes are synthetic. Each phase runs in a new process. After revocation and erasure, the restored database must contain the old view decisions but no live continuity or sessions. The probe checks denial, stale tree cleanup and failed restart with a missing page or mismatched source/OCR. Only the **current source database** supplies a fresh synthetic session for the last phase. Even with a valid assignment, the closed case must not reopen. The retained original, both pages and OCR are checked internally against the restored content; USER receives raster access only, not the revoked text, search or PDF permissions.

## Integration check

Use an empty disposable PostgreSQL database with `deploy/roles.sql` and the normal `SecPal --migrate` entry point. Set `SECPAL_MIGRATION_CONNECTION_FILE` and `SECPAL_RUNTIME_CONNECTION_FILE` to separate test role files and `SECPAL_TEST_FIXTURE` to a new private temporary directory. In an isolated Linux test tree build `tests/IdentityFixture` (`-c Release`), then run `dotnet tests/IdentityFixture/bin/Release/net11.0/SecPal.IdentityFixture.dll exercise-personal-documents`. The fixture seeds a fresh installation, runs the server path against PostgreSQL as runtime, and uses synthetic converter and receipt outcomes. It exercises Kestrel over a private Unix socket with the application cookie handler, CSRF, live database sessions, another member, session and authority revocation, confirmations and page output. The disposable fixture issues cookies in-process for seeded sessions, not via a login route. Repeat on a fresh database with `-p:SecPalAndroidWork=Qualification` for the mapped WORK handlers: independent request host without local storage, USER rejection and retry, accepted two-page version, separate decision on the USER host without request authority, search, PDF and withdrawal. A fresh WORK exchange after 14,050 earlier candidates exercises both filtered directories, grant and withdrawal through Kestrel with the application’s `identity-login` rate limiter. The fixture checks the first two pages before and after refreshing single-request statistics, follows both use continuations to an accepted case after removing later pending requests, and withdraws a late request with its personnel-detail revision. The test supplies the authenticated Android feature after synthetic enrollment and actual session redemption; it separately rejects browser requests through the real OAuth filter. For mandates, synthetic ES256 authenticators sign the actual challenges. The mapped WORK handlers and Kestrel browser routes exercise request with just standing personnel authority (65535), independent approval, discovery by personnel reference with only the three read rights plus the mandate, decision and early withdrawal. Negative cases include substituted challenges, replay, changed or unavailable Android status (synthetic status responses), attempted delegation, membership suspension and stale selections. No mandate or action proof is seeded. This does not qualify TLS, a physical key, a device or the complete UI. Directly seeded invalid releases are negative storage tests only. Its Linux lifecycle check invokes `document-recovery interrupt` and `restart` in separate processes with a read-only slot and writable lease. These internal phases test failed early erasure and denial before the first sweep, separately from the four restore phases above. It does not test passkey sign-in. Use a disposable fixture output directory without a real OCR worker. The fixture temporarily installs an OCR protocol peer there, checks the RGB input, exercises failure, delay, revoked output, page substitution, search, PDF and concurrent erasure, then removes the peer. Discard this database and directory. This is not a converter, OCR quality, browser or register qualification.

Product CI (`scripts/integration-test`) first exercises the regular publish with `tests/document-host`: disabled routes, anonymous denial, configuration failures and interrupted erasure on restart. The processing check uses a separate fresh database, migrates it twice, and runs the conversion and processing checks with the installed `guard-page` worker. This includes a real two-page qualification submission over Kestrel. The test restores the initially missing worker, resumes without resubmitting, checks the protected original, and verifies that acceptance gives no text or export rights. It also checks refusal of restricted or incomplete inputs, ordered RGB/PDF round trips, restart, tampering and joint erasure. The real-worker and browser probes use isolated setup releases; the runtime assignment and release path is exercised separately in `exercise-personal-documents`.

To require **real OCR**, set `SECPAL_TEST_DOCUMENT_OCR` to the absolute path of the [offline OCR stage's app/ directory](../tests/DocumentOutput/README.md#offline-qualification) when running `scripts/integration-test`. If not set, the script picks up an OCR worker or models in the product publish directory. For the individual check use the same fresh role files, database and fixture directory as above, plus the test tools and matching converter installed as in Product CI:

```sh
python3 -B tests/guard-page --conversion "$SECPAL_TEST_FIXTURE_DLL" --processing --ocr "$STAGE/app"
```

With a stage, missing inputs or failed recognition fail the test. A disposable fixture copy first checks pending recognition, then uses the real worker and both models. It must find the phrase only on page two, recover the positioned words without a worker, respect revocation and separate PDF permission, and produce a searchable derivative with the same rendered pixels. Without a stage, the test instead requires retryable missing text and an explicitly incomplete PDF. The separate protocol peer never substitutes for the real-worker pass. These are synthetic server checks, not browser, sign-in, OCR quality or register qualification.

### Published USER browser check

Product verification requires this check. After inventory and output probes,
`tests/DocumentOutput/qualify-image` passes the verified, reloaded OCR image ID
to `scripts/integration-test --document-browser`. The unmodified image first
runs `--migrate` twice on each new database. A separate read-only container runs
the same image's normal entrypoint, Web client, server, converter, OCR worker and
models. The test checks the running image, command, mounts and anonymous denial.
No replacement DLL, extra publish, migration credential or fixture in the serving
container. Test data and content releases are provisioned separately. HTTPS uses
an ephemeral loopback port; a skipped test cannot supply the required closed slot.

For a local run without the image, use the normal disposable product publish
**including the built Web client**, not the WORK publish. In the integration
environment above, after building the Web client, synthetic helpers and OCR stage:

```sh
cp artifacts/synthetic/guard-page artifacts/app/
cp -R "$STAGE/app/." artifacts/app/
SECPAL_TEST_DOCUMENT_BROWSER=1 scripts/integration-test artifacts/app artifacts/synthetic
```

The local opt-in uses port 18081 by default (`SECPAL_TEST_DOCUMENT_PORT` to override). Both paths need the existing test readers (`mutool`, `cjpeg` and Python with Pillow). They use the same two synthetic sheets three ways: a text PDF with additional invisible text, an image-only PDF rasterized from that fixture, and a synthetic camera stream made from the same raster pages. A fourth run (`review`) uses a single plus on page two that lacks the stroke signal. It checks the plus and background on the displayed canvas, revokes and restores access between checks, verifies dismissal, changes session after fresh display, checks refusal, discards and verifies removal from the vault, submits the text PDF under the same request, compares both accepted canvases with the reviewed pixels and checks expiry, empty slot and drained erasure log without OCR. It has its own disposable installation like the other runs, preserving the normal rate limit. The camera supplies page two first and page one sideways. Chromium captures the photos, reorders them and corrects the rotation. Each change requires fresh confirmation.

Each run recreates the disposable database, starts a separate HTTPS listener on localhost and provisions an employment, assignment and virtual passkey, not a session. Chromium signs in through the application. A second login after selection must invalidate the old confirmation **before** any upload. The browser then submits once, resumes conversion, checks both pages, confirms readability, checks the unreleased preview, runs both OCR pages after the test owner releases the exact view, searches from the list, opens the highlighted page, checks both a hit and a miss inside the viewer via `/search` and downloads a searchable copy.

MuPDF reads the actual download back: exactly “First page” on page one and “Training record” on page two. The check compares both rendered sheets with the synthetic originals and checks for visible ink at the extracted words. The test removes the release, observes withdrawal, then checks the real expiry sweep, empty control slot, settled `.lock`, missing content and denied access. Allow at least a minute per input for the assigned deadline. Discard the local test publish afterwards. Neither run qualifies a physical camera, authenticator, proxy, restore or production deployment.
