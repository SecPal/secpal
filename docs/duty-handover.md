<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Duty handover in WORK

In the isolated browser integration build, select the organization, open **Take over duty** and choose the site. Android WORK offers the action on the selected site. Choose the duty area when multiple active logbooks exist. A site with no active logbook uses a site-wide declaration. The normal browser artifact retains its existing WORK admission boundary.

Review the server timestamp, open matters and their related entries. Add observations if needed, select acceptance or refusal, review the exact declaration and confirm it. Discarding an unsubmitted draft creates no record. If the reply is lost, retry the same declaration. A change to the presented information requires a fresh review. Each worker receives a personal receipt. The history covers the selected site across logbook changes, newest first. Declaring duty does not finish another worker's duty, change a matter, record time or transfer custody.

## Sources in the briefing

Migration 068 uses the same selection for online WORK and Android preparation. An open or reopened matter includes its visible contributions regardless of age. Separately, each category in the active book contributes its latest ordinary standalone event by occurrence time. At equal times the later content receipt takes precedence, with a stable tie break. A confidential, cancelled or unresolved offline entry cannot displace it. The category label comes from the recorded template. An entry linked to a closed matter is never treated as standalone.

**Show entry details** requests only the current ordinary content of that exact entry and version under current site and duty access. If the selection, access or connection changes, rely on the displayed snapshot time and refresh before using unavailable details. The offline briefing and historical receipts retain references, titles, category labels and event times. They do not include a copy of the additional details.

## Access and storage

Migration 046 leaves existing role values intact. The tenant role API represents the original 53 bits in `permissions` and a separate 15-bit value in `dutyPermissions`. Migration 057 keeps the first nine duty bits in the original database mask and stores the six additional online actions in `duty_actions`, initially zero. A single eligible grant must cover both parts of a delegation for its full duration. Scope and employment checks apply to both parts. The exact recovery masks 31, 65535 and 16777215 remain reserved for roles without additional actions. Assign extra actions separately when using one of these masks. No action is included in offline grants. Use [Request field permissions](../deploy/README.md#first-guard-duty) to obtain the exact covering grant, including any independently approved reporting actions. Never install test authority in a reference deployment.

| Duty mask | Purpose |
| --- | --- |
| 1 | Read handover information and personal receipts |
| 2 | Declare acceptance or refusal |
| 4 | Maintain notices |
| 8 | Configure duty rules |
| 16 | Amend declarations |
| 32 | Read protected evidence |
| 64 | Export evidence |
| 128 | Manage retention |
| 256 | Handle pending duty logbook actions at the site |
| 512 | Receive duty reports |
| 1024 | Transmit duty reports |
| 2048 | Review withheld duty originals |
| 4096 | Manage duty retention holds |
| 8192 | Erase eligible duty records |
| 16384 | Configure duty report routing |

Reading also requires active site access, site read, ordinary logbook read and operational admission. Declaring requires read and declaration rights. The server selects ordinary sources from the chosen logbook only. The transaction records a personal immutable original and an ordered site checkpoint. The full request identity is scoped to the tenant and membership. A changed request cannot reuse a receipt.

## Notices and amendments

Use **Create notice** to share a short operational message with authorized users in this duty area. Enter an optional duration in minutes. Online validity starts at server acceptance. The client uses the interval between the server sample and expiry with the monotonic time since the request started. At the earliest possible expiry and on resume, the current briefing is suspended until refreshed. The server checks validity again at confirmation. A changed briefing requires another review and retains the worker’s text. Historical receipts continue to show notices as recorded. Correcting a notice replaces it and requires a reason. Withdrawal and expiry never close a matter or restore an older notice. Keep confidential reports in their dedicated workflow.

On Android, prepare a grant with the notice permission. Migration 063 checks the notice writer and the declarant independently. Use **Create notice**, **Correct notice** or **Withdraw notice** without a duty decision. A replacement or withdrawal requires a reason. Only the personal original includes it. The validity period starts at the earliest possible offline capture time. Delayed acceptance never extends it. Migration 064 checks that the original notice was available at preparation and valid through the latest possible capture. Expiry in transit alone does not disqualify an earlier change. A changed area or superseded source requires clarification. A confirmed replacement suppresses its predecessor even when already expired at delivery.

Before the first transfer attempt, another worker with a valid personal grant for the same prepared area on that device sees pending notice changes separately. A correction or withdrawal marks the last prepared notice uncertain. Competing proposals remain visible together without choosing a winner. Timing uses the qualified capture window. When a replacement can no longer be shown as valid, its text disappears and the warning remains while the earlier notice is still in the prepared view. The next worker reviews the visible subset again after a change. The declaration preserves that subset without the author's reason, identity or draft. Refresh the preparation online after transfer for the current confirmed state.

Use **Amend receipt** on a personal declaration to add a correction, supplement or cancellation. Review the original area, decision, time and observations. An amendment refers to the original receipt ID, logbook (or entire site) and original briefing revision. This also applies after archival or creation of the first logbook. Both times are displayed in the original business zone. The reason and the original stay available in the history. A cancellation does not reverse a separate stock movement.

### Private receipts in disconnected Android WORK

Migration 069 prepares **My recent declarations** separately for each eligible credential. A personal sign-in and current site, logbook and duty read access are required. The device shows up to 50 own receipts within a fixed share of the encrypted preparation. A partial extract is labelled. Stock receipts additionally require equipment read access. The preparation time applies to the extract. Use the connected history for paging, original photos, updated processing status and proof export. The protected browser has no disconnected history.

The separate amendment permission enables **Correction**, **Supplement** and **Cancellation** without authorizing declarations, notices or movements. Select the original, give a reason and enter the new text for a correction or supplement. Review before confirming. The device signs the original receipt digest, original area and revision, latest known amendment and new statement under the personal grant. A second offline change to the same receipt is blocked while the first change or its custody receipt remains on this device. The device cannot infer permission to edit from a review decision. Check the current authorized online history before taking further action. A missing, cancelled or concurrently amended target goes to protected review. An amendment creates no new operational action. Current hardware verification remains required for evidence, review and retention administration.

## Checklists

Open **Configure checklist** under **Take over duty** while connected. The rule permission on the site allows a direct version for the selected duty area. Changing the company default also requires the company-wide rule permission. A direct version replaces the default for this area until a manager restores inheritance. An explicit empty version disables checks. A site-wide version belongs to the area without a logbook. Creating a book does not assign that version to the new book.

Migration 053 adds **Function check at duty handover** to the duty plan. Select radios, other equipment, individual keys or key sets in the company default or the area override. The rule applies once to each stored unit of the selected type. It can stand alone without free-form checklist points. The equipment movement policy, employee entitlements and receipt method are unchanged. An older client cannot clear an active function rule by omitting the field. Refresh the grant on a supported client to prepare the new plan offline.

Check the required scope and version before confirming. A recorded identity leaves the function check open. A failed test counts as an observation with a discrepancy. An unchecked function stays open even when the worker declares duty. The receipt retains that scope after another policy is applied or the item is issued.

Name up to 32 checks. Select required checks, checks eligible for collective confirmation, permitted exceptions for applicability, photo requirements for discrepancies and any operational action. Applying creates an immutable version. A concurrent change requires reopening the template. While a version is being applied, WORK hides the previous checklist and blocks review until it has loaded a fresh briefing. Personal notes remain editable. Users see the effective version and the exact group before confirming it. The group contains only eligible points that are still pending. Record discrepancies or skipped checks individually with a reason. Where applicable select an existing open matter and assign the relevant original from **Photo evidence**. Removing that original clears its assignment. Discarding closes the camera and clears the draft.

Review open checks, missing required photos and operational actions before accepting or refusing. **Declaration summary** starts with the decision and duty area. The checklist line counts required points still unchecked, optional points left unchecked, missing required photos and discrepancies separately. A documented discrepancy answers the point. If it needs a photo, that obligation remains open until a photo is assigned. Both pending and explicitly skipped points count as unchecked. A permitted **Not applicable** answer closes that point. Stock counts refer to individual required checks. A row can have multiple required checks and a single observation can cover several of them. The overview lists planned actions separately from delivery. An existing booking or continuing matter adds no new journal action. A new matter includes its opening entry and counts once. Review the details below, including any urgent instructions. Focus moves to **Declaration summary** and returns to **Review declaration** when going back to edit. Event times show the numeric UTC offset and the business time zone, including during the repeated hour at the end of daylight saving time. For example, one answered required point with a discrepancy and two untouched optional points give zero open required points and two unchecked optional points. An outstanding radio function test still produces **Requirements remain open** above both lines. This warning also covers missing mandatory photos. A personal declaration can document incomplete work. It never certifies compliance or authorizes unsafe work. A changed briefing requires review again. WORK identifies the changed sections and current check or item names without redisplaying expired notices. Answers for unchanged points are retained. Changed checks leave the group until the employee reviews the previous answer. This includes changes to journal targets and report rules. Continue editing a discrepancy or skipped check to keep its text and assigned photo. Select any optional report again. Discarding a previous answer removes its assignment and leaves the photo under **Photo evidence**. Review and discard answers for removed checks even if the new version is empty. The next review stays blocked while the server refreshes a conflicting version. The receipt contains the effective version and ordered answers, including the method of confirmation and any missing evidence. The offline client uses its approved snapshot. Prepare a fresh grant after changing a plan. Linking a matter records the reference only. Automatic reports and stock movements are separate work.

## Continuing matters

Migration 054 links a checklist point to ordinary open matters explicitly selected on an earlier declaration in the same site and book. Only matters already visible in the briefing can appear at that point. The link carries no observations, names, photos or private notes from a previous declaration. A closed matter disappears from the current check. Reopening restores its reference. Historical receipts keep their own knowledge at the time.

Select **Record continuing issue** and describe the current observation. The point requires individual attention and stays out of collective confirmation while its linked matter is open. An observation with a reference creates no second matter. A new discrepancy can be recorded separately. Changing a duty response does not resolve a logbook matter.

## Recording a new discrepancy

Migration 055 adds a logbook action per check. Choose an active ordinary template without fields or mandatory attachments. The rule binds the category and template version. Choose a single entry or an entry that opens a matter. With no rule or with a continuing reference, neither is created. The shared entry includes the check label and observation. Private notes and original photos stay with the declaration.

Review the destination and the text before confirming. Acceptance and refusal both record new findings. When the destination, retention policy and permissions allow it, the declaration, new entry and posting receipt commit together. The original signed declaration and point identify the obligation. A repeated request returns the same receipt. Offline, the obligation remains pending and is transferred with the original. Background transfer cannot book under expired permissions.

Under **Pending logbook actions at this site**, review the ordinary observation and the original destination. Use **Record in logbook**. The assigned handler needs duty read, the new handling permission, site read, logbook read and create, plus matter management when opening a matter. Coverage is evaluated per person and site. A rule manager sees an unstaffed warning only when an action in the selected book lacks an authorized handler. A read grant alone reveals no unstaffed work. It discloses no names, counts or observations. The handler can perform the task after the original worker leaves. The original declaration and posting record have separate authors and timestamps. The handler receives no personal history, inventory, notes, attachments or acceptance decision through the queue.

A changed or unavailable destination blocks posting. The task stays available for clarification. An offline entry uses the end of the capture interval as its time bound and includes both bounds in the observation. Report urgent matters directly through the established operational route.

### Reusing a stock movement

If a new observation concerns the exact movement that has already posted an ordinary entry in this book, select that movement at the check. The item and time identify the choice. WORK records the movement line, book, entry and entry version with the authorized inventory. For a batch, the selected line refers to the common journal entry. The declaration creates no second ordinary entry. An independent finding still uses its configured action. A required report remains independent, and a stock entry cannot replace a required open matter.

Only an accepted, current movement with a visible journal entry qualifies for immediate reuse. A lost reference requires reassignment or explicit removal.

With migration 067 and a new preparation, Android also offers **Pending on this device** for a visible local movement when the equipment policy records movements in the same general logbook. Select it only for that exact finding. The declaration retains the local movement reference and a pending matching task. The source, item and place come from the authorized stock view. Existing reports retain their own rules.

After synchronization, use **Match movement entry** in personal history or the assigned journal queue. Processing requires stock access and the usual posting authority. WORK verifies the original device, movement payloads, relevant predecessors and book. If the declaration arrives first, a required predecessor is missing, the source is under review or the entry has disappeared, the task stays open. An unrelated missing movement keeps the overall stock uncertain without blocking this link. It cannot create a replacement. A successful match records the existing entry and version separately from the original declaration. Repeating the action returns the same link.

## Duty reports

Migration 058 adds a WORK inbox for ordinary duty reports at the selected site. The destination is the group of authorized site recipients. No email, external service or personal address is involved. Keep confidential information in its separate reporting channel. Use the immediate operational channel for urgent issues, even when the report has been sent.

A planner with report routing permission on the relevant scope can configure a purpose, urgency and an optional or mandatory report per check. Company settings require company authority. A direct checklist replaces the standard for its area. Removing or replacing an existing reporting rule also requires routing permission. A suggestion starts unchecked. A mandatory report accompanies a new discrepancy even on refusal. An observation linked to an existing matter creates no report.

Offline, WORK cannot check current sender or recipient assignments. A selected report shows this limitation and stays pending until synchronization and transmission. The signed check is the pending order. An offline order waits for upload under the original author, even when employment has ended. The server tracks transmission independently of the declaration. Assign transmit and receive permissions separately alongside site, logbook and duty read. A sender sees the destination, purpose, check and creation time. Use **Send to site inbox**. A missing recipient records a failed attempt. Retry after an eligible recipient has been assigned. A retry of the same request returns its recorded outcome. A new attempt can succeed once.

Only current recipients can see the delivered observation in **Duty report inbox**. They receive no private notes, photographs, inventory, author or decision through the inbox. Opening the inbox does not acknowledge receipt. Use **Acknowledge receipt** to record receipt for the group. The personal view shows the latest state and the recorded attempts alongside the original across book changes. Operational queues are restricted to the selected duty area and require the corresponding action permission. To review work that predates the first book or belongs to an archived book, authorized staff explicitly select **Duty area for outstanding actions**. The briefing and any new declaration remain in the current area. Archiving a book does not permit posting to a replacement book. Cancelling a declaration stops unsent actions. Failed attempts, completed bookings, transmissions and acknowledgements remain on the personal receipt. A delivered message remains available for acknowledgement with a cancellation notice. The restore check verifies protected attempts, delivery and acknowledgement against their declared point. A changed receipt fails verification.

## Expected and observed stock

Migration 052 adds a joint offline permission window for stock inspection. Reading the stock section of a declaration, its photos or export also requires current equipment read access. Movement rights and personal receipt requirements remain independent. Choose **Inspect stock** by hand or identify a candidate with a supported label reader. Record the observed identity and location, access, condition, function, usability, seal and exact count as applicable. A scan leaves the observations unanswered. The expected count excludes issued keys and individual members of sets. Check the contents separately from the container. A seal number is text, including leading zeroes.

**Required checks in storage** lists only applicable checks from the recorded stock policy. The identity and condition checks cover stored units. A set counts once for identity. Its quantity check compares the count with its registered membership, or one for a set without individually registered contents. Material counts apply per storage location. Seal checks apply to the individual sealed object, including a storage place or a separately sealed member. A discrepancy remains visible even after an observation answers a check. An empty list of applicable checks says nothing about compliance.

**Recorded stock expectation** lists personal loans and issued equipment outside storage. **My stock observations** includes voluntary observations such as a function test. An item without established custody can be inspected without assuming it belongs in the cabinet. A later assignment changes the current inspection scope. Earlier receipts preserve their own scope and observations.

Use **Open separate stock movement** for an actual issue, return or finding. Each movement uses the ordinary equipment workflow and its own receipt. For a personal assignment select **Issue**, enable **Personal assignment**, choose the authorized employee and perform any required identity checks. Collect the required receipt before releasing the item. If the local reply is lost, keep the same form open and press **Record** again without editing or collecting a new signature. Android compares the entire original submission with the current personal proof, including all lines, recipients and the receipt. An identical request returns the local reference. A changed input, overlapping line ID or another sign-in cannot reuse that proof. After a change of user or a restart, check the stock and transfer status before taking any further action. Check the movement result before returning to the declaration. Discarding a duty draft does not undo a booking. Review changed expectations before confirming. The personal declaration preserves the stock presented and the observations without booking a movement.

After **Record finding**, check **Finding** and the item in the separate movement result. Offline, the result confirms local storage. A competing claim can still leave custody uncertain and issue blocked. The result appears in the open booking view. After leaving this view, check the authorized stock history for the server outcome before recording another movement.

### Recheck a changed expectation

Keep the declaration open while issuing a radio. Select **Back to inspection** after checking the movement result. **Expectation changed. Recheck** identifies observations that need attention. Select the affected row. Compare the earlier and current custody, check the device again and correct the proposed entries. Select **Confirm rechecked observation** or **Discard observation**. Editing a single field leaves the row provisional. Review of the declaration waits for each affected observation to be resolved. A row outside the current inventory can be discarded separately.

An individual radio keeps its observed identity, condition and function across a personal loan and a subsequent change of cabinet. A count that ceases to apply is identified before rechecking and excluded from the new observation. The required storage checks follow current custody. When the radio returns to storage, check it again. A material count stays at its own location. Consuming stock at A leaves a count at B intact. Rechecking an observation creates no movement.

For a disconnected inspection, prepare a fresh grant with both scopes. A pending movement marks its expectation provisional. Consumable changes apply to the affected item and place only. Transfers cover both ends. Visible movement lines reference their original payload digest, line and predecessor, including the separate seal and material streams. The receipt excludes recipient and signature details. An incomplete or ambiguous sequence remains unresolved. When the history is opened online the service can verify references to accepted equipment originals from the same endpoint, reconstruct their logical order and compare the resulting quantities. This separate result never replaces the provisional label or revises the historical expectation. A missing original or unavailable proof cannot establish the sequence.

If WORK cannot establish current custody, **Inspect stock** identifies the item as uncertain. Its last expected location belongs to the dated snapshot. It is excluded from the count of items known to be stored there. The applicable checks remain undetermined until reconciliation. Record what you can observe. Recording a function result alone cannot settle custody or the scope of required checks. A visible provisional movement can establish a provisional location or personal loan. The signed expectation keeps its original location and uncertainty flags.

A background transfer can finish while the prepared catalog still shows the earlier situation. The separate booking screen keeps issue blocked for an item with uncertain custody. Its last recorded condition describes the prepared data. Refresh the catalog in the foreground to compare the current authorized stock. Only the separate movement receipt establishes the server outcome.

**Reassess stock** appears separately on personal receipts for readers with current equipment history access. On each history page the service compares later arrivals with the original online decision or the offline preparation and capture interval. An explicit occurrence can predate an online booking. Overlapping times, unresolved movements, competing use of a predecessor and corrections to the recorded movement are distinguished. Affected material locations appear separately. A verified local reference does not resolve a concurrent booking. Ordinary subsequent movements do not change the earlier expectation. The assessment uses the equipment evidence still available at review time and does not become part of the signed original. If the movement part expires before its retained header, the display marks the event time as unavailable. Capture time cannot establish when a backdated event occurred. A missing comparison or history grant produces the same neutral availability message regardless of the underlying records. The assessment cannot reconstruct an erased movement.

The personal offline history shows the assessment as of preparation when the worker also has equipment history access. It carries a review indication for the original and, where applicable, the verification result for its movement references. It contains no details of later movements. The receipt and assessment have separate access checks. An older preparation or unavailable assessment says so explicitly. A later issue by itself does not change an earlier declaration.

## Evidence

In the qualified browser workflow, exporting requires both evidence and export rights, current scope and fresh personal hardware verification. **Export evidence** supplies the selected personal original, its opening nonce and any authorized attachments or device disclosure. Version 4 exposes no position, neighboring commitment or site count. A worker can obtain the same package again after another worker's declaration.

Migration 056 includes the salted receipt digests and ordered site checkpoints in the existing protected logbook snapshot. The duty section omits personal texts, attachments and opening nonces. The independent custodian uses the existing initialization, advancement and restore checks. A new snapshot must extend each trusted site chain and preserve each independently retained receipt. Individually released digests identify one receipt only. Keep the custody directory, snapshot and key separate from the primary and from personal exports.

On the authorized custody system, check the selected organization, site and receipt against the approved request. Release just the digest for that receipt through the approved independent channel. The verifier uses the digest to check the original document, attachment bytes and any signed offline disclosure.

```sh
scripts/verify-guard-evidence duty-reference "$custody" "$site" "$receipt"
scripts/verify-guard-evidence duty secpal-duty-evidence.json "$trusted_digest"
```

Versions 1 through 3 remain verifiable with the matching historical site checkpoint. Never derive the trusted value from the package. A personal proof establishes integrity of that receipt. The protected snapshot comparison establishes completeness against the independent reference.

### Optional external proof

Only where separately authorized for synthetic browser evidence, the custodian may add `--include-duty` to an existing approved `anchor-synthetic` run. The same calendar binding, independently salted commitments, persisted openings, retry behavior and Bitcoin verification apply. The flag is required for subsequent duty retries too. Offline captures, native WORK documents and whole duty site chains remain outside this external path. No calendar is configured by the migration. An unavailable or pending timestamp leaves the local receipt verifiable.

After a proof is available, the custodian can require an opening for this receipt using `duty-reference` with `--extension "$opening"`. The opening is released directly to the authorized verifier. Keep the primary logbook publisher separate. For independent confirmation, run the following command using local Bitcoin Core.

```sh
scripts/verify-guard-evidence duty secpal-duty-evidence.json "$trusted_digest" \
  --extension "$opening" --bitcoin-datadir "$bitcoin_data"
```

## Android offline declarations

A missing stock comparison or photo capability is identified for the current view without disclosing any restricted stock, roles or other assignments. When available, use **Photo evidence**, open the camera, capture the original and assign it to the relevant discrepancy. A required photo remains outstanding when capture is unavailable.

The persistent network job handles sealed declarations and separate movements made from **Open separate stock movement**, even if the draft is then discarded. It also follows a pending movement explicitly linked to a check and the necessary custody, material and seal predecessors within that installation, endpoint, tenant and site. A referenced line travels with its original signed group. Unrelated stock, confidential entries and ordinary journal work remain outside this job. An older independent movement without a duty link still uses normal foreground reconciliation.

The job obtains no new grant. While signed out it sends the original submission unchanged, using only the original binding and the existing custody path for historical bindings. After a terminal movement receipt the active device keeps the old expectation unavailable for another issue until a successful foreground stock refresh and reconciliation. Neither a background receipt nor a declaration grants movement authority.

After local confirmation, the personal receipt shows the decision, area, capture interval in the site zone, photo count when present and a reference. **My pending duty records** counts local uploads including blocked deliveries. **My duty records in server custody** counts separate acknowledgements of protected delivery. These receipts describe the original handoff to the server. They neither predict later acceptance nor indicate whether review is still open. A review decision alone leaves the personal display unchanged. Only authorized reviewers can see the decision in the review view.

When the original declaration requests reports, the private offline receipt shows their count and an immediate action reminder if any requested report was urgent. It excludes unselected suggestions, report content and recipients. This describes the original request even if the upload is blocked or withheld. Check transmission and acknowledgement separately in the authorized online history. A missing summary on an older receipt gives no evidence about reports.

A lost local reply triggers a check of the protected queue for that request. Both lists are limited to the active membership, deployment, endpoint, tenant, policy, site and permitted area. They contain no notes or photo bytes. Check online history for accepted declarations.

Migration 047 adds scoped offline admission and custody of signed originals. Only a personal credential with the required site, logbook and duty permissions can open the prepared briefing. Its deadline is bounded by the device grant, employment and relevant assignments. These rights are evaluated separately from equipment permissions. On the shared endpoint, sign in offline and open **Take over duty**. Check the preparation time and the visible notices. An area exceeding the 32,000-byte briefing budget retains its authorized label and reports that online access is required. If the combined snapshot does not fit, offline duty is marked unavailable without disclosing any other area.

A disconnected online draft can be continued after a new personal offline verification for the same membership, site and area. Declaration drafts transfer the observations, decision and captured photos in memory. A notice draft needs the separate notice permission. It retains the notice text, personal reason and duration. A correction or withdrawal requires the exact source to remain active in the prepared area. Review the offline data again before confirming. An uncertain online submission keeps its original request for online retry and cannot be converted into a new offline declaration. A short outage alone does not save a draft on disk.

The native client derives notice validity from the latest possible capture instant and rejects changes to the subset between review and save. Local confirmation follows an encrypted outbox write. Personal notes and pending declaration status stay private by default. The connected preparation cycle submits sealed originals even when signed out. The server verifies the grant, original author and capture window and binds the accepted record to the protected original in one transaction. Repeating the same original returns its receipt. A membership suspension recorded after normal expiry still permits historical submission when the original assignment remains unrevoked. Revocation, ambiguous times and changed authority require clarification. This path never renews authority. The personal receipt distinguishes the offline interval, snapshot time and server acceptance.

## Review a withheld declaration

Migration 060 adds **Review withheld offline declarations** to the protected browser history. The reviewer needs current site, logbook, duty, evidence and clarification rights and personal hardware verification. Select the relevant area or an archived or former site-wide task scope. The list excludes the reviewer's own submissions. It shows the original decision, capture interval, authorization deadline, receipt time, reason for withholding and digest. Personal notes, findings, keys, names and photos stay in custody.

Record why the original must remain excluded or why a new inspection on site is necessary. A new inspection requires separate action. The review receipt binds the decision to the handler, the signed payload and the protected archive. A repeated request returns the same receipt. An altered request or competing decision conflicts. The original remains withheld. Review creates no posting, report, transfer or renewed permission. The isolated restore check verifies the receipt against that exact original.

Migration 066 adds independent custody for withheld originals. The backup snapshot carries separate commitments for the protected capture, encrypted photos and any review. The first independent advance after upgrade establishes the baseline for existing cases. Subsequent comparisons reject missing or changed commitments, including a return to the pre-review state. These commitments cannot open a personal acceptance receipt and are excluded from external calendar submission. The local recovery check still requires the archive, historical keys and all retained files.

## Photos, sharing and transfer

Migration 048 stores each validated JPEG under an individual wrapped encryption key in the same transaction as the declaration or protected custody. Use **Photo evidence** in the declaration. Android WORK captures directly into memory. The isolated browser accepts JPEG files with the same metadata restrictions. Read access requires current personal scope and evidence permission. An evidence export additionally requires the export permission and hardware verification. Version 2 includes the original bytes in manifest order. The verifier checks the type, length, digest and chain and rejects a missing or altered photo.

Migration 049 computes an independent window for optional local sharing with the additional notice permission. The checkbox applies to the entire observation text, up to 500 characters. Editing the text clears the choice. Only another authorized worker in the same prepared grant and area can see the provisional text. A separate sign-in is required. The decision, author, photos and drafts are excluded. Local visibility ends before transfer begins. A subsequent receipt preserves any provisional observations used at its review. These observations create no permanent shared notice or matter.

After an explicit server response confirming protected custody, Android replaces the local upload with an encrypted personal status receipt. The request ID and version must both match. The receipt retains a retry digest, context, decision, interval, photo count and any report summary. It contains no personal note, authentication proof or photo bytes. A missing status or mismatched reply keeps the original for retry. A withheld receipt reports the outcome at transfer time. Consult the authorized review view for later decisions. A blocked upload without a custody acknowledgement still needs its original.

Before writing a confirmed original, WORK requests a persistent Android network job on the same serialized transport queue. A local receipt confirms storage only. If Android refuses the request, WORK checks for retained files again when the activity stops, returns, prepares offline access or starts in a new process. It leaves an existing job and its backoff intact during these checks. If Android refuses scheduling and the process ends, delivery may have to wait for the next app start. Android controls network eligibility and execution in power saving modes. Neither a connected network nor a scheduled job guarantees a delivery time.

For both current and historical registrations, WORK opens each scheduled HTTPS connection through the [network assigned by Android](https://developer.android.com/reference/android/app/job/JobParameters#getNetwork()). The assignment must also match the default network accessible to WORK. This prevents selecting a different underlying network when an app VPN is active. If the assignment is missing, blocked or changes, WORK leaves unconfirmed originals queued for a fresh job. It never switches the process route or falls back to another connection for the request. The approved host, certificate checks, endpoint keys and separate custody path still apply. The foreground transport continues to use the app default.

The job submits sealed duty originals and eligible movements without fetching a grant or obtaining a personal session. A temporarily unreadable file stays protected. Independent readable originals continue in the same pass. If a missing movement reference might belong to an unreadable group, dependent records wait for a complete scan. Android controls retries with exponential backoff starting at 30 seconds. Lost responses leave the same signed submission queued for a matching receipt. Count accepted originals separately from transmission attempts.

Before attempting a notice transfer, the device marks the affected prepared area in encrypted storage. The mark survives a lost response and restart. Until a new preparation, WORK identifies possible stale notices, blocks correction and withdrawal of the old source and requires renewed review of a declaration. Its signed capture records the uncertainty. On returning to the foreground while connected and outside a personal offline session, WORK requests a fresh preparation. A historical registration never refreshes an active view. Foreground reconciliation remains available. Android persists an accepted job across reboot. Each previous registration uses its original certificate and protected storage on the separate recovery queue. Only the custody endpoint accepts those submissions. No user authority survives reboot.

## Retention and deletion holds

In the protected browser, verify the personal hardware key and open **Retention and deletion holds**. Migration 061 starts without a predefined retention period. Only a retention manager can edit periods. A company rule also requires company-wide authority. Choose a purpose and a duration in 24-hour days. The site setting covers every duty area at that site. A company purpose rule and an all-purpose site rule with different durations require an explicit site-and-purpose rule first. Removing that combined rule while the conflict exists is blocked.

Each change adds a version. The schedule shows the applicable scope, version and deadline for each purpose. The clock starts on the latest server receipt in the group, including amendments, accepted pending movements and follow-up receipts. An active notice has no running retention clock. Its last replacement governs the whole chain. The clock starts on actual expiry or explicit withdrawal. An indefinite notice stays protected while active, regardless of earlier expiry dates. The schedule shows the last version, effective end and the hold status for the group. Movement references are separate from the equipment ledger. No operation here changes a balance, assignment or signature.

Viewing the original groups requires evidence access and a hold or deletion grant. Select the area and identify the original by time and reference. A hold covers the original, associated changes, attachments and follow-up receipts. Enter a reason and a review interval. The review date does not release a hold. Only an explicit release with its own reason does so. Deletion authority alone cannot place or release holds or reveal the reasons. A hold never grants additional access to a declaration.

### Execute a qualified erasure in isolation

Migration 062 adds a separate erasure order. The operator needs the deletion grant, evidence access, current site access and hardware verification. **Review erasure** becomes available when the applicable periods in the group have elapsed, the required follow-ups have been processed or cancelled and no hold applies. An already delivered report still needs acknowledgement after cancellation. Missing or uncertain stock links require a current equipment reader to reconcile the signed sources before ordering erasure. The worker's original stock view stays unchanged. Review the scope and confirm. The order is pending until independent execution. A later hold, release, material change to the group or change to its effective rule versions requires a fresh decision.

For synthetic qualification only, use the existing independent guard custody directory and separate backup and retention services. Review the duty periods alongside the ordinary policies before approving them. The normal guard maintenance command leaves duty records untouched. Use the explicit duty mode only for the authorized test population.

```sh
scripts/verify-guard-evidence authorize-retention "$custody" "$backup_service"
scripts/verify-guard-evidence maintain "$custody" "$backup_service" "$retention_service" --duty
```

The service rechecks the exact deletion assignments, identity and tenant epochs under the tenant lock. The service uses a single decision time taken after acquiring the lock for the business date, grant start and expiry, notice status and retention deadline. A new assignment cannot reactivate an order made under a withdrawn grant. The independent process compares the policy versions, deadlines, applicable purposes and ordered receipt commitments before allowing commit. A durable preparation record permits reconciliation after interruption. At final erasure the service removes the declaration, dependent corrections, protected captures, any remaining photos, hold details, posting links and report receipts together. An inventory movement or logbook source has its own lifecycle. A closed position retains the chain commitment and, for offline originals, a one-way retry lookup and payload digest. It contains no worker, book, opening nonce or receipt identifier. Online request IDs expire after 12 hours with up to five minutes of initial clock skew, before the minimum 24-hour retention period ends. An earlier backup with the original must fail independent reconciliation. Historical backups and previously issued exports require their own disposition.

### Withheld originals

Migration 070 keeps withheld originals outside the accepted event chain. In **Retention and deletion holds**, identify **Withheld original** by area, server receipt time and reference. The retention view verifies the original and the separate review against their protected archives. It omits employee notes, review reasons and photographs. An unresolved original has no retention start and cannot be erased. Both supported review outcomes keep the original excluded. A new inspection is a separate action.

The recorded review time starts the existing purpose periods for declaration or notice, proof and any photos. Missing durations block the corresponding deletion. A hold protects the entire original until an explicit, reasoned release. Releasing a hold invalidates earlier orders. The reviewer, hold operator and deletion operator each need their specific authority and current hardware verification. A photo-only order leaves the encrypted evidence and review available for restore. Final erasure requires its own effective order.

The independent service processes accepted groups first. If that batch contains targets, a subsequent duty maintenance pass handles outstanding custody orders. Verify the policy, reference and pending transaction between passes. Check that the independent controls, closure and final retry marker cannot disappear and that a retired original cannot reappear. The one-way marker keeps retries withheld without retaining the author, decision or original text. The next successful Android preparation asks the approved endpoint for exact closure matches. A missing reply, different device or photo-only closure preserves the local status. No personal session is required. An obsolete registration cannot prepare a new view.

### Shorter photo periods

Migration 065 distinguishes the encrypted original photos from their signed manifests. Set the declaration period first. A shorter photo period creates a separate opportunity to erase the originals. A longer photo period would require retaining the declaration past its own period. WORK rejects this combination, including conflicts introduced by inheritance or removal of an override. Resolve any existing conflict before ordering erasure. Periods on the inseparable signed record, proof and follow-up links are minimum periods. Final erasure waits for the latest applicable deadline and requires a period for each purpose.

When only the photo period has elapsed, review **Erasure scope · original photos only**. All holds, pending actions and authority checks still apply. The order cannot authorize erasure of the receipt when its deadline arrives. Review that scope separately. After partial erasure, the receipt retains its signed manifest and shows when the photos were erased. No photo bytes can be retrieved. Restore verification checks the closure against the recorded rule, the interval and the absence of the originals.

Version 5 personal exports require the original receipt reference and an independent closure reference. Obtain both for the same authorized receipt from the updated custody state. Release only the two values for that receipt.

```sh
receipt_digest=$(scripts/verify-guard-evidence duty-reference "$custody" "$site" "$receipt")
closed=$(scripts/verify-guard-evidence duty-reference "$custody" "$site" "$receipt" --photo-closure)
scripts/verify-guard-evidence duty secpal.json "$receipt_digest" --photo-closure "$closed"
```

Withheld uploads outside the declaration chain and device-local copies need separate lifecycle qualification.

## Verify an isolated restore

Use the backup reader, the matching database and historical installation key material on the isolated recovery environment. With the application identity settings and `SECPAL_GUARD_BACKUP_CONNECTION_FILE` set as for the guard attachment check, run the following command at a consistent backup point and again against the restore.

```sh
dotnet SecPal.dll --verify-duty "$tenant"
```

Retain the first result separately and compare the complete output. It includes a fingerprint over the ordered site checkpoints, offline archives and original photo digests. The read-only check validates the chains, decrypts accepted and withheld captures, verifies endpoint signatures and elapsed intervals, compares the submitted brief with the historical declaration and decrypts photos against their manifests. A successful local check alone cannot establish that the database contains the latest checkpoint. A changed archive, absent file, missing key generation or different reference requires investigation before use.

Migration 050 permits the personal export to verify its own accepted capture. Version 3 exports the confirmed document, original photos, device signature on the archived payload digest and selected timing and authority details. The device public key and signature are bound to the independent site checkpoint through the disclosure hash. The verifier uses OpenSSL for this signature. Personal authenticator data and the unfiltered prepared area stay in protected storage. The exported digest alone cannot reconstruct the private original or verify the personal authentication ceremony. A version 4 export retains the attestation bound at acceptance. Earlier confirmations without a bound attestation cannot acquire one retrospectively.

## Qualification boundary

Use synthetic data only. The browser has no protected offline copy. Record the exact revision and test environment for each result.

| Check | What the result establishes | Separate checks still required |
| --- | --- | --- |
| Chromium WORK with PostgreSQL | Personal declaration, changed expectations in the same draft, signed receipt input, lost reply and one equipment booking | Android transport and physical input |
| Packaged WORK with an offline browser context | Form behaviour, including issue, return, recheck and submission to a simulated native bridge | Native storage, time binding, scheduled transfer and device authentication |
| Android instrumentation with synthetic grants and a simulated receiver | Native projection, protected queue, restart and retry for the exercised paths | End-to-end transfer to the qualified server and physical product acceptance |
| Photo policy transaction with inert storage rows | Eligibility, holds, partial and final erasure | Actual file validation, decryption, export and restore |

Run the complete `scripts/integration-test` in the confined decoder environment. The two **duty photo lifetime** stages use a real JPEG and the synthetic persistence fixture after authority verification. Compare the signed document, its independent receipt reference, the separate photo closure and the remaining attachments after restore. Check rejection of a changed closure, missing original and restored deleted state. This fixture starts after personal verification. Exercise the physical ceremony and camera separately.

Use the [Android qualification procedure](../work/android/README.md#disconnected-duty-declaration-candidate) for the actual handset. Interactive grant refresh requires a running app. Physical qualification, full operational recovery and independent external anchoring remain outstanding.
