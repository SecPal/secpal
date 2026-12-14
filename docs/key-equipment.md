<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Individual site keys and radios

Migration 039 uses the existing admitted tenant and active site. Existing roles do not acquire any new rights. Use an authorized synthetic fixture with explicit scoped assignments for qualification. Do not edit an operational role to run the fixture. The normal administrator cannot delegate permissions they do not hold.

## Roles and setup

All access requires Read sites and Read stock. In the existing tenant role mask bits 41 through 52 mean read stock, issue, receive, document, manage inventory, manage recipient rules, authorize exceptions, resolve, read history, read evidence, export and manage retention, respectively. A site grant applies only at that site. The tenant-wide retention permission is required for the company default. Administrative changes and detailed evidence require the existing personal browser hardware proof. Reading history does not grant evidence access. Export additionally requires the export permission.

Open Keys and equipment, select the site and expand Administration. Configure a company retention purpose, receipt requirement and number of days. Configure site overrides as needed. For automatic journal entries first configure the general book with an active non-confidential Information template without required fields, a resolved retention rule, and the book management permission. A site without inventory needs no setup.

Create the named storage location and specify exclusive, documented shared or partially undocumented control. Register each object separately with ownership, management and usual place. The selected site owns the stock record. Optional identifiers are search aids. Verify actual initial custody, condition and usability before issuing. An item starts unchecked and closed to regular issue. Configure the recipient rule online. Select existing employee references with personnel authority or register a site-specific external person or firm. A one-time visitor needs no account. Confirm actual affiliation for each firm-based handover. Review the rule revision before replacing it. The time interval is inclusive at the beginning and exclusive at the end. Use an ISO timestamp with an explicit UTC offset. Display uses the site's current tenant business zone. A repeated local hour needs a distinct offset.

## Operational record

A personally authenticated operator explicitly confirms the actual action. The receiver can sign on the touch surface after seeing the statement, individual item, recipient, purpose, deadline and exception. The original is the 320 × 128 one-bit raster, row-major, most significant bit first, 40 bytes per row. It has no stroke timing or pressure. The statement and image bind to the movement ID and are invalidated on edit. The service validates the statement and raster. This provides no assertion of verified identity, liability, biometric authentication or qualified electronic signature.

A site policy may override the company receipt mode. An item may override the site. An explicit emergency authorization carries its own mode, defined reason, named recipient or firm, bounded validity and possible review. It can be predefined or single use. The approver cannot invoke their own approval. A reason alone gives no authority. A missing required signature stops regular issue. If the exchange already occurred, record a discrepancy under documentation authority. Without it use the operational fallback and have an authorized employee record the actual time and reason as a late observation.

Receive by checking the individual object and actual storage. Never identify a key returner. A finding ends the open loan at observation and keeps a discrepancy for review. A known usable item can be issued again while earlier circumstances remain open. Report uncertain custody separately. A broken radio can be present but unavailable. A correction adds a statement against one's own record. A resolution adds a decision and, when custody is uncertain, requires a physical place. A decline leaves the withheld original intact.

## Synchronization and evidence

Use an in-place WORK update following [the Android procedure](../work/android/README.md). The personal grant and historical roster reuse [offline capture and transfer](guard-logbook.md). The stock permission mask and expiry are separate from logbook permissions. Pending projections are rebuilt from the protected queue. No prior signature or private guard draft is passed to the next employee. Until a post-receipt refresh succeeds, an interrupted transfer marks only the affected item uncertain. The protected original remains replayable. Recheck the entire capture interval for a time-limited issue. A reboot without fresh authority blocks protected capture. The signed capture retains its initial proof. Neither the phone clock nor the sender's current identity decides who acted.

The same tenant transaction locks admission, validates the request against the predecessor and rule, appends the event, updates custody and optionally appends one general-book entry. A retry of the same original returns its receipt. A different request body using the same ID conflicts. Independently competing claims require review. The logbook records the operation without the stock ID, movement ID, recipient or signature. Its text never updates custody. The stock event's journal ID is the authoritative association. An authorized history reader can look up the event. An independent evidence reader needs their own permissions.

Export a movement with evidence and compare it to a checkpoint retained independently before restore. Use the existing verifier with the checkpoint expressed as 64 hexadecimal digits.

```sh
scripts/verify-guard-evidence equipment movement.json "$TRUSTED_CHECKPOINT"
```

This checks the supplied parts against a trusted commitment. It reports absent parts. It does not establish that a deletion was authorized, that no entire event is missing or that an external timestamp exists. Preserve the database, historical application data-protection keys, independent checkpoints and authorized deletion record separately. In isolation, restore to the matching schema, reconcile custody before admission, compare open loans and inventory, verify surviving originals and reproduce authorized deletions before allowing synchronization. Run `SecPal --verify-equipment TENANT_UUID` with the isolated backup reader and matching historical keys to verify current projections and decrypt surviving originals. Check both an issued and a returned item, an effective hold and a spent retry. Never admit a restored snapshot based only on its own checkpoint.

## Retention and use limits

For this slice the measurable start is server intake. Store each duration with its purpose at admission. A site-wide duration conflicting with a category requires an explicit combined override. The protected signed payload expires no later than its embedded personal or signature data. Active custody retains the required recipient until closure. Use the dedicated retention account in a controlled maintenance transaction to call `secpal.expire_equipment(tenant_id, site_id)` for the intended admitted scope. It serializes against the tenant lock. A time-limited hold preserves the selected original. Record release with a reason. The remaining spent marker prevents re-creation on retry. The journal and its attachments retain their separate policies. An unresolved historical question alone does not extend retention.

Before using personal data, determine lawful purpose, necessity, notice, access, retention and deletion for the specific deployment under [GDPR Articles 5, 6, 13, 17, 25 and 32](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng). For German employee data also assess [BDSG § 26](https://www.gesetze-im-internet.de/bdsg_2018/__26.html) and any applicable co-determination under [BetrVG § 87(1)(6)](https://www.gesetze-im-internet.de/betrvg/__87.html). Classify actual documents under [BewachV § 21](https://www.gesetze-im-internet.de/bewachv_2019/__21.html) before applying a statutory period. No universal key-register period is supplied. Distinguish the touch acknowledgement from a qualified signature under [eIDAS Article 25](https://eur-lex.europa.eu/eli/reg/2014/910/oj/deu).

Synthetic qualification only. Require independent review, an isolated restore and in-place physical tests before protected integration. Manual identification is the test path. Scanners, external signature devices and personal NFC login are outside this qualification.
