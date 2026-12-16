<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Duty handover in WORK

In the isolated browser integration build, select the organization, open **Take over duty** and choose the site. Android WORK offers the action on the selected site. Choose the duty area when multiple active logbooks exist. A site with no active logbook uses a site-wide declaration. The normal browser artifact retains its existing WORK admission boundary.

Review the server timestamp, open matters and their related entries. Add observations if needed, select acceptance or refusal, review the exact declaration and confirm it. Discarding an unsubmitted draft creates no record. If the reply is lost, retry the same declaration. A change to the presented information requires a fresh review. Each worker receives a personal receipt. The history covers the selected site across logbook changes, newest first. Declaring duty does not finish another worker's duty, change a matter, record time or transfer custody.

## Access and storage

Migration 046 leaves existing role values intact. The tenant role API represents the original 53 bits in `permissions` and the next eight bits in `dutyPermissions`. The latter defaults to zero on creation. The service combines both fields before applying the existing delegation, employment and scope rules. A synthetic administrator needs an explicit covering grant before delegating these rights. Use the existing isolated test provisioning procedure. Never install test authority in a reference deployment.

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

Reading also requires active site access, site read, ordinary logbook read and operational admission. Declaring requires read and declaration rights. The server selects ordinary sources from the chosen logbook only. The transaction records a personal immutable original and an ordered site checkpoint. The full request identity is scoped to the tenant and membership. A changed request cannot reuse a receipt.

## Qualification boundary

Use synthetic data only. The initial online path exercises reading and declaring. The remaining reserved permissions alone enable no operations. The browser has no offline storage. The initial checkpoint is local to the database. Independent verification, retention, protected offline capture and physical device qualification remain required before operational use.
