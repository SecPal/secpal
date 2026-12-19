<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Validator header review on 19 December 2026

Both assessments cover [publication 50300998423/1](https://github.com/SecPal/secpal/actions/runs/50300998423/attempts/1) of `71370154e85b20af903f1008b2711f6fa1e2f93c`, image `ghcr.io/secpal/secpal@sha256:c4869a470c91782d3a97390b84ac8a08be4d79a807bff393e9898a3bcaa380b2`.

| Assessment | Archive SHA-256 | Actionable on replay |
| --- | --- | --- |
| [App 50304234831/1](https://github.com/SecPal/secpal/actions/runs/50304234831/attempts/1) | `0bcf84a294543590497df06ab9441281e022e10562ce91916ce52823fc9aa176` | 0 |
| [Scheduled 50354410095/1](https://github.com/SecPal/secpal/actions/runs/50354410095/attempts/1) | `05900e5b93ee49703c45f975ec11f283995bd27ec4c404af78ec61d751de2ae6` | 41 |

Follow the [full-record checks](README.md#validator-header-evidence) on both archives. Each contains 2,162 matches for the validator's Ubuntu amd64 `linux-libc-dev 7.0.0-48.48`. All 506 previously reviewed fingerprints match the App assessment. In the scheduled assessment 465 still match and the 41 below differ. None is a new ID. All 41 have status `affected`, no recorded fix and no entry in either archived KEV catalog. Ubuntu rates three CRITICAL and 38 HIGH.

## Package and source comparison

The [Ubuntu archive](https://archive.ubuntu.com/ubuntu/pool/main/l/linux/linux-libc-dev_7.0.0-48.48_amd64.deb) matches the [signed index check](README.md#validator-header-review-on-17-december-2026) by SHA-256 `64efe5fc30d7de3e67d9cd84d93a892c1b50cd2deeba68801043a2019f463d80`. Hashing its 1,039 headers and two documentation files in [installed path order](../scripts/record-effective-build) reproduces the attested payload `579d104ddb5365ae40e7f13a3279ea9f1f4f36c39fbdb4250acf07773bee4f62` in both archives.

For each linked Linux CNA record the English description matches both raw records after trimming surrounding whitespace. Both assessments contain all 245 CNA reference entries. The Git and release ranges concern the Linux kernel. Both affected entries for each ID name the same source files. None of the 71 file references (64 distinct paths) is an exported UAPI source. No listed path is installed, including the internal headers.

The only matching basename is `smc.h` for CVE-2026-143160. The package's `/usr/include/linux/smc.h` (SHA-256 `06b9b8e4b2d07533636b17b171dc2f52de7a9596c8117ac301c05c6d16ad46fe`) defines the generic Netlink interface. It is not the internal socket header `net/smc/smc.h`.

The absence of the affected code applies only to these [full fingerprints and this installed package](../scripts/linux-header-dispositions.json). It does not establish a fixed kernel version or the status of any host. Retain all raw findings. Undo these 41 replacements before older replay groups on the nine listed revisions. The two archives share a revision: the restored App fingerprints must not classify the later records as reviewed.

## Record changes and absent files

Reference counts are distinct URLs, App → scheduled. Vendor names use the raw keys; a dash means absent. For CVE-2026-143002 the generic Linux title replaced the VMCI-specific title and the Red Hat CVSS v3.1 score of 7.8 and vector disappeared. The description and affected VMCI implementation did not change. To reproduce `affected_file_evidence_sha256`, use the [sorted ID and path format](validator-headers-20261218.md#replay-and-review-data).

| Linux CNA record | Ubuntu | Changed fields | Affected files absent from this package |
| --- | --- | --- | --- |
| [CVE-2026-139131](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139131.json) | HIGH | 63 → 120 refs | `kernel/fork.c` |
| [CVE-2026-139145](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139145.json) | HIGH | 70 → 72 refs, oracle-oval – → HIGH | `block/blk-cgroup.c`, `block/blk-cgroup.h` |
| [CVE-2026-139149](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139149.json) | HIGH | 33 → 171 refs, rocky – → HIGH | `drivers/nvme/target/fabrics-cmd.c` |
| [CVE-2026-139159](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139159.json) | CRITICAL | 34 → 86 refs, rocky – → HIGH | `drivers/nvme/target/core.c` |
| [CVE-2026-139281](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139281.json) | CRITICAL | 108 → 125 refs | `net/ipv6/netfilter/nf_conntrack_reasm.c` |
| [CVE-2026-139348](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139348.json) | HIGH | 143 → 121 refs, rocky CRITICAL → HIGH | `net/smc/smc_pnet.c` |
| [CVE-2026-139739](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139739.json) | HIGH | 34 → 86 refs, rocky – → HIGH | `drivers/net/wireless/ath/ath11k/dp_rx.c` |
| [CVE-2026-139770](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139770.json) | HIGH | 31 → 86 refs | `fs/dlm/lock.c` |
| [CVE-2026-139786](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139786.json) | HIGH | 64 → 169 refs, rocky – → HIGH | `Documentation/mm/process_addrs.rst`, `include/linux/mm_types.h`, `include/linux/mmap_lock.h`, `mm/mmap_lock.c`, `tools/testing/vma/include/dup.h`, `tools/testing/vma/shared.c` |
| [CVE-2026-139788](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139788.json) | HIGH | 44 → 168 refs, rocky – → HIGH | `include/net/cipso_ipv4.h`, `include/net/netlabel.h`, `net/ipv4/cipso_ipv4.c`, `net/netlabel/netlabel_kapi.c`, `security/selinux/netlabel.c`, `security/smack/smack_lsm.c` |
| [CVE-2026-139795](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/139xxx/CVE-2026-139795.json) | HIGH | 124 → 166 refs | `drivers/net/ethernet/microsoft/mana/gdma_main.c`, `drivers/net/ethernet/microsoft/mana/hw_channel.c`, `drivers/net/ethernet/microsoft/mana/mana_en.c`, `drivers/net/ethernet/microsoft/mana/mana_ethtool.c`, `include/net/mana/gdma.h`, `include/net/mana/mana.h` |
| [CVE-2026-142910](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/142xxx/CVE-2026-142910.json) | HIGH | 43 → 71 refs, oracle-oval – → HIGH | `sound/core/pcm_native.c` |
| [CVE-2026-142913](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/142xxx/CVE-2026-142913.json) | HIGH | 43 → 71 refs, oracle-oval – → HIGH | `sound/core/pcm_native.c` |
| [CVE-2026-143002](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143002.json) | HIGH | 10 → 8 refs, redhat MEDIUM → –, title and CVSS (see above) | `drivers/misc/vmw_vmci/vmci_event.c` |
| [CVE-2026-143063](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143063.json) | HIGH | 34 → 82 refs, rocky – → HIGH | `net/mac80211/mlme.c` |
| [CVE-2026-143069](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143069.json) | HIGH | 36 → 84 refs, rocky – → HIGH | `net/mac80211/link.c` |
| [CVE-2026-143070](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143070.json) | HIGH | 32 → 84 refs, rocky – → HIGH | `net/wireless/util.c` |
| [CVE-2026-143099](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143099.json) | CRITICAL | 111 → 120 refs | `net/sunrpc/xprtsock.c` |
| [CVE-2026-143150](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143150.json) | HIGH | 73 → 168 refs | `net/ipv4/inet_connection_sock.c` |
| [CVE-2026-143159](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143159.json) | HIGH | 75 → 170 refs | `net/smc/af_smc.c`, `net/smc/smc_core.c`, `net/smc/smc_core.h` |
| [CVE-2026-143160](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143160.json) | HIGH | 56 → 121 refs | `net/smc/af_smc.c`, `net/smc/smc.h`, `net/smc/smc_close.c`, `net/smc/smc_core.c`, `net/smc/smc_diag.c` |
| [CVE-2026-143254](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143254.json) | HIGH | 121 → 123 refs | `net/ipv6/calipso.c`, `net/ipv6/exthdrs.c` |
| [CVE-2026-143273](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143273.json) | HIGH | 46 → 74 refs, oracle-oval – → HIGH | `drivers/net/ethernet/realtek/8139cp.c` |
| [CVE-2026-143284](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143284.json) | HIGH | 33 → 85 refs, rocky – → HIGH | `drivers/nvme/target/tcp.c` |
| [CVE-2026-143285](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143285.json) | HIGH | 71 → 73 refs, oracle-oval – → HIGH | `drivers/nvme/target/rdma.c` |
| [CVE-2026-143287](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143287.json) | HIGH | 126 → 168 refs | `drivers/nvme/target/tcp.c` |
| [CVE-2026-143332](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143332.json) | HIGH | 70 → 72 refs, oracle-oval – → HIGH | `drivers/vdpa/vdpa.c` |
| [CVE-2026-143483](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143483.json) | HIGH | 44 → 72 refs, oracle-oval – → HIGH | `sound/core/timer.c` |
| [CVE-2026-143507](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143507.json) | HIGH | 32 → 170 refs, rocky – → HIGH | `drivers/target/iscsi/iscsi_target_nego.c` |
| [CVE-2026-143514](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143514.json) | HIGH | 44 → 72 refs, oracle-oval – → HIGH | `drivers/nvme/target/tcp.c` |
| [CVE-2026-143528](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143528.json) | HIGH | 45 → 73 refs, oracle-oval – → HIGH | `lib/test_xarray.c`, `lib/xarray.c` |
| [CVE-2026-143532](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143532.json) | HIGH | 52 → 90 refs, rocky – → HIGH | `include/net/inet_hashtables.h`, `net/ipv4/inet_connection_sock.c` |
| [CVE-2026-143638](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/143xxx/CVE-2026-143638.json) | HIGH | 68 → 70 refs, oracle-oval – → HIGH | `drivers/gpu/drm/vmwgfx/vmwgfx_resource.c` |
| [CVE-2026-145913](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/145xxx/CVE-2026-145913.json) | HIGH | 70 → 72 refs, oracle-oval – → HIGH | `fs/nfs/flexfilelayout/flexfilelayout.c`, `fs/nfs/flexfilelayout/flexfilelayout.h` |
| [CVE-2026-68103](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/68xxx/CVE-2026-68103.json) | HIGH | 89 → 90 refs | `drivers/gpu/drm/amd/amdgpu/amdgpu_userq.c` |
| [CVE-2026-74578](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/74xxx/CVE-2026-74578.json) | HIGH | 89 → 184 refs | `crypto/algif_skcipher.c` |
| [CVE-2026-99659](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/99xxx/CVE-2026-99659.json) | HIGH | 132 → 130 refs, alma HIGH → CRITICAL | `include/asm-generic/tlb.h` |
| [CVE-2026-99661](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/99xxx/CVE-2026-99661.json) | HIGH | 53 → 79 refs | `mm/gup.c` |
| [CVE-2026-99677](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/99xxx/CVE-2026-99677.json) | HIGH | 100 → 174 refs | `fs/xfs/xfs_pnfs.c` |
| [CVE-2026-99679](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/99xxx/CVE-2026-99679.json) | HIGH | 98 → 172 refs | `fs/xfs/xfs_file.c`, `fs/xfs/xfs_ioend.c`, `fs/xfs/xfs_iomap.c`, `fs/xfs/xfs_iomap.h`, `fs/xfs/xfs_pnfs.c` |
| [CVE-2026-99707](https://github.com/CVEProject/cvelistV5/blob/b3fa8278ee715810dcbfe3244c3f840de4278590/cves/2026/99xxx/CVE-2026-99707.json) | HIGH | 134 → 128 refs | `mm/khugepaged.c` |
