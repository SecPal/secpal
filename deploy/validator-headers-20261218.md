<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Validator header review on 18 December 2026

[Automatic assessment 50263202174/1](https://github.com/SecPal/secpal/actions/runs/50263202174/attempts/1) assessed the [published build](https://github.com/SecPal/secpal/actions/runs/50260404862/attempts/1) of `851c9cd473da7a3ffc1154119b23941b2d665731`. Verify ZIP SHA-256 `0fa60ca12fff438766b58492703d8cdbe5cfab840bd39d933492c4658a04f272`. Its 2,162 findings for the validator's `linux-libc-dev` include 285 unchanged reviews and the 221 records below. The latter comprise 14 CRITICAL and 207 HIGH Ubuntu ratings. All 221 have status `affected`, no recorded fix and no entry in the archived KEV catalog.

## Package and source comparison

The [Ubuntu amd64 package](https://archive.ubuntu.com/ubuntu/pool/main/l/linux/linux-libc-dev_7.0.0-48.48_amd64.deb) from source `linux` has SHA-256 `64efe5fc30d7de3e67d9cd84d93a892c1b50cd2deeba68801043a2019f463d80`. The [signed index check](README.md#validator-header-review-on-17-december-2026) identifies this same archive. The sorted hashes of the 1,039 headers and two documentation files reproduce the [attested installed payload](../scripts/record-effective-build) `579d104ddb5365ae40e7f13a3279ea9f1f4f36c39fbdb4250acf07773bee4f62` for version `7.0.0-48.48`.

For each ID the Linux CNA description agrees with the archived description after trimming surrounding whitespace. Each shares an upstream reference with the archived record. Both affected entries identify the Linux stable repository and list the same source files. The 304 file references below cover 255 distinct paths. None is an exported UAPI source. Comparing those paths to the installed files gives one apparent overlap after adding the `/usr/` prefix.

For [CVE-2026-143466](https://cveawg.mitre.org/api/cve/CVE-2026-143466), the affected [internal socket header](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/net.h?h=v7.0) differs from the [exported UAPI header](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/net.h?h=v7.0). Removing `UAPI_` from the latter's include guard reproduces the installed `/usr/include/linux/net.h` byte for byte, SHA-256 `3cd7102ab937fc0d0edb7c0640d623d3135b183f044d0afe5716f8400f11cd00`. The internal header and the four kernel implementation files are absent.

This conclusion applies only to the exact validator package and full advisory fingerprints in the [review table](../scripts/linux-header-dispositions.json). Keep all raw findings. Changes to package evidence, advisory data or KEV membership require renewed assessment. The review makes no claim about a running kernel.

## Replay and review data

[Assessment 50022560184/1](https://github.com/SecPal/secpal/actions/runs/50022560184/attempts/1) supplies the last matching hashes for all 443 previous reviews. The table below lists changed advisory fields for 158 of them and marks 63 additions. Vendor names use the archived keys. A dash means the vendor rating was absent. Reference counts compare distinct URLs. To reproduce `affected_file_evidence_sha256`, sort by ID lexically and hash UTF-8 lines containing the ID, a tab, the comma-separated sorted paths without spaces and a terminating LF.

For the five listed revisions, undo this review before replaying earlier groups. A null previous hash removes a newly introduced review. [Assessment 50121527332/1](https://github.com/SecPal/secpal/actions/runs/50121527332/attempts/1) retains its 11 prioritized header findings. Assessment 50263202174/1 retains all 221 and its separate 12 BusyBox findings. No archive can select its own review rules.

| Linux CNA record | Ubuntu | Changes since 50022560184 | Affected files absent from this package |
| --- | --- | --- | --- |
| [CVE-2026-139103](https://cveawg.mitre.org/api/cve/CVE-2026-139103) | CRITICAL | azure – → HIGH | `drivers/net/ethernet/broadcom/bnxt/bnxt.c` |
| [CVE-2026-139115](https://cveawg.mitre.org/api/cve/CVE-2026-139115) | CRITICAL | photon HIGH → CRITICAL | `drivers/block/rnbd/rnbd-srv-sysfs.c`, `drivers/block/rnbd/rnbd-srv.c` |
| [CVE-2026-139131](https://cveawg.mitre.org/api/cve/CVE-2026-139131) | HIGH | refs +38/−66 | `kernel/fork.c` |
| [CVE-2026-139145](https://cveawg.mitre.org/api/cve/CVE-2026-139145) | HIGH | refs +61/−0, alma – → HIGH | `block/blk-cgroup.c`, `block/blk-cgroup.h` |
| [CVE-2026-139149](https://cveawg.mitre.org/api/cve/CVE-2026-139149) | HIGH | refs +10/−14 | `drivers/nvme/target/fabrics-cmd.c` |
| [CVE-2026-139159](https://cveawg.mitre.org/api/cve/CVE-2026-139159) | CRITICAL | refs +10/−14 | `drivers/nvme/target/core.c` |
| [CVE-2026-139267](https://cveawg.mitre.org/api/cve/CVE-2026-139267) | HIGH | azure – → HIGH | `drivers/infiniband/hw/mlx5/fs.c` |
| [CVE-2026-139281](https://cveawg.mitre.org/api/cve/CVE-2026-139281) | CRITICAL | refs +86/−44 | `net/ipv6/netfilter/nf_conntrack_reasm.c` |
| [CVE-2026-139293](https://cveawg.mitre.org/api/cve/CVE-2026-139293) | HIGH | azure – → HIGH | `kernel/bpf/cpumap.c` |
| [CVE-2026-139303](https://cveawg.mitre.org/api/cve/CVE-2026-139303) | HIGH | azure – → MEDIUM | `kernel/bpf/fixups.c` |
| [CVE-2026-139326](https://cveawg.mitre.org/api/cve/CVE-2026-139326) | HIGH | azure – → HIGH | `kernel/bpf/devmap.c` |
| [CVE-2026-139348](https://cveawg.mitre.org/api/cve/CVE-2026-139348) | HIGH | refs +105/−98, alma CRITICAL → HIGH, rocky HIGH → CRITICAL | `net/smc/smc_pnet.c` |
| [CVE-2026-139361](https://cveawg.mitre.org/api/cve/CVE-2026-139361) | HIGH | refs +61/−0, alma – → HIGH | `include/sound/pcm.h`, `sound/core/pcm.c`, `sound/core/pcm_native.c` |
| [CVE-2026-139400](https://cveawg.mitre.org/api/cve/CVE-2026-139400) | HIGH | refs +61/−0, alma – → HIGH | `drivers/nvme/host/ioctl.c` |
| [CVE-2026-139621](https://cveawg.mitre.org/api/cve/CVE-2026-139621) | HIGH | azure – → MEDIUM | `kernel/bpf/states.c` |
| [CVE-2026-139653](https://cveawg.mitre.org/api/cve/CVE-2026-139653) | HIGH | azure – → MEDIUM | `drivers/net/wireless/realtek/rtl8xxxu/core.c` |
| [CVE-2026-139739](https://cveawg.mitre.org/api/cve/CVE-2026-139739) | HIGH | refs +10/−14 | `drivers/net/wireless/ath/ath11k/dp_rx.c` |
| [CVE-2026-139786](https://cveawg.mitre.org/api/cve/CVE-2026-139786) | HIGH | refs +49/−20 | `Documentation/mm/process_addrs.rst`, `include/linux/mm_types.h`, `include/linux/mmap_lock.h`, `mm/mmap_lock.c`, `tools/testing/vma/include/dup.h`, `tools/testing/vma/shared.c` |
| [CVE-2026-139795](https://cveawg.mitre.org/api/cve/CVE-2026-139795) | HIGH | refs +33/−10 | `drivers/net/ethernet/microsoft/mana/gdma_main.c`, `drivers/net/ethernet/microsoft/mana/hw_channel.c`, `drivers/net/ethernet/microsoft/mana/mana_en.c`, `drivers/net/ethernet/microsoft/mana/mana_ethtool.c`, `include/net/mana/gdma.h`, `include/net/mana/mana.h` |
| [CVE-2026-142910](https://cveawg.mitre.org/api/cve/CVE-2026-142910) | HIGH | azure – → MEDIUM | `sound/core/pcm_native.c` |
| [CVE-2026-142913](https://cveawg.mitre.org/api/cve/CVE-2026-142913) | HIGH | azure – → MEDIUM | `sound/core/pcm_native.c` |
| [CVE-2026-142965](https://cveawg.mitre.org/api/cve/CVE-2026-142965) | HIGH | azure – → CRITICAL | `drivers/usb/serial/io_edgeport.c` |
| [CVE-2026-142967](https://cveawg.mitre.org/api/cve/CVE-2026-142967) | HIGH | azure – → CRITICAL | `drivers/usb/serial/io_edgeport.c` |
| [CVE-2026-143002](https://cveawg.mitre.org/api/cve/CVE-2026-143002) | HIGH | azure – → MEDIUM | `drivers/misc/vmw_vmci/vmci_event.c` |
| [CVE-2026-143009](https://cveawg.mitre.org/api/cve/CVE-2026-143009) | HIGH | azure – → HIGH | `drivers/tty/vt/keyboard.c`, `drivers/tty/vt/vt.c` |
| [CVE-2026-143036](https://cveawg.mitre.org/api/cve/CVE-2026-143036) | HIGH | azure – → MEDIUM | `fs/smb/client/connect.c` |
| [CVE-2026-143041](https://cveawg.mitre.org/api/cve/CVE-2026-143041) | HIGH | azure – → MEDIUM | `fs/smb/client/file.c` |
| [CVE-2026-143042](https://cveawg.mitre.org/api/cve/CVE-2026-143042) | HIGH | azure – → HIGH | `fs/smb/client/smb2pdu.c` |
| [CVE-2026-143047](https://cveawg.mitre.org/api/cve/CVE-2026-143047) | HIGH | azure – → CRITICAL | `fs/smb/client/sess.c` |
| [CVE-2026-143061](https://cveawg.mitre.org/api/cve/CVE-2026-143061) | HIGH | azure – → CRITICAL | `net/mac80211/ieee80211_i.h`, `net/mac80211/ocb.c` |
| [CVE-2026-143062](https://cveawg.mitre.org/api/cve/CVE-2026-143062) | HIGH | azure – → CRITICAL | `net/mac80211/ibss.c`, `net/mac80211/ieee80211_i.h` |
| [CVE-2026-143066](https://cveawg.mitre.org/api/cve/CVE-2026-143066) | HIGH | azure – → MEDIUM | `net/mac80211/ibss.c` |
| [CVE-2026-143067](https://cveawg.mitre.org/api/cve/CVE-2026-143067) | HIGH | azure – → MEDIUM | `net/mac80211/tx.c` |
| [CVE-2026-143068](https://cveawg.mitre.org/api/cve/CVE-2026-143068) | HIGH | azure – → CRITICAL | `net/mac80211/link.c` |
| [CVE-2026-143069](https://cveawg.mitre.org/api/cve/CVE-2026-143069) | HIGH | azure – → CRITICAL | `net/mac80211/link.c` |
| [CVE-2026-143070](https://cveawg.mitre.org/api/cve/CVE-2026-143070) | HIGH | refs +10/−14, azure – → CRITICAL | `net/wireless/util.c` |
| [CVE-2026-143082](https://cveawg.mitre.org/api/cve/CVE-2026-143082) | HIGH | azure – → CRITICAL | `net/sctp/stream.c`, `net/sctp/stream_interleave.c` |
| [CVE-2026-143083](https://cveawg.mitre.org/api/cve/CVE-2026-143083) | HIGH | azure – → CRITICAL | `net/sctp/sm_statefuns.c` |
| [CVE-2026-143089](https://cveawg.mitre.org/api/cve/CVE-2026-143089) | HIGH | azure – → CRITICAL | `drivers/xen/pvcalls-back.c` |
| [CVE-2026-143090](https://cveawg.mitre.org/api/cve/CVE-2026-143090) | HIGH | azure – → MEDIUM | `drivers/xen/pvcalls-back.c` |
| [CVE-2026-143093](https://cveawg.mitre.org/api/cve/CVE-2026-143093) | HIGH | azure – → CRITICAL | `arch/x86/kernel/ldt.c` |
| [CVE-2026-143099](https://cveawg.mitre.org/api/cve/CVE-2026-143099) | CRITICAL | refs +80/−84, azure – → MEDIUM | `net/sunrpc/xprtsock.c` |
| [CVE-2026-143107](https://cveawg.mitre.org/api/cve/CVE-2026-143107) | HIGH | azure – → CRITICAL | `fs/proc/proc_sysctl.c` |
| [CVE-2026-143108](https://cveawg.mitre.org/api/cve/CVE-2026-143108) | HIGH | azure – → CRITICAL | `fs/adfs/dir_fplus.c` |
| [CVE-2026-143112](https://cveawg.mitre.org/api/cve/CVE-2026-143112) | HIGH | azure – → HIGH | `crypto/essiv.c` |
| [CVE-2026-143113](https://cveawg.mitre.org/api/cve/CVE-2026-143113) | HIGH | azure – → CRITICAL | `drivers/crypto/caam/caampkc.c` |
| [CVE-2026-143122](https://cveawg.mitre.org/api/cve/CVE-2026-143122) | HIGH | azure – → MEDIUM | `kernel/events/core.c` |
| [CVE-2026-143128](https://cveawg.mitre.org/api/cve/CVE-2026-143128) | HIGH | azure – → MEDIUM | `include/net/net_namespace.h`, `net/core/dev.c` |
| [CVE-2026-143137](https://cveawg.mitre.org/api/cve/CVE-2026-143137) | CRITICAL | azure – → HIGH | `include/net/gro.h`, `net/core/gro.c` |
| [CVE-2026-143142](https://cveawg.mitre.org/api/cve/CVE-2026-143142) | HIGH | azure – → CRITICAL | `net/netfilter/ipvs/ip_vs_core.c` |
| [CVE-2026-143147](https://cveawg.mitre.org/api/cve/CVE-2026-143147) | HIGH | azure – → CRITICAL | `net/ipv4/ip_output.c` |
| [CVE-2026-143148](https://cveawg.mitre.org/api/cve/CVE-2026-143148) | HIGH | azure – → CRITICAL | `net/mptcp/options.c` |
| [CVE-2026-143149](https://cveawg.mitre.org/api/cve/CVE-2026-143149) | HIGH | azure – → MEDIUM | `net/ipv6/seg6_iptunnel.c`, `net/ipv6/seg6_local.c` |
| [CVE-2026-143150](https://cveawg.mitre.org/api/cve/CVE-2026-143150) | HIGH | refs +47/−74 | `net/ipv4/inet_connection_sock.c` |
| [CVE-2026-143152](https://cveawg.mitre.org/api/cve/CVE-2026-143152) | HIGH | azure – → MEDIUM | `net/ipv4/tcp_input.c`, `net/ipv4/tcp_ipv4.c` |
| [CVE-2026-143158](https://cveawg.mitre.org/api/cve/CVE-2026-143158) | HIGH | azure – → CRITICAL | `net/bridge/br_arp_nd_proxy.c` |
| [CVE-2026-143159](https://cveawg.mitre.org/api/cve/CVE-2026-143159) | HIGH | refs +47/−74, azure – → CRITICAL | `net/smc/af_smc.c`, `net/smc/smc_core.c`, `net/smc/smc_core.h` |
| [CVE-2026-143160](https://cveawg.mitre.org/api/cve/CVE-2026-143160) | HIGH | refs +37/−47, azure – → CRITICAL | `net/smc/af_smc.c`, `net/smc/smc.h`, `net/smc/smc_close.c`, `net/smc/smc_core.c`, `net/smc/smc_diag.c` |
| [CVE-2026-143161](https://cveawg.mitre.org/api/cve/CVE-2026-143161) | HIGH | azure – → MEDIUM | `net/rds/rdma.c` |
| [CVE-2026-143165](https://cveawg.mitre.org/api/cve/CVE-2026-143165) | HIGH | azure – → MEDIUM | `include/net/dst_metadata.h` |
| [CVE-2026-143173](https://cveawg.mitre.org/api/cve/CVE-2026-143173) | HIGH | azure – → HIGH | `fs/aio.c` |
| [CVE-2026-143197](https://cveawg.mitre.org/api/cve/CVE-2026-143197) | HIGH | azure – → MEDIUM | `drivers/net/tun.c` |
| [CVE-2026-143198](https://cveawg.mitre.org/api/cve/CVE-2026-143198) | HIGH | azure – → HIGH | `drivers/net/ethernet/amazon/ena/ena_netdev.c` |
| [CVE-2026-143201](https://cveawg.mitre.org/api/cve/CVE-2026-143201) | CRITICAL | azure – → CRITICAL | `net/core/gro.c` |
| [CVE-2026-143202](https://cveawg.mitre.org/api/cve/CVE-2026-143202) | HIGH | azure – → MEDIUM | `net/ipv4/udp.c`, `net/ipv6/udp.c` |
| [CVE-2026-143205](https://cveawg.mitre.org/api/cve/CVE-2026-143205) | CRITICAL | azure – → MEDIUM | `net/ipv4/fou_core.c` |
| [CVE-2026-143216](https://cveawg.mitre.org/api/cve/CVE-2026-143216) | HIGH | azure – → CRITICAL | `net/mac80211/rx.c` |
| [CVE-2026-143217](https://cveawg.mitre.org/api/cve/CVE-2026-143217) | HIGH | azure – → CRITICAL | `drivers/net/ipvlan/ipvlan_core.c` |
| [CVE-2026-143219](https://cveawg.mitre.org/api/cve/CVE-2026-143219) | HIGH | azure – → CRITICAL | `include/net/sock.h` |
| [CVE-2026-143222](https://cveawg.mitre.org/api/cve/CVE-2026-143222) | HIGH | azure – → MEDIUM | `net/unix/garbage.c` |
| [CVE-2026-143228](https://cveawg.mitre.org/api/cve/CVE-2026-143228) | HIGH | azure – → CRITICAL | `drivers/net/ethernet/intel/i40e/i40e_xsk.c` |
| [CVE-2026-143235](https://cveawg.mitre.org/api/cve/CVE-2026-143235) | HIGH | azure – → HIGH | `drivers/block/ublk_drv.c` |
| [CVE-2026-143253](https://cveawg.mitre.org/api/cve/CVE-2026-143253) | CRITICAL | azure – → CRITICAL | `net/ipv6/exthdrs_core.c`, `net/ipv6/icmp.c`, `net/ipv6/mip6.c` |
| [CVE-2026-143254](https://cveawg.mitre.org/api/cve/CVE-2026-143254) | HIGH | azure – → MEDIUM | `net/ipv6/calipso.c`, `net/ipv6/exthdrs.c` |
| [CVE-2026-143256](https://cveawg.mitre.org/api/cve/CVE-2026-143256) | HIGH | azure – → CRITICAL | `drivers/net/ethernet/mellanox/mlx5/core/ipoib/ipoib.h`, `drivers/net/ethernet/mellanox/mlx5/core/ipoib/ipoib_vlan.c` |
| [CVE-2026-143262](https://cveawg.mitre.org/api/cve/CVE-2026-143262) | HIGH | azure – → CRITICAL | `net/ipv6/tcp_ipv6.c` |
| [CVE-2026-143267](https://cveawg.mitre.org/api/cve/CVE-2026-143267) | HIGH | azure – → CRITICAL | `net/bridge/netfilter/nf_conntrack_bridge.c` |
| [CVE-2026-143270](https://cveawg.mitre.org/api/cve/CVE-2026-143270) | HIGH | azure – → HIGH | `net/bridge/br_if.c` |
| [CVE-2026-143272](https://cveawg.mitre.org/api/cve/CVE-2026-143272) | HIGH | azure – → CRITICAL | `net/ipv6/ip6mr.c` |
| [CVE-2026-143273](https://cveawg.mitre.org/api/cve/CVE-2026-143273) | HIGH | azure – → CRITICAL | `drivers/net/ethernet/realtek/8139cp.c` |
| [CVE-2026-143277](https://cveawg.mitre.org/api/cve/CVE-2026-143277) | HIGH | azure – → CRITICAL | `net/ipv4/route.c` |
| [CVE-2026-143284](https://cveawg.mitre.org/api/cve/CVE-2026-143284) | HIGH | refs +10/−14, azure – → CRITICAL | `drivers/nvme/target/tcp.c` |
| [CVE-2026-143285](https://cveawg.mitre.org/api/cve/CVE-2026-143285) | HIGH | refs +61/−0, alma – → HIGH, azure – → MEDIUM | `drivers/nvme/target/rdma.c` |
| [CVE-2026-143287](https://cveawg.mitre.org/api/cve/CVE-2026-143287) | HIGH | refs +33/−10 | `drivers/nvme/target/tcp.c` |
| [CVE-2026-143290](https://cveawg.mitre.org/api/cve/CVE-2026-143290) | CRITICAL | azure – → MEDIUM | `drivers/net/ethernet/mediatek/mtk_ppe.c` |
| [CVE-2026-143292](https://cveawg.mitre.org/api/cve/CVE-2026-143292) | HIGH | azure – → CRITICAL | `net/ipv4/tcp_ipv4.c` |
| [CVE-2026-143300](https://cveawg.mitre.org/api/cve/CVE-2026-143300) | HIGH | azure – → MEDIUM | `drivers/vhost/scsi.c` |
| [CVE-2026-143309](https://cveawg.mitre.org/api/cve/CVE-2026-143309) | HIGH | azure – → MEDIUM | `net/bluetooth/hci_core.c` |
| [CVE-2026-143314](https://cveawg.mitre.org/api/cve/CVE-2026-143314) | HIGH | azure – → MEDIUM | `net/bluetooth/hci_sync.c` |
| [CVE-2026-143332](https://cveawg.mitre.org/api/cve/CVE-2026-143332) | HIGH | refs +61/−0, alma – → HIGH, azure – → MEDIUM | `drivers/vdpa/vdpa.c` |
| [CVE-2026-143345](https://cveawg.mitre.org/api/cve/CVE-2026-143345) | HIGH | azure – → CRITICAL | `drivers/net/ethernet/stmicro/stmmac/enh_desc.c`, `drivers/net/ethernet/stmicro/stmmac/norm_desc.c`, `drivers/net/ethernet/stmicro/stmmac/stmmac_main.c` |
| [CVE-2026-143354](https://cveawg.mitre.org/api/cve/CVE-2026-143354) | HIGH | azure – → CRITICAL | `net/core/lwt_bpf.c` |
| [CVE-2026-143355](https://cveawg.mitre.org/api/cve/CVE-2026-143355) | HIGH | azure – → MEDIUM | `net/core/lwt_bpf.c` |
| [CVE-2026-143356](https://cveawg.mitre.org/api/cve/CVE-2026-143356) | HIGH | azure – → LOW | `net/core/filter.c` |
| [CVE-2026-143359](https://cveawg.mitre.org/api/cve/CVE-2026-143359) | HIGH | azure – → HIGH | `net/core/filter.c` |
| [CVE-2026-143382](https://cveawg.mitre.org/api/cve/CVE-2026-143382) | HIGH | azure – → MEDIUM | `net/ipv6/seg6_local.c` |
| [CVE-2026-143399](https://cveawg.mitre.org/api/cve/CVE-2026-143399) | HIGH | azure – → CRITICAL | `fs/udf/super.c` |
| [CVE-2026-143400](https://cveawg.mitre.org/api/cve/CVE-2026-143400) | HIGH | azure – → HIGH | `drivers/net/virtio_net.c` |
| [CVE-2026-143466](https://cveawg.mitre.org/api/cve/CVE-2026-143466) | HIGH | refs +1/−1, azure – → MEDIUM | `include/linux/net.h`, `net/core/sock.c`, `net/ipv4/af_inet.c`, `net/ipv6/af_inet6.c`, `net/ipv6/ipv6_sockglue.c` |
| [CVE-2026-143477](https://cveawg.mitre.org/api/cve/CVE-2026-143477) | HIGH | azure – → MEDIUM | `fs/ext4/inline.c`, `fs/ext4/xattr.c` |
| [CVE-2026-143489](https://cveawg.mitre.org/api/cve/CVE-2026-143489) | HIGH | azure – → HIGH | `drivers/gpu/drm/i915/i915_vma.c`, `drivers/gpu/drm/i915/i915_vma_types.h` |
| [CVE-2026-143507](https://cveawg.mitre.org/api/cve/CVE-2026-143507) | HIGH | refs +10/−14, azure – → HIGH | `drivers/target/iscsi/iscsi_target_nego.c` |
| [CVE-2026-143514](https://cveawg.mitre.org/api/cve/CVE-2026-143514) | HIGH | azure – → HIGH | `drivers/nvme/target/tcp.c` |
| [CVE-2026-143516](https://cveawg.mitre.org/api/cve/CVE-2026-143516) | HIGH | azure – → MEDIUM | `drivers/nvme/target/fc.c` |
| [CVE-2026-143522](https://cveawg.mitre.org/api/cve/CVE-2026-143522) | HIGH | azure – → HIGH | `include/linux/skbuff.h`, `include/net/dropreason-core.h`, `net/core/dev.c`, `net/ipv4/ip_input.c`, `net/ipv6/ip6_input.c` |
| [CVE-2026-143524](https://cveawg.mitre.org/api/cve/CVE-2026-143524) | HIGH | azure – → MEDIUM | `drivers/net/ethernet/freescale/gianfar.c` |
| [CVE-2026-143528](https://cveawg.mitre.org/api/cve/CVE-2026-143528) | HIGH | azure – → HIGH | `lib/test_xarray.c`, `lib/xarray.c` |
| [CVE-2026-143532](https://cveawg.mitre.org/api/cve/CVE-2026-143532) | HIGH | refs +34/−24, azure – → HIGH | `include/net/inet_hashtables.h`, `net/ipv4/inet_connection_sock.c` |
| [CVE-2026-143534](https://cveawg.mitre.org/api/cve/CVE-2026-143534) | HIGH | azure – → HIGH | `net/sctp/socket.c` |
| [CVE-2026-143542](https://cveawg.mitre.org/api/cve/CVE-2026-143542) | HIGH | azure – → MEDIUM | `drivers/scsi/mpi3mr/mpi3mr.h`, `drivers/scsi/mpi3mr/mpi3mr_fw.c` |
| [CVE-2026-143551](https://cveawg.mitre.org/api/cve/CVE-2026-143551) | HIGH | azure – → HIGH | `drivers/infiniband/ulp/srpt/ib_srpt.c`, `drivers/infiniband/ulp/srpt/ib_srpt.h` |
| [CVE-2026-143552](https://cveawg.mitre.org/api/cve/CVE-2026-143552) | HIGH | azure – → MEDIUM | `drivers/infiniband/ulp/srpt/ib_srpt.c` |
| [CVE-2026-143553](https://cveawg.mitre.org/api/cve/CVE-2026-143553) | HIGH | azure – → HIGH | `drivers/infiniband/ulp/srpt/ib_srpt.c` |
| [CVE-2026-143554](https://cveawg.mitre.org/api/cve/CVE-2026-143554) | HIGH | azure – → HIGH | `drivers/infiniband/sw/siw/siw.h`, `drivers/infiniband/sw/siw/siw_mem.c` |
| [CVE-2026-143571](https://cveawg.mitre.org/api/cve/CVE-2026-143571) | HIGH | azure – → LOW | `arch/powerpc/kvm/book3s_hv.c` |
| [CVE-2026-143572](https://cveawg.mitre.org/api/cve/CVE-2026-143572) | HIGH | azure – → HIGH | `arch/powerpc/kvm/book3s_hv_nested.c` |
| [CVE-2026-143575](https://cveawg.mitre.org/api/cve/CVE-2026-143575) | HIGH | azure – → CRITICAL | `net/netfilter/ipvs/ip_vs_sync.c` |
| [CVE-2026-143578](https://cveawg.mitre.org/api/cve/CVE-2026-143578) | HIGH | azure – → HIGH | `net/netfilter/ipvs/ip_vs_ftp.c` |
| [CVE-2026-143582](https://cveawg.mitre.org/api/cve/CVE-2026-143582) | HIGH | azure – → HIGH | `net/mac802154/llsec.c` |
| [CVE-2026-143604](https://cveawg.mitre.org/api/cve/CVE-2026-143604) | HIGH | azure – → HIGH | `fs/fuse/readdir.c` |
| [CVE-2026-143606](https://cveawg.mitre.org/api/cve/CVE-2026-143606) | HIGH | azure – → HIGH | `drivers/video/fbdev/vfb.c` |
| [CVE-2026-143620](https://cveawg.mitre.org/api/cve/CVE-2026-143620) | HIGH | azure – → HIGH | `drivers/bluetooth/hci_qca.c` |
| [CVE-2026-143624](https://cveawg.mitre.org/api/cve/CVE-2026-143624) | HIGH | azure – → HIGH | `sound/soc/qcom/qdsp6/q6asm-dai.c` |
| [CVE-2026-143625](https://cveawg.mitre.org/api/cve/CVE-2026-143625) | HIGH | azure – → HIGH | `sound/soc/qcom/qdsp6/q6apm-dai.c` |
| [CVE-2026-143630](https://cveawg.mitre.org/api/cve/CVE-2026-143630) | HIGH | azure – → HIGH | `drivers/gpu/drm/vmwgfx/vmwgfx_surface.c` |
| [CVE-2026-143632](https://cveawg.mitre.org/api/cve/CVE-2026-143632) | HIGH | azure – → HIGH | `drivers/gpu/drm/vmwgfx/vmwgfx_execbuf.c` |
| [CVE-2026-143633](https://cveawg.mitre.org/api/cve/CVE-2026-143633) | HIGH | CVSS, refs +1/−0, Title | `drivers/gpu/drm/vmwgfx/vmwgfx_execbuf.c`, `drivers/gpu/drm/vmwgfx/vmwgfx_shader.c`, `drivers/gpu/drm/vmwgfx/vmwgfx_streamoutput.c` |
| [CVE-2026-143638](https://cveawg.mitre.org/api/cve/CVE-2026-143638) | HIGH | refs +61/−0, alma – → HIGH | `drivers/gpu/drm/vmwgfx/vmwgfx_resource.c` |
| [CVE-2026-143639](https://cveawg.mitre.org/api/cve/CVE-2026-143639) | HIGH | azure – → HIGH | `drivers/gpu/drm/vmwgfx/vmwgfx_gem.c` |
| [CVE-2026-143642](https://cveawg.mitre.org/api/cve/CVE-2026-143642) | HIGH | azure – → HIGH | `drivers/gpu/drm/vc4/vc4_validate.c` |
| [CVE-2026-143663](https://cveawg.mitre.org/api/cve/CVE-2026-143663) | HIGH | azure – → MEDIUM | `drivers/gpu/drm/radeon/radeon_atombios.c` |
| [CVE-2026-143675](https://cveawg.mitre.org/api/cve/CVE-2026-143675) | HIGH | azure – → MEDIUM | `drivers/net/ethernet/broadcom/tg3.c` |
| [CVE-2026-143705](https://cveawg.mitre.org/api/cve/CVE-2026-143705) | HIGH | azure – → HIGH | `net/ipv4/af_inet.c`, `net/ipv6/af_inet6.c` |
| [CVE-2026-143717](https://cveawg.mitre.org/api/cve/CVE-2026-143717) | HIGH | azure – → HIGH | `net/core/sock_reuseport.c` |
| [CVE-2026-143725](https://cveawg.mitre.org/api/cve/CVE-2026-143725) | HIGH | azure – → HIGH | `sound/soc/fsl/fsl_easrc.c` |
| [CVE-2026-143726](https://cveawg.mitre.org/api/cve/CVE-2026-143726) | HIGH | azure – → HIGH | `sound/soc/fsl/fsl_asrc.c` |
| [CVE-2026-143754](https://cveawg.mitre.org/api/cve/CVE-2026-143754) | HIGH | azure – → HIGH | `drivers/net/ethernet/broadcom/bcm4908_enet.c` |
| [CVE-2026-143755](https://cveawg.mitre.org/api/cve/CVE-2026-143755) | HIGH | azure – → HIGH | `drivers/net/ethernet/broadcom/bcm4908_enet.c` |
| [CVE-2026-143758](https://cveawg.mitre.org/api/cve/CVE-2026-143758) | HIGH | azure – → MEDIUM | `drivers/net/ethernet/chelsio/cxgb4/cxgb4_ethtool.c` |
| [CVE-2026-143765](https://cveawg.mitre.org/api/cve/CVE-2026-143765) | HIGH | azure – → HIGH | `net/bluetooth/hci_core.c` |
| [CVE-2026-143777](https://cveawg.mitre.org/api/cve/CVE-2026-143777) | HIGH | azure – → HIGH | `include/net/bluetooth/hci_core.h`, `net/bluetooth/hci_core.c`, `net/bluetooth/hci_event.c`, `net/bluetooth/smp.c` |
| [CVE-2026-143780](https://cveawg.mitre.org/api/cve/CVE-2026-143780) | HIGH | azure – → MEDIUM | `net/bluetooth/hci_core.c` |
| [CVE-2026-143781](https://cveawg.mitre.org/api/cve/CVE-2026-143781) | HIGH | azure – → HIGH | `net/bluetooth/mgmt.c` |
| [CVE-2026-145903](https://cveawg.mitre.org/api/cve/CVE-2026-145903) | HIGH | azure – → MEDIUM | `drivers/irqchip/irq-gic-v4.c` |
| [CVE-2026-145913](https://cveawg.mitre.org/api/cve/CVE-2026-145913) | HIGH | refs +61/−0, alma – → HIGH, azure – → MEDIUM | `fs/nfs/flexfilelayout/flexfilelayout.c`, `fs/nfs/flexfilelayout/flexfilelayout.h` |
| [CVE-2026-145919](https://cveawg.mitre.org/api/cve/CVE-2026-145919) | HIGH | azure – → HIGH | `include/net/bluetooth/l2cap.h`, `net/bluetooth/l2cap_core.c` |
| [CVE-2026-145923](https://cveawg.mitre.org/api/cve/CVE-2026-145923) | HIGH | LastModifiedDate | `drivers/xen/events/events_base.c` |
| [CVE-2026-145924](https://cveawg.mitre.org/api/cve/CVE-2026-145924) | CRITICAL | CVSS, LastModifiedDate, refs +2/−0, Title, redhat – → HIGH | `drivers/xen/xen-pciback/conf_space.c` |
| [CVE-2026-145925](https://cveawg.mitre.org/api/cve/CVE-2026-145925) | HIGH | CVSS, LastModifiedDate, refs +2/−0, Title, redhat – → HIGH | `drivers/net/xen-netback/common.h`, `drivers/net/xen-netback/interface.c`, `drivers/net/xen-netback/netback.c` |
| [CVE-2026-145927](https://cveawg.mitre.org/api/cve/CVE-2026-145927) | HIGH | LastModifiedDate | `drivers/block/xen-blkback/xenbus.c` |
| [CVE-2026-145930](https://cveawg.mitre.org/api/cve/CVE-2026-145930) | HIGH | New | `net/tls/tls_sw.c` |
| [CVE-2026-145931](https://cveawg.mitre.org/api/cve/CVE-2026-145931) | HIGH | New | `fs/ntfs3/attrib.c` |
| [CVE-2026-145951](https://cveawg.mitre.org/api/cve/CVE-2026-145951) | HIGH | New | `net/ipv4/udp_offload.c` |
| [CVE-2026-145964](https://cveawg.mitre.org/api/cve/CVE-2026-145964) | HIGH | New | `fs/9p/vfs_inode_dotl.c` |
| [CVE-2026-145967](https://cveawg.mitre.org/api/cve/CVE-2026-145967) | HIGH | New | `kernel/sched/ext/ext.c` |
| [CVE-2026-145989](https://cveawg.mitre.org/api/cve/CVE-2026-145989) | HIGH | New | `fs/smb/client/cifsglob.h`, `fs/smb/client/cifssmb.c`, `fs/smb/client/file.c` |
| [CVE-2026-145992](https://cveawg.mitre.org/api/cve/CVE-2026-145992) | HIGH | New | `drivers/usb/renesas_usbhs/mod_host.c` |
| [CVE-2026-145997](https://cveawg.mitre.org/api/cve/CVE-2026-145997) | HIGH | New | `drivers/usb/dwc2/hcd.c` |
| [CVE-2026-146010](https://cveawg.mitre.org/api/cve/CVE-2026-146010) | HIGH | New | `net/mptcp/subflow.c` |
| [CVE-2026-146014](https://cveawg.mitre.org/api/cve/CVE-2026-146014) | HIGH | New | `net/mptcp/protocol.c` |
| [CVE-2026-146021](https://cveawg.mitre.org/api/cve/CVE-2026-146021) | HIGH | New | `drivers/usb/gadget/composite.c` |
| [CVE-2026-146025](https://cveawg.mitre.org/api/cve/CVE-2026-146025) | HIGH | New | `drivers/target/iscsi/iscsi_target.c`, `drivers/target/iscsi/iscsi_target_erl0.c`, `drivers/target/iscsi/iscsi_target_erl0.h`, `drivers/target/iscsi/iscsi_target_login.c`, `include/target/iscsi/iscsi_target_core.h` |
| [CVE-2026-146027](https://cveawg.mitre.org/api/cve/CVE-2026-146027) | HIGH | New | `include/net/xfrm.h`, `net/xfrm/xfrm_compat.c`, `net/xfrm/xfrm_state.c` |
| [CVE-2026-146036](https://cveawg.mitre.org/api/cve/CVE-2026-146036) | HIGH | New | `net/core/skbuff.c` |
| [CVE-2026-146038](https://cveawg.mitre.org/api/cve/CVE-2026-146038) | HIGH | New | `include/linux/skbuff_ref.h`, `net/core/skbuff.c` |
| [CVE-2026-146045](https://cveawg.mitre.org/api/cve/CVE-2026-146045) | HIGH | New | `drivers/nvme/host/core.c` |
| [CVE-2026-146050](https://cveawg.mitre.org/api/cve/CVE-2026-146050) | HIGH | New | `drivers/target/target_core_sbc.c` |
| [CVE-2026-146055](https://cveawg.mitre.org/api/cve/CVE-2026-146055) | HIGH | New | `kernel/trace/trace.h`, `kernel/trace/trace_events_filter.c` |
| [CVE-2026-146062](https://cveawg.mitre.org/api/cve/CVE-2026-146062) | HIGH | New | `drivers/firewire/core-topology.c` |
| [CVE-2026-146063](https://cveawg.mitre.org/api/cve/CVE-2026-146063) | HIGH | New | `include/linux/bpf_lsm.h`, `kernel/bpf/bpf_inode_storage.c`, `security/bpf/hooks.c` |
| [CVE-2026-146066](https://cveawg.mitre.org/api/cve/CVE-2026-146066) | HIGH | New | `lib/buildid.c` |
| [CVE-2026-146074](https://cveawg.mitre.org/api/cve/CVE-2026-146074) | HIGH | New | `net/ipv4/tcp_input.c` |
| [CVE-2026-146079](https://cveawg.mitre.org/api/cve/CVE-2026-146079) | HIGH | New | `drivers/gpu/drm/xe/xe_guc_submit.c` |
| [CVE-2026-146082](https://cveawg.mitre.org/api/cve/CVE-2026-146082) | HIGH | New | `drivers/gpu/drm/xe/xe_migrate.c` |
| [CVE-2026-146083](https://cveawg.mitre.org/api/cve/CVE-2026-146083) | HIGH | New | `net/core/dev.c` |
| [CVE-2026-146090](https://cveawg.mitre.org/api/cve/CVE-2026-146090) | HIGH | New | `net/tipc/link.c` |
| [CVE-2026-146100](https://cveawg.mitre.org/api/cve/CVE-2026-146100) | HIGH | New | `net/netfilter/nf_tables_api.c` |
| [CVE-2026-146105](https://cveawg.mitre.org/api/cve/CVE-2026-146105) | HIGH | New | `drivers/nvme/host/auth.c` |
| [CVE-2026-146107](https://cveawg.mitre.org/api/cve/CVE-2026-146107) | HIGH | New | `drivers/nvme/target/fc.c` |
| [CVE-2026-146116](https://cveawg.mitre.org/api/cve/CVE-2026-146116) | HIGH | New | `net/xfrm/xfrm_device.c`, `net/xfrm/xfrm_state.c` |
| [CVE-2026-146117](https://cveawg.mitre.org/api/cve/CVE-2026-146117) | HIGH | New | `include/net/xfrm.h`, `net/xfrm/xfrm_state.c` |
| [CVE-2026-146123](https://cveawg.mitre.org/api/cve/CVE-2026-146123) | HIGH | New | `fs/ext4/file.c` |
| [CVE-2026-146131](https://cveawg.mitre.org/api/cve/CVE-2026-146131) | HIGH | New | `net/mac802154/scan.c` |
| [CVE-2026-146132](https://cveawg.mitre.org/api/cve/CVE-2026-146132) | HIGH | New | `net/mac802154/scan.c` |
| [CVE-2026-146140](https://cveawg.mitre.org/api/cve/CVE-2026-146140) | HIGH | New | `net/bluetooth/rfcomm/sock.c` |
| [CVE-2026-146141](https://cveawg.mitre.org/api/cve/CVE-2026-146141) | HIGH | New | `net/bluetooth/rfcomm/tty.c` |
| [CVE-2026-146147](https://cveawg.mitre.org/api/cve/CVE-2026-146147) | HIGH | New | `net/xfrm/xfrm_iptfs.c` |
| [CVE-2026-146151](https://cveawg.mitre.org/api/cve/CVE-2026-146151) | HIGH | New | `net/xfrm/xfrm_policy.c`, `net/xfrm/xfrm_state.c` |
| [CVE-2026-146152](https://cveawg.mitre.org/api/cve/CVE-2026-146152) | HIGH | New | `net/xfrm/xfrm_policy.c` |
| [CVE-2026-146153](https://cveawg.mitre.org/api/cve/CVE-2026-146153) | HIGH | New | `net/xfrm/xfrm_user.c` |
| [CVE-2026-146163](https://cveawg.mitre.org/api/cve/CVE-2026-146163) | HIGH | New | `net/mptcp/protocol.c`, `net/mptcp/protocol.h`, `net/mptcp/subflow.c` |
| [CVE-2026-146166](https://cveawg.mitre.org/api/cve/CVE-2026-146166) | HIGH | New | `net/ipv4/inet_connection_sock.c` |
| [CVE-2026-146167](https://cveawg.mitre.org/api/cve/CVE-2026-146167) | HIGH | New | `net/ipv4/inet_timewait_sock.c` |
| [CVE-2026-146174](https://cveawg.mitre.org/api/cve/CVE-2026-146174) | HIGH | New | `drivers/usb/usbip/vhci_rx.c` |
| [CVE-2026-146177](https://cveawg.mitre.org/api/cve/CVE-2026-146177) | CRITICAL | New | `net/core/skbuff.c` |
| [CVE-2026-146178](https://cveawg.mitre.org/api/cve/CVE-2026-146178) | HIGH | New | `net/core/skbuff.c` |
| [CVE-2026-146179](https://cveawg.mitre.org/api/cve/CVE-2026-146179) | HIGH | New | `mm/migrate_device.c` |
| [CVE-2026-146180](https://cveawg.mitre.org/api/cve/CVE-2026-146180) | HIGH | New | `include/linux/migrate.h`, `mm/migrate_device.c` |
| [CVE-2026-146182](https://cveawg.mitre.org/api/cve/CVE-2026-146182) | HIGH | New | `mm/migrate_device.c` |
| [CVE-2026-146183](https://cveawg.mitre.org/api/cve/CVE-2026-146183) | HIGH | New | `mm/migrate_device.c` |
| [CVE-2026-146195](https://cveawg.mitre.org/api/cve/CVE-2026-146195) | HIGH | New | `mm/hugetlb.c` |
| [CVE-2026-146197](https://cveawg.mitre.org/api/cve/CVE-2026-146197) | HIGH | New | `fs/hugetlbfs/inode.c` |
| [CVE-2026-146199](https://cveawg.mitre.org/api/cve/CVE-2026-146199) | HIGH | New | `kernel/fork.c` |
| [CVE-2026-146206](https://cveawg.mitre.org/api/cve/CVE-2026-146206) | HIGH | New | `net/openvswitch/actions.c` |
| [CVE-2026-146209](https://cveawg.mitre.org/api/cve/CVE-2026-146209) | HIGH | New | `net/key/af_key.c` |
| [CVE-2026-146212](https://cveawg.mitre.org/api/cve/CVE-2026-146212) | HIGH | New | `drivers/nvme/target/zns.c` |
| [CVE-2026-146213](https://cveawg.mitre.org/api/cve/CVE-2026-146213) | HIGH | New | `drivers/nvme/target/tcp.c` |
| [CVE-2026-146217](https://cveawg.mitre.org/api/cve/CVE-2026-146217) | HIGH | New | `net/rxrpc/output.c`, `net/rxrpc/peer_object.c` |
| [CVE-2026-146218](https://cveawg.mitre.org/api/cve/CVE-2026-146218) | HIGH | New | `drivers/net/ethernet/realtek/r8169_main.c` |
| [CVE-2026-146221](https://cveawg.mitre.org/api/cve/CVE-2026-146221) | CRITICAL | New | `net/ipv4/syncookies.c` |
| [CVE-2026-146224](https://cveawg.mitre.org/api/cve/CVE-2026-146224) | HIGH | New | `arch/arm64/kvm/vgic/vgic.c` |
| [CVE-2026-146226](https://cveawg.mitre.org/api/cve/CVE-2026-146226) | HIGH | New | `drivers/irqchip/irq-gic-v3-its.c` |
| [CVE-2026-146227](https://cveawg.mitre.org/api/cve/CVE-2026-146227) | HIGH | New | `arch/arm64/kvm/vgic/vgic-its.c` |
| [CVE-2026-68103](https://cveawg.mitre.org/api/cve/CVE-2026-68103) | HIGH | refs +32/−32 | `drivers/gpu/drm/amd/amdgpu/amdgpu_userq.c` |
| [CVE-2026-74578](https://cveawg.mitre.org/api/cve/CVE-2026-74578) | HIGH | refs +47/−74 | `crypto/algif_skcipher.c` |
| [CVE-2026-99590](https://cveawg.mitre.org/api/cve/CVE-2026-99590) | CRITICAL | refs +36/−24 | `fs/ceph/addr.c` |
| [CVE-2026-99659](https://cveawg.mitre.org/api/cve/CVE-2026-99659) | HIGH | refs +96/−76, alma CRITICAL → HIGH, rocky HIGH → CRITICAL | `include/asm-generic/tlb.h` |
| [CVE-2026-99661](https://cveawg.mitre.org/api/cve/CVE-2026-99661) | HIGH | refs +30/−33 | `mm/gup.c` |
| [CVE-2026-99677](https://cveawg.mitre.org/api/cve/CVE-2026-99677) | HIGH | refs +47/−37 | `fs/xfs/xfs_pnfs.c` |
| [CVE-2026-99679](https://cveawg.mitre.org/api/cve/CVE-2026-99679) | HIGH | refs +47/−37, azure – → MEDIUM, photon HIGH → CRITICAL | `fs/xfs/xfs_file.c`, `fs/xfs/xfs_ioend.c`, `fs/xfs/xfs_iomap.c`, `fs/xfs/xfs_iomap.h`, `fs/xfs/xfs_pnfs.c` |
| [CVE-2026-99707](https://cveawg.mitre.org/api/cve/CVE-2026-99707) | HIGH | refs +56/−55 | `mm/khugepaged.c` |
