# smartctl output of disks behind a MegaRAID controller (#376)

Every file comes from a real smartctl run on a host with a MegaRAID
controller (Broadcom / LSI MegaRAID, sold as Dell PERC, Intel RAID and
others: the same `megaraid_sas` driver and the same smartctl device type).
None was captured by fivenines: they are public captures from bug reports,
cut down to what the agent's own command prints, with each serial number and
logical unit id replaced by a placeholder.

| File | smartctl | Source | What it covers |
|---|---|---|---|
| `scan_perc_h730p.out` | 7.1 | pastebin.com/5tcCvyCp (Dell PERC H730P, RHEL 8), verbatim | `smartctl --scan`: the PERC's virtual disk as `/dev/sda -d scsi`, two SATA SSDs as `/dev/bus/0 -d megaraid,0` and `,1`, two NVMe drives off the controller |
| `scan_megaraid_24_disks.out` | 6.6 | github.com/henrygd/beszel/issues/1396, verbatim | `smartctl --scan` of one controller with 24 disks (non-contiguous device ids 30-74) and two virtual disks |
| `sata_ssd_perc_h730p.out` | 7.1 | pastebin.com/5tcCvyCp, `smartctl --xall -d megaraid,0 /dev/bus/0` (Micron 5300 `MTFDDAK480TDS`, Dell firmware, behind the PERC H730P) | a SATA SSD read through its SAT layer: `SMART Status not supported: ATA return descriptor not supported by controller firmware`, the verdict from smartctl's attribute check, temperature attribute 194, Device Statistics endurance indicator 0 |
| `sas_hdd_megaraid.out` | 7.0 | smartmontools ticket #1233 (github.com/smartmontools/trac-tickets-archive/issues/1010), `smartctl -a /dev/bus/0 -d megaraid,45` (HGST `HUH721212AL5204` behind an Intel RS25SB008, a MegaRAID SAS3108) | a SAS HDD: `SMART Health Status: OK`, `Current Drive Temperature: 29 C` |
| `sas_ssd_megaraid.out` | 6.5 | smartmontools ticket #1258 (github.com/smartmontools/trac-tickets-archive/issues/1035), `smartctl -r ioctl,2 -a -d megaraid,5 /dev/sdb` (Samsung `MZILT800HAHQ0D3` behind a MegaRAID) | a SAS SSD: `SMART Health Status: OK`, `Percentage used endurance indicator: 0%`, `Current Drive Temperature: 33 C` |

What was changed, and why (the agent runs `smartctl -i -A -H -l ssd`):

- `sata_ssd_perc_h730p.out`: `--xall` prints more than the agent's command.
  Kept verbatim: the banner, the INFORMATION section up to the last line `-i`
  prints (`SMART support is: Enabled`; the `AAM feature is:` lines after it
  come from `-g all`), the three lines `-H` printed, and the Device
  Statistics page 7 rows (`-l ssd` reads that page alone). The attribute
  table is `-x`'s brief format (`-f brief`, FLAGS as letters); it is
  rewritten in the format `-A` prints (smartmontools 7.1 ataprint.cpp
  `PrintSmartAttribWithThres`, the `!brief` printf), each FLAG computed from
  the letters (P 0x01, O 0x02, S 0x04, R 0x08, C 0x10, K 0x20), TYPE and
  UPDATED from P and O, every value, threshold and raw value unchanged. The
  General SMART Values, the logs, SCT and the SATA phy counters are left out.
- `sas_hdd_megaraid.out` and `sas_ssd_megaraid.out`: for a SCSI drive `-a`
  is `-i -H -A -l ssd` plus `-l error` and `-l selftest` (smartmontools
  smartctl.cpp, `case 'a'`), so the error counter log, the non-medium error
  count and the self-test log are left out, and nothing else changes.
  `sas_ssd_megaraid.out` also loses the trace lines `-r ioctl,2` adds (the
  lines starting with ` [`, `Creating /dev/megaraid_sas_ioctl_node` and
  `Got MegaRAID inquiry..`).

A SATA drive behind the controller is read through its SAT layer because
smartctl detects it from the INQUIRY answer when it opens the disk
(smartmontools os_linux.cpp `linux_megaraid_device::autodetect_open`): its
output is a SATA drive's, read by the same rules. Replace any of these with
a capture of `smartctl -i -A -H -l ssd -d megaraid,N /dev/bus/H` when one is
available.
