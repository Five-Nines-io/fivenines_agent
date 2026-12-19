# smartctl output for the JBOD dedup (#385)

A disk a MegaRAID controller passes through to the system (JBOD, non-RAID,
HBA mode) is read twice by the health pass: as `/dev/sdX` and as
`-d megaraid,N /dev/bus/H`. No public capture shows one disk read both ways,
so the twin reads are the real captures of `../smartctl_megaraid/` used for
both paths: a SATA drive is read through its SAT layer either way
(smartmontools os_linux.cpp: `linux_scsi_device::autodetect_open` for the
`/dev/sdX`, `linux_megaraid_device::autodetect_open` behind the controller),
and a SAS drive answers the same INQUIRY VPD pages (serial number page 0x80,
device identification page 0x83) through both, so the INFORMATION section
the dedup reads (`Serial Number` / `LU WWN Device Id`, `Serial number` /
`Logical Unit id`) is the same. The files below are those captures with the
identity lines changed, generated from them (every line changed or left out is
listed here), plus a scan and a failed read in smartctl's own words.

| File | Source | What changed | What it covers |
|---|---|---|---|
| `scan_perc_jbod.out` | the line format of `../smartctl_megaraid/scan_perc_h730p.out` (smartctl 7.1, PERC H730P) | written for this scenario: the PERC's virtual disk `/dev/sda`, two JBOD disks `/dev/sdb` and `/dev/sdc`, the three disks behind the controller (`megaraid,0`-`2`) and an NVMe drive off it | a PERC with a virtual disk, a RAID member and two passed-through disks |
| `sata_ssd_second_disk.out` | `../smartctl_megaraid/sata_ssd_perc_h730p.out` | serial `TESTSERIAL000011`, WWN `5 00a075 000000011` | another SATA drive (a RAID member, or a disk swapped in) |
| `sata_ssd_no_identity.out` | `../smartctl_megaraid/sata_ssd_perc_h730p.out` | `Serial Number:    [No Information Found]` (what ataprint.cpp `infofound()` prints for an empty serial), the `LU WWN Device Id` line left out (ataprint.cpp prints none without a WWN) | a drive read without an identity |
| `sas_hdd_zero_serial.out` | `../smartctl_megaraid/sas_hdd_megaraid.out` | `Serial number:        0000000000000000`, the `Logical Unit id` line left out (scsiprint.cpp prints none without page 0x83) | a placeholder serial number |
| `sas_hdd_shared_serial.out` | `../smartctl_megaraid/sas_hdd_megaraid.out` | the `Logical Unit id` line left out | two drives that report the same serial number and no WWN |
| `megaraid_inquiry_failed.out` | the banner of `../smartctl_megaraid/sata_ssd_perc_h730p.out` | the open error smartctl prints when the controller read fails (smartctl.cpp `Smartctl open device: %s failed: %s`, os_linux.cpp `INQUIRY failed`, the info name `/dev/bus/0 [megaraid_disk_02]`) | a disk behind the controller whose read fails |

The PERC virtual disk's own refusal (`DELL or MegaRaid controller, please
try adding '-d megaraid,N'`) is the real capture `PERC_VIRTUAL_DISK` in
`tests/test_smart_storage.py` (smartctl 6.6, henrygd/beszel#1396).
