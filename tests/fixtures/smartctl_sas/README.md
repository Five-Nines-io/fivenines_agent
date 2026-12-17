# smartctl output of SAS drives (`smartctl -i -A -H -l ssd`)

These files are NOT captured from real drives: no SAS hardware was at hand
when they were written (fivenines_server#3010, agent #253). Each one is built
line by line from the exact strings smartmontools prints for a SCSI device,
in the order it prints them, with the drive's identity made up around a real
model name. Serial numbers and logical unit ids are placeholders.

Sources (smartmontools, `smartmontools/` directory of the GitHub mirror):

| File | smartctl | What it covers |
|---|---|---|
| `hdd_ok.out` | 7.4 | SAS HDD, `SMART Health Status: OK`, temperature from the Temperature log page (under `-A`), Seagate vendor pages |
| `hdd_failed.out` | 7.2 | SAS HDD, `FAILURE PREDICTION THRESHOLD EXCEEDED [asc=5d, ascq=0]` (capitals up to 7.3) |
| `ssd_ok.out` | 7.4 | SAS SSD, `Percentage used endurance indicator: 3%` |
| `ssd_failed.out` | 7.4 | SAS SSD, `Media impending failure endurance limit met [asc=5d, ascq=73]`, endurance past 100, temperature printed under `-H` (no Temperature log page) |
| `ssd_ok_smartctl62.out` | 6.2 | SAS SSD on CentOS 7.0-7.3's smartctl: `SS Media used endurance indicator: 7%` |
| `hdd_test_bit.out` | 7.4 | SAS HDD, `Failure prediction threshold exceeded (false) [asc=5d, ascq=ff]`: the IE mode page TEST bit, ships WARNING |
| `hdd_warning_selftest.out` | 7.4 | SAS HDD, `Warning - background self-test failed [asc=b, ascq=3]`, ships WARNING |
| `hdd_asc35.out` | none (hypothetical) | SAS HDD, `Enclosure services failure [asc=35, ascq=0]`. No smartctl from 6.2 to 7.5 prints it: `scsiGetIEString` names asc 0x0B and 0x5D only, and for any other asc `scsiGetSmartData` prints `SMART Health Status: OK` (when the drive has the IE mode page, else no line), so such a drive reads PASSED today. The file guards a later smartctl, or a patched one, that names more: the status ships WARNING, never the text, which the server would read as FAILED |

`hdd_test_bit.out`, `hdd_warning_selftest.out` and `hdd_asc35.out` are
`hdd_ok.out` with another drive's identity, temperature and status line.

- Section order: `scsiprint.cpp` `scsiPrintMain` (7.4 lines 3664-3744: the
  `READ SMART DATA SECTION` header, `-H`, `-l ssd`, then `-A`; 7.2 lines
  2497-2560; 6.2 lines 1956-2010).
- Verdict and temperature under `-H`: `scsiGetSmartData` (7.4 lines 372-421:
  `SMART Health Status: %s [asc=%x, ascq=%x]`, `SMART Health Status: OK`,
  `Current Drive Temperature:     %d C`, printed there only when the drive has
  no Temperature log page).
- Temperature under `-A`: `scsiPrintTemp` (7.4 lines 3265-3287).
- Failure texts: `scsicmds.cpp` `scsiGetIEString` (7.4 lines 3196-3276, mixed
  case: `Media %s endurance limit met`, `Failure %s (false)` at 3257-3258, the
  asc 0x0B warnings from `wn1_9` at 3147-3157; 7.2 and 6.2 `strs_for_asc_5d`,
  capitals: `FAILURE PREDICTION THRESHOLD EXCEEDED`).
- SSD wear: `scsiPrintSSMedia` (7.4 lines 1723-1780:
  `Percentage used endurance indicator: %d%%`; 6.2 line 1055:
  `SS Media used endurance indicator: %d%%`; 6.3 on use the first).
- Information section: `scsiGetDriveInfo` (7.4 lines 2791-3189; the `SMART
  support is` and `Temperature Warning` lines at 3165-3186).
- The `-A` extras: `scsiPrintBackgroundResults` (power on time, 7.4 line 1375),
  `scsiGetStartStopData` (7.4 lines 528-563), `scsiPrintGrownDefectListLen`
  (7.4 lines 744-752), `scsiPrintSeagateCacheLPage` and
  `scsiPrintSeagateFactoryLPage` (7.4 lines 773-931).

Replace any of them with a real capture (serials replaced) when one is
available.
