"""Tests for the partitions collectors.

The collectors filter out pseudo / overlay filesystems on Linux and
read-only optical media (CDFS, UDF, ISO9660) on Windows. Empty CD/DVD
drives on Windows report as 100%-full partitions and would otherwise
trigger misleading disk-full alerts on the dashboard.
"""

from collections import namedtuple
from unittest.mock import patch

import pytest

from fivenines_agent.partitions import (
    IGNORED_FS,
    _should_ignore,
    partitions_metadata,
    partitions_usage,
)


Partition = namedtuple("Partition", ["device", "mountpoint", "fstype", "opts"])
Usage = namedtuple("Usage", ["total", "used", "free", "percent"])


def test_should_ignore_pseudo_fs():
    """Linux pseudo / overlay filesystems are filtered out."""
    for fstype in ("squashfs", "overlay", "tmpfs", "devtmpfs", "nullfs"):
        assert _should_ignore(fstype, "rw") is True


def test_should_ignore_cdrom_fstypes():
    """Windows optical-media fstypes (CDFS/UDF/ISO9660) are filtered out."""
    for fstype in ("CDFS", "UDF", "ISO9660", "udf", "cdfs"):
        assert _should_ignore(fstype, "ro,readonly,cdrom") is True


def test_should_ignore_cdrom_opts():
    """opts='cdrom' triggers the filter even for unknown fstypes."""
    # On Windows the opts string carries 'cdrom' for optical drives even
    # when fstype is something unusual.
    assert _should_ignore("Unknown", "ro,cdrom") is True


def test_should_keep_real_fs():
    """Real filesystems (ext4, NTFS, ZFS, ...) pass the filter."""
    for fstype, opts in [
        ("ext4", "rw,relatime"),
        ("NTFS", "rw,fixed"),
        ("zfs", "rw,xattr"),
        ("xfs", "rw"),
    ]:
        assert _should_ignore(fstype, opts) is False


def test_partitions_metadata_filters_cdrom():
    """A Windows-style listing with a real disk + CD-ROM keeps only the disk."""
    fake = [
        Partition(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        Partition(device="D:\\", mountpoint="D:\\", fstype="UDF", opts="ro,readonly,cdrom"),
    ]
    with patch("fivenines_agent.partitions.psutil.disk_partitions", return_value=fake):
        result = partitions_metadata()
    assert len(result) == 1
    assert result[0]["device"] == "C:\\"


def test_partitions_usage_filters_cdrom():
    """partitions_usage skips the same set of filesystems as partitions_metadata."""
    fake = [
        Partition(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        Partition(device="D:\\", mountpoint="D:\\", fstype="UDF", opts="ro,readonly,cdrom"),
    ]
    with patch("fivenines_agent.partitions.psutil.disk_partitions", return_value=fake), \
         patch("fivenines_agent.partitions.psutil.disk_usage") as mock_usage:
        mock_usage.return_value = Usage(total=100, used=50, free=50, percent=50.0)
        result = partitions_usage()
    assert "C:\\" in result
    assert "D:\\" not in result
    # disk_usage was called once (for C:\\) and not at all for the CD-ROM.
    mock_usage.assert_called_once_with("C:\\")


def test_ignored_fs_includes_optical_media():
    """Regression guard: the IGNORED_FS list still has the optical entries."""
    for fstype in ("cdfs", "udf", "iso9660"):
        assert fstype in IGNORED_FS


def test_partitions_usage_skips_a_mountpoint_it_may_not_read():
    """A PermissionError on one mountpoint (an autofs/FUSE mount owned by
    another user, a Windows drive the service account may not open) is logged
    and skipped; the other partitions are still reported."""
    fake = [
        Partition(device="/dev/sda1", mountpoint="/", fstype="ext4", opts="rw"),
        Partition(device="sshfs", mountpoint="/mnt/private", fstype="fuse", opts="rw"),
        Partition(device="/dev/sdb1", mountpoint="/data", fstype="xfs", opts="rw"),
    ]

    def disk_usage(mountpoint):
        if mountpoint == "/mnt/private":
            raise PermissionError(13, "Permission denied", mountpoint)
        return Usage(total=100, used=40, free=60, percent=40.0)

    with patch("fivenines_agent.partitions.log") as mock_log, patch(
        "fivenines_agent.partitions.psutil.disk_partitions", return_value=fake
    ), patch("fivenines_agent.partitions.psutil.disk_usage", side_effect=disk_usage):
        result = partitions_usage()

    expected = {"total": 100, "used": 40, "free": 60, "percent": 40.0}
    assert result == {"/": expected, "/data": expected}
    mock_log.assert_called_once_with(
        "Error getting disk usage for /mnt/private: "
        "[Errno 13] Permission denied: '/mnt/private'"
    )


# Value: protects=a mount that vanishes mid-tick, or a stale NFS handle,
# costs only its own entry, never every partition's (#236); fails_when=the
# loop catches PermissionError alone again; why_new=only a PermissionError
# was tested; seam=psutil.disk_partitions/disk_usage; no_claim=what statvfs
# returns on a real stale NFS mount.
@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError(2, "No such file or directory", "/mnt/usb"),
        OSError(116, "Stale file handle", "/mnt/usb"),
    ],
    ids=["unmounted", "stale_nfs"],
)
def test_partitions_usage_leaves_out_only_a_mount_it_cannot_stat(error):
    fake = [
        Partition(device="/dev/sda1", mountpoint="/", fstype="ext4", opts="rw"),
        Partition(device="/dev/sdc1", mountpoint="/mnt/usb", fstype="vfat", opts="rw"),
        Partition(device="/dev/sdb1", mountpoint="/data", fstype="xfs", opts="rw"),
    ]

    def disk_usage(mountpoint):
        if mountpoint == "/mnt/usb":
            raise error
        return Usage(total=100, used=40, free=60, percent=40.0)

    with patch("fivenines_agent.partitions.log") as mock_log, patch(
        "fivenines_agent.partitions.psutil.disk_partitions", return_value=fake
    ), patch("fivenines_agent.partitions.psutil.disk_usage", side_effect=disk_usage):
        result = partitions_usage()

    expected = {"total": 100, "used": 40, "free": 60, "percent": 40.0}
    assert result == {"/": expected, "/data": expected}
    mock_log.assert_called_once_with(f"Error getting disk usage for /mnt/usb: {error}")


def test_partitions_usage_log_line_is_escaped():
    """Any local user can name a FUSE mount: its control characters never
    reach the journal raw."""
    fake = [
        Partition(device="x", mountpoint="/mnt/a\x1b[2Jb", fstype="fuse", opts="rw")
    ]
    with patch("fivenines_agent.partitions.log") as mock_log, patch(
        "fivenines_agent.partitions.psutil.disk_partitions", return_value=fake
    ), patch(
        "fivenines_agent.partitions.psutil.disk_usage",
        side_effect=FileNotFoundError(2, "gone"),
    ):
        assert partitions_usage() is None
    (line,), _ = mock_log.call_args
    assert "\x1b" not in line


def test_partitions_usage_is_unknown_when_every_mount_fails():
    """{} would read as a host with no mount to report: when every eligible
    mount failed, the usage is unknown (None)."""
    fake = [
        Partition(device="/dev/sda1", mountpoint="/", fstype="ext4", opts="rw"),
        Partition(device="tmpfs", mountpoint="/run", fstype="tmpfs", opts="rw"),
        Partition(device="/dev/sdb1", mountpoint="/data", fstype="xfs", opts="rw"),
    ]
    with patch("fivenines_agent.partitions.log"), patch(
        "fivenines_agent.partitions.psutil.disk_partitions", return_value=fake
    ), patch(
        "fivenines_agent.partitions.psutil.disk_usage",
        side_effect=OSError(5, "Input/output error"),
    ) as usage:
        assert partitions_usage() is None
    assert usage.call_count == 2  # tmpfs ignored, never asked


def test_partitions_usage_with_no_eligible_mount_is_empty():
    fake = [Partition(device="tmpfs", mountpoint="/run", fstype="tmpfs", opts="rw")]
    with patch(
        "fivenines_agent.partitions.psutil.disk_partitions", return_value=fake
    ), patch("fivenines_agent.partitions.psutil.disk_usage") as usage:
        assert partitions_usage() == {}
    usage.assert_not_called()
