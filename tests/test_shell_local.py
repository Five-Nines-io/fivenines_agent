"""The messages between the agent and the root side."""

import os
import random
import socket
import struct
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import Fault
from tests import remote_shell_reference as reference

RAW = bytes.fromhex(reference.SESSION.replace("-", ""))


def test_the_bytes_are_those_of_the_design():
    """Frozen: the two ends can be one version apart."""
    assert local.pack(local.dial(local.MACHINE)).hex() == "85" + "00000001" + "01"
    said = local.pack(local.hang_up(local.RECORDING, 1000, "refused"))
    assert said.hex() == "86" + "0000000a" + "02" + "03e8" + b"refused".hex()
    names = "START STATUS REPORT CONNECTED LOST DIAL HANG_UP".split()
    assert [getattr(local, name) for name in names] == list(range(0x80, 0x87))


def test_messages_come_out_whole_whatever_way_they_are_cut():
    chance = random.Random(3604)
    for _ in range(100):
        sent = [
            bytes([chance.randrange(256)])
            + chance.randbytes(chance.choice((0, 1, 16, 300, local.CONTENT_MAX)))
            for _ in range(chance.randrange(1, 5))
        ]
        wire = b"".join(local.pack(message) for message in sent)
        reader, got = local.Reader(), []
        while wire:
            size = chance.choice((1, 4, 5, 6, 700, 65_536, 200_000))
            got += reader.feed(wire[:size])
            wire = wire[size:]
        assert got == sent


def test_a_length_over_the_limit_is_refused_before_its_content_comes():
    reader = local.Reader()
    assert reader.feed(b"\x10" + (65_535).to_bytes(4, "big")) == []
    for size in (65_536, 1 << 24, (1 << 32) - 1):
        with pytest.raises(Fault, match="too long"):
            local.Reader().feed(b"\x10" + size.to_bytes(4, "big"))


@pytest.mark.parametrize("message", [b"", bytes(65_537)])
def test_what_does_not_fit_is_never_sent(message):
    with pytest.raises(ValueError):
        local.pack(message)


def test_the_id_of_a_session_is_raw_bytes():
    assert local.read_start(b"\x80" + RAW) == reference.SESSION
    # A file is named after it: whatever the bytes, it is a plain name.
    assert local.read_start(b"\x80" + b"../../etc/passwd") == (
        "2e2e2f2e-2e2f-6574-632f-706173737764"
    )
    for wrong in (b"", RAW[:-1], RAW + b"x", reference.SESSION.encode()):
        with pytest.raises(Fault):
            local.read_start(b"\x80" + wrong)


def test_a_connection_is_one_of_two():
    assert [local.read_connected(b"\x83" + bytes([n])) for n in (1, 2)] == [1, 2]
    for wrong in (b"", b"\0", b"\3", b"\1\1"):
        with pytest.raises(Fault):
            local.read_connected(b"\x83" + wrong)


def test_a_loss_says_its_code_and_a_reason_that_is_a_plain_word():
    assert local.read_lost(b"\x84\x01\x0f\xa3ended") == (1, 4003, "ended")
    assert local.read_lost(b"\x84\x02\x03\xe8") == (2, 1000, "")
    for hostile in (b"a b", b"\n", b"\xc3\xa9", b"x" * 65, b"A"):
        assert local.read_lost(b"\x84\x01\x0f\xa3" + hostile) == (1, 4003, "")
    for wrong in (b"\x84", b"\x84\x01", b"\x84\x01\x0f", b"\x84\x03\x0f\xa3"):
        with pytest.raises(Fault):
            local.read_lost(wrong)


def test_a_reason_of_ours_is_a_plain_word():
    with pytest.raises(ValueError):
        local.hang_up(1, 1000, "not a word")


def test_each_type_of_the_relay_belongs_to_one_connection():
    sides = {kind: local.side(bytes([kind])) for kind in range(0x100)}
    assert {k for k, side in sides.items() if side == 2} == set(range(0x20, 0x30))
    assert {k for k, side in sides.items() if not side} == set(range(0x80, 0x100))


def test_a_file_descriptor_is_refused_and_never_installed():
    ours, theirs = socket.socketpair()
    with ours, theirs, open(os.devnull) as passed:
        theirs.sendall(b"plain")
        assert local.receive(ours) == b"plain"
        before = sorted(os.listdir("/proc/self/fd"))
        socket.send_fds(theirs, [b"x"], [passed.fileno()])
        with pytest.raises(Fault, match="file descriptor"):
            local.receive(ours)
        assert sorted(os.listdir("/proc/self/fd")) == before


def test_who_connected_is_the_user_not_the_process_nor_the_group():
    class Connection:
        def getsockopt(self, level, option, size):
            assert (level, option) == (socket.SOL_SOCKET, socket.SO_PEERCRED)
            return struct.pack("3i", 4711, 42, 7)[:size]

    assert local.peer_uid(Connection()) == 42


def test_who_connected_and_the_end():
    ours, theirs = socket.socketpair()
    with ours:
        with theirs:
            assert local.peer_uid(ours) == os.getuid()
        assert local.receive(ours) == b""
