"""Replay recorded net-snmp output through the real SNMP collector.

The SNMP reads contract fixture (tests/fixtures/snmp_reads_contract_payload.json)
stores, per scenario, every command the agent ran against a lab snmpd (its
argv, stdout, stderr and exit code). `replay` runs SNMPCollector over a target
with only subprocess.run replaced: each command is answered with what was
recorded for exactly that argv, so the collector builds every argv itself
and a changed command line fails the replay.
"""

import subprocess
from unittest.mock import patch

from fivenines_agent import snmp


class _Clock:
    """The snmp module's `time`: monotonic() moves only when told to."""

    def __init__(self, now):
        self.now = now

    def monotonic(self):
        return self.now


class Replay:
    """subprocess.run serving recorded commands, each exactly once."""

    def __init__(self, commands, clock, poll_seconds=0):
        self.pending = {}
        for command in commands:
            key = tuple(command["argv"])
            assert key not in self.pending, "argv recorded twice: {}".format(key)
            self.pending[key] = command
        self.unexpected = []
        self.clock = clock
        self.poll_seconds = poll_seconds

    def run(self, argv, capture_output, timeout, env):
        command = self.pending.pop(tuple(argv), None)
        if command is None:
            self.unexpected.append(list(argv))
            raise AssertionError("no recorded answer for {}".format(argv))
        if snmp.OID_SYS_NAME in argv:
            # The device poll took this long: what is left of the batch is
            # what the reads get.
            self.clock.now += self.poll_seconds
        return subprocess.CompletedProcess(
            argv,
            command["exit_code"],
            command["stdout"].encode("utf-8"),
            command["stderr"].encode("utf-8"),
        )


def reset_collector():
    snmp.SNMPCollector._last_poll_times = {}
    snmp.SNMPCollector._last_results = {}
    snmp.SNMPCollector._polling_keys = {}
    snmp.SNMPCollector._in_flight = {}
    snmp.SNMPCollector._read_state = {}


def replay(target, commands, ticks=(1000.0,), poll_seconds=0):
    """The device entries of one tick per start in `ticks`, from a fresh
    collector state; asserts every recorded command ran, and nothing else."""
    reset_collector()
    clock = _Clock(ticks[0])
    fake = Replay(commands, clock, poll_seconds)
    entries = []
    with patch.object(snmp.subprocess, "run", fake.run), patch.object(
        snmp, "time", clock
    ):
        for tick in ticks:
            clock.now = tick
            entries.append(snmp.SNMPCollector([target], tick).poll_all()["devices"])
    reset_collector()
    assert fake.unexpected == [], fake.unexpected
    assert not fake.pending, list(fake.pending)
    return entries
