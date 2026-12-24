"""The rhythm of the agent's loop: when a tick starts, on a clock of the test's
own, with what a tick spends on collecting and on packing its payload."""

from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.agent as agent_module
from fivenines_agent.synchronizer import QueuedPayload
from tests.test_agent_watchdog import make_agent


class World:
    """Runs the real loop for some ticks. `wall` is the clock an operator or
    NTP can move, `now` the monotonic one, which only waits and work move."""

    def __init__(self, interval, collecting, packing, clock_step=0.0, now=5000.003):
        self.interval = interval
        self.collecting = collecting
        self.packing = packing
        self.clock_step = clock_step
        self.unpackable = None
        self.recording = 0.0
        self.wakes_early = 0.0
        # The agent's clock moves by steps of clock_step; this one is the real
        # time, which begins between two of them.
        self.now = now
        self.wall = 1_800_000_000.0
        self.starts = []
        self.real_starts = []
        self.ends = []
        self.waits = []
        self.running_times = []
        self.stopped = False

    def monotonic(self):
        if not self.clock_step:
            return self.now
        return self.now // self.clock_step * self.clock_step

    # The loop's exit_event.
    def is_set(self):
        return self.stopped

    def set(self):
        self.stopped = True

    def wait(self, timeout):
        self.waits.append(timeout)
        # A loop that no longer moves on fails, it does not hang.
        assert len(self.waits) < 10_000 * len(self.starts)
        # A wait that short still takes some time.
        self.now += max(timeout - self.wakes_early, 0.00005)
        return self.stopped

    def run(self, ticks, on_tick=lambda number: None):
        agent = make_agent()
        agent.config = {"enabled": True, "interval": self.interval}
        agent.synchronizer.get_config.return_value = agent.config

        collect_metrics = agent._collect_metrics

        def collect_from(data, start):
            on_tick(len(self.starts))
            self.starts.append(start)
            # The last one, whatever becomes of its payload.
            self.stopped = len(self.starts) >= ticks
            self.real_starts.append(self.now)
            collect_metrics(data, start)

        def collect(*_args, **_kwargs):
            self.now += self.collecting

        def record(*_args, **_kwargs):
            self.now += self.recording

        def pack(data):
            self.running_times.append(data["running_time"])
            self.now += self.packing
            if len(self.running_times) == self.unpackable:
                raise ValueError("cannot be written as JSON")
            return b"packed"

        def put(payload):
            if isinstance(payload, QueuedPayload):
                assert payload.waiting_since == self.starts[-1]
                self.ends.append(self.now)

        agent._collect_metrics = collect_from
        agent.health_records = MagicMock()
        agent.health_records.tick_completed.side_effect = record
        agent.queue.put.side_effect = put
        agent._packages_sync_with_telemetry = MagicMock()
        agent._systemd_inventory_sync_with_telemetry = MagicMock()
        with patch.object(agent_module, "systemd_watchdog", None), patch.object(
            agent_module, "exit_event", self
        ), patch.object(agent_module, "dry_run", return_value=False), patch.object(
            agent_module, "collect_metrics", side_effect=collect
        ), patch.object(
            agent_module, "serialize_payload", side_effect=pack
        ), patch.object(
            agent_module.time, "monotonic", self.monotonic
        ), patch.object(
            agent_module.time, "time", lambda: self.wall
        ):
            with pytest.raises(SystemExit) as stopped:
                agent.run()
        assert stopped.value.code == 0
        assert len(self.starts) == ticks
        assert len(self.ends) == ticks - (self.unpackable is not None)
        return gaps(self.starts)


def gaps(starts):
    return [after - start for start, after in zip(starts, starts[1:])]


@pytest.mark.parametrize("packing", [0.0, 0.002, 0.8, 20.0])
def test_a_tick_starts_one_interval_after_the_last_one(packing):
    world = World(interval=60, collecting=3.0, packing=packing)
    assert world.run(6) == pytest.approx([60.0] * 5)
    # What the payload says of its own duration has not changed.
    assert world.running_times == pytest.approx([3.0] * 6)


def test_what_follows_the_packing_counts_in_the_interval_too():
    world = World(interval=60, collecting=3.0, packing=0.5)
    world.recording = 2.0
    assert world.run(4) == pytest.approx([60.0] * 3)


def test_a_deadline_one_bit_short_of_the_interval_ends_no_wait():
    """8191.012 + 7 is 8198.011999999999, and 8198.011999999999 - 8191.012 is
    6.9999999999990905: whatever is due every 7 seconds would wait 7 more."""
    world = World(interval=7, collecting=0.1, packing=0.003, now=8191.012)
    assert 7 <= world.run(2)[0] < 7.001


# Windows' clock moves by steps of 15.625 ms, and a wait can end on one, or
# before the time it was given.
@pytest.mark.parametrize("wakes_early", [0.0, 0.01])
@pytest.mark.parametrize("clock_step", [0.0, 1 / 64])
@pytest.mark.parametrize("packing", [0.0, 0.003, 0.7])
def test_no_tick_starts_before_its_time(packing, clock_step, wakes_early):
    world = World(7, collecting=0.1, packing=packing, clock_step=clock_step)
    world.wakes_early = wakes_early
    seen = world.run(200)
    # To the last bit: the SNMP polls, the checks and the node_exporter reads
    # compare two starts with their own interval, and one tick that comes too
    # early costs them a whole turn.
    assert min(seen) >= 7
    assert max(seen) < 7.05
    # In real time, a clock read between two steps is up to one of them late.
    real = gaps(world.real_starts)
    assert min(real) >= 7 - clock_step
    assert max(real) < 7.05


@pytest.mark.parametrize(
    "collecting, packing", [(9.0, 0.0), (4.9, 0.2), (4.0, 6.0), (4.95, 0.0)]
)
def test_a_tick_longer_than_the_interval_is_followed_by_a_short_rest(
    collecting, packing
):
    world = World(interval=5, collecting=collecting, packing=packing)
    world.run(4)
    assert world.waits[:3] == pytest.approx([0.1] * 3)


def test_a_rest_is_not_one_bit_short():
    """40317.93 + 0.1 is 40318.03, and 40318.03 - 40317.93 is
    0.09999999999854481."""
    world = World(interval=5, collecting=6.0, packing=0.0, now=40311.93)
    world.run(2)
    assert world.ends[0] == 40317.93
    assert 0.1 <= world.starts[1] - world.ends[0] < 0.101


@pytest.mark.parametrize("wakes_early", [0.0, 0.01])
@pytest.mark.parametrize("packing", [0.0, 0.8, 4.0, 30.0])
def test_two_ticks_never_overlap(packing, wakes_early):
    world = World(interval=5, collecting=2.0, packing=packing)
    world.wakes_early = wakes_early
    world.run(5)
    for end, following in zip(world.ends, world.starts[1:]):
        assert following - end >= 0.1


@pytest.mark.parametrize("jump", [86400 * 365, -86400 * 365, 3600, -3600])
def test_a_clock_set_forward_or_back_moves_no_tick(jump):
    world = World(interval=60, collecting=1.0, packing=0.5)

    def set_the_clock(number):
        if number == 2:
            world.wall += jump

    assert world.run(5, set_the_clock) == pytest.approx([60.0] * 4)


# The last one too: nothing is queued after it, and the loop still ends.
@pytest.mark.parametrize("lost", [3, 5])
def test_a_payload_that_cannot_be_packed_keeps_the_rhythm(lost):
    world = World(interval=60, collecting=1.0, packing=2.0)
    world.unpackable = lost
    # That tick's payload is lost, not its turn: run() counts both.
    assert world.run(5) == pytest.approx([60.0] * 4)
