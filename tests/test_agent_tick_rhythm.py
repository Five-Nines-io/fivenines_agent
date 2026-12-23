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

    def __init__(self, interval, collecting, packing, clock_step=0.0):
        self.interval = interval
        self.collecting = collecting
        self.packing = packing
        self.clock_step = clock_step
        self.unpackable = None
        self.now = 5000.0
        self.wall = 1_800_000_000.0
        self.starts = []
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
        self.now += timeout
        return self.stopped

    def run(self, ticks, on_tick=lambda number: None):
        agent = make_agent()
        agent.config = {"enabled": True, "interval": self.interval}
        agent.synchronizer.get_config.return_value = agent.config

        def collect(*_args, **_kwargs):
            on_tick(len(self.starts))
            self.now += self.collecting

        def pack(data):
            self.running_times.append(data["running_time"])
            self.now += self.packing
            if len(self.running_times) == self.unpackable:
                raise ValueError("cannot be written as JSON")
            return b"packed"

        def put(payload):
            if isinstance(payload, QueuedPayload):
                self.starts.append(payload.waiting_since)
                self.ends.append(self.now)
                self.stopped = len(self.starts) == ticks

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
        return [after - start for start, after in zip(self.starts, self.starts[1:])]


@pytest.mark.parametrize("packing", [0.0, 0.002, 0.8, 20.0])
def test_a_tick_starts_one_interval_after_the_last_one(packing):
    world = World(interval=60, collecting=3.0, packing=packing)
    assert world.run(6) == pytest.approx([60.0] * 5)
    # What the payload says of its own duration has not changed.
    assert world.running_times == pytest.approx([3.0] * 6)


# Windows' clock moves by steps of 15.625 ms, and a wait can end on one.
@pytest.mark.parametrize("clock_step", [0.0, 1 / 64])
@pytest.mark.parametrize("packing", [0.0, 0.003, 0.7])
def test_no_tick_starts_before_its_time(packing, clock_step):
    world = World(7, collecting=0.1, packing=packing, clock_step=clock_step)
    gaps = world.run(200)
    # To the last bit: the SNMP polls, the checks and the node_exporter reads
    # compare two starts with their own interval, and one tick that comes too
    # early costs them a whole turn.
    assert min(gaps) >= 7
    assert max(gaps) < 7.05


@pytest.mark.parametrize(
    "collecting, packing", [(9.0, 0.0), (4.9, 0.2), (4.0, 6.0), (4.95, 0.0)]
)
def test_a_tick_longer_than_the_interval_is_followed_by_a_short_rest(
    collecting, packing
):
    world = World(interval=5, collecting=collecting, packing=packing)
    world.run(4)
    assert world.waits[:3] == pytest.approx([0.1] * 3)


@pytest.mark.parametrize("packing", [0.0, 0.8, 4.0, 30.0])
def test_two_ticks_never_overlap(packing):
    world = World(interval=5, collecting=2.0, packing=packing)
    world.run(5)
    for end, following in zip(world.ends, world.starts[1:]):
        assert following >= end + 0.1 - 1e-9


@pytest.mark.parametrize("jump", [86400 * 365, -86400 * 365, 3600, -3600])
def test_a_clock_set_forward_or_back_moves_no_tick(jump):
    world = World(interval=60, collecting=1.0, packing=0.5)

    def set_the_clock(number):
        if number == 2:
            world.wall += jump

    assert world.run(5, set_the_clock) == pytest.approx([60.0] * 4)


def test_a_payload_that_cannot_be_packed_keeps_the_rhythm():
    world = World(interval=60, collecting=1.0, packing=2.0)
    world.unpackable = 2
    # The second tick is lost, and the third starts when it should.
    assert world.run(3) == pytest.approx([120.0, 60.0])
