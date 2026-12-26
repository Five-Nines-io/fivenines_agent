"""Tests for SynchronizationQueue, the bounded buffer between the collection
loop and the Synchronizer thread.

put() never blocks: past the bound it drops the OLDEST payload so an API
outage cannot grow the agent's memory, and clear() empties the backlog at
shutdown without leaving join() waiting on tasks nobody will finish.
"""

import threading
import time
from unittest.mock import patch

from fivenines_agent.synchronization_queue import SynchronizationQueue
from fivenines_agent.synchronizer import QueuedPayload


def _drain(queue):
    items = []
    while not queue.empty():
        items.append(queue.get_nowait())
    return items


def test_put_below_the_bound_keeps_every_payload_in_order():
    queue = SynchronizationQueue(maxsize=3)
    with patch("fivenines_agent.synchronization_queue.log") as mock_log:
        for i in range(3):
            queue.put(i)
    mock_log.assert_not_called()
    assert queue.unfinished_tasks == 3
    assert _drain(queue) == [0, 1, 2]


def test_put_past_the_bound_drops_the_oldest_payload():
    queue = SynchronizationQueue(maxsize=2)
    with patch("fivenines_agent.synchronization_queue.log") as mock_log:
        for i in range(6):
            queue.put(i)

    # The bound is the constructor's: the backlog holds maxsize entries, the
    # newest ones, oldest first. Before #238 the check dropped only once the
    # queue held MORE than maxsize, so it settled at maxsize + 1 ([3, 4, 5]).
    assert queue.qsize() == 2
    assert queue.full()
    # Every drop also retires the dropped payload's task, so join() still
    # waits only for what is actually queued.
    assert queue.unfinished_tasks == 2
    assert _drain(queue) == [4, 5]
    assert mock_log.call_count == 4
    assert mock_log.call_args.args == ("Queue size too big: 2. Dropping oldest data",)


def test_a_zero_maxsize_queue_is_unbounded_like_queue_queue():
    """maxsize <= 0 is Queue's "no bound" (full() never true): put() must not
    drop from it, nor pop an empty deque on its first payload."""
    queue = SynchronizationQueue(maxsize=0)
    with patch("fivenines_agent.synchronization_queue.log") as mock_log:
        for i in range(3):
            queue.put(i)
    mock_log.assert_not_called()
    assert _drain(queue) == [0, 1, 2]


def test_put_wakes_a_consumer_already_blocked_in_get():
    """The Synchronizer sits in get() on an empty queue: put() must notify
    it. Without the notify the consumer only rechecks when its own timeout
    ends, so it is parked first and must be back well before that."""
    queue = SynchronizationQueue()
    got = []
    consumer = threading.Thread(
        target=lambda: got.append(queue.get(timeout=30)), daemon=True
    )
    consumer.start()
    deadline = time.monotonic() + 5
    while not queue.not_empty._waiters and time.monotonic() < deadline:
        time.sleep(0.001)
    assert queue.not_empty._waiters, "the consumer never blocked in get()"

    queue.put(b"payload")
    consumer.join(timeout=5)

    assert got == [b"payload"]


def test_the_shutdown_keeps_the_newest_payload_alone():
    old, last = QueuedPayload(b"old", 0.0), QueuedPayload(b"last", 0.0)
    queue = SynchronizationQueue(maxsize=10)
    for data in (old, old, {"get_config": True}, last):
        queue.put(data)
    # The sender is in the middle of the first.
    assert queue.get_nowait() is old
    queue.keep_newest()
    queue.put(None)
    # Its task_done() must not raise: that would end the sender's thread.
    queue.task_done()
    assert _drain(queue) == [last, None]
    assert queue.unfinished_tasks == 2


def test_the_shutdown_keeps_no_config_request():
    queue = SynchronizationQueue(maxsize=10)
    queue.keep_newest()
    queue.put({"get_config": True})
    queue.put({"get_config": True})
    queue.keep_newest()
    assert queue.empty() and queue.unfinished_tasks == 0


def test_the_shutdown_keeps_the_last_payload_behind_which_the_host_was_switched_off():
    last = QueuedPayload(b"last", 0.0)
    queue = SynchronizationQueue(maxsize=10)
    for data in (QueuedPayload(b"old", 0.0), last, {"get_config": True}):
        queue.put(data)
    queue.keep_newest()
    assert _drain(queue) == [last]
    assert queue.unfinished_tasks == 1


def test_the_weight_is_what_waits_on_every_way_in_and_out():
    queue = SynchronizationQueue(maxsize=3)

    def held():
        return sum(len(one.body) for one in queue.queue if hasattr(one, "body"))

    assert queue.weight() == 0
    for size in (10, 20, 30):
        queue.put(QueuedPayload(b"x" * size, 0.0))
    assert queue.weight() == held() == 60
    # The oldest one makes room.
    queue.put(QueuedPayload(b"x" * 40, 0.0))
    assert queue.weight() == held() == 90
    # Taken to be sent. One whose send failed does not come back.
    queue.get()
    assert queue.weight() == held() == 70
    # What is no tick (a config fetch, the word that ends the thread).
    queue.put({"get_config": True})
    queue.get()
    queue.put(None)
    assert queue.weight() == held() == 40
    queue.keep_newest()
    assert queue.weight() == held() == 40
    queue.get_nowait()
    assert queue.empty() and queue.weight() == 0
