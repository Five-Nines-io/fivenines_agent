from queue import Queue
from fivenines_agent.debug import log

class SynchronizationQueue(Queue):
    def __init__(self, maxsize=100):
        Queue.__init__(self, maxsize)

    def put(self, data):
        dropped = None
        with self.mutex:
            # Before the insert, so the backlog holds at most maxsize
            # payloads (#238: `>` let it settle at maxsize + 1).
            if 0 < self.maxsize <= self._qsize():
                log(f'Queue size too big: {self._qsize()}. Dropping oldest data')
                dropped = super()._get()
                self.unfinished_tasks -= 1

            super()._put(data)
            self.unfinished_tasks += 1
            self.not_empty.notify()
        # A payload that wants to know it will never be sent
        # (synchronizer.QueuedPayload).
        settled = getattr(dropped, "settled", None)
        if settled is not None:
            settled(None)

    def weight(self):
        """The bytes of the payloads that wait, as they are held. Added up
        each time, never kept as a count: at most maxsize of them, and a count
        that drifted would stay wrong for good."""
        with self.mutex:
            return sum(len(getattr(data, "body", b"")) for data in self.queue)

    def keep_newest(self):
        """For the shutdown: drop the backlog, keep the newest payload: the last
        round's. A config request that waits, behind it too, is of no use any
        more and goes. No `settled` is called for what goes: nothing follows
        it."""
        with self.mutex:
            newest = None
            while self.queue:
                data = self.queue.popleft()
                self.unfinished_tasks -= 1
                if hasattr(data, "body"):
                    newest = data
            if newest is not None:
                self.queue.append(newest)
                self.unfinished_tasks += 1
