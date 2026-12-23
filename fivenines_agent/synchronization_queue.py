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
            settled()

    def weight(self):
        """The bytes of the payloads that wait, as they are held. Added up
        each time, never kept as a count: at most maxsize of them, and a count
        that drifted would stay wrong for good."""
        with self.mutex:
            return sum(len(getattr(data, "body", b"")) for data in self.queue)

    def clear(self):
        with self.mutex:
            self.queue.clear()
            self.unfinished_tasks = 0
            self.not_full.notify()
            self.all_tasks_done.notify_all()
