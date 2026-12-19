from queue import Queue
from fivenines_agent.debug import log

class SynchronizationQueue(Queue):
    def __init__(self, maxsize=100):
        Queue.__init__(self, maxsize)

    def put(self, data):
        with self.mutex:
            # Before the insert, so the backlog holds at most maxsize
            # payloads (#238: `>` let it settle at maxsize + 1).
            if 0 < self.maxsize <= self._qsize():
                log(f'Queue size too big: {self._qsize()}. Dropping oldest data')
                super()._get()
                self.unfinished_tasks -= 1

            super()._put(data)
            self.unfinished_tasks += 1
            self.not_empty.notify()

    def clear(self):
        with self.mutex:
            self.queue.clear()
            self.unfinished_tasks = 0
            self.not_full.notify()
            self.all_tasks_done.notify_all()
