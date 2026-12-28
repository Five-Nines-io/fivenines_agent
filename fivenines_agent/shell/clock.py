"""How long the machine goes on without news of the page: section 7."""

from collections import deque

from fivenines_agent.shell.forms import Fault

SILENCE = 180.0


class Clock:
    """Counts from the moment the machine SENT the newest keepalive that was
    answered. Before any answer, from the first one."""

    def __init__(self) -> None:
        self._sent: deque[tuple[int, float]] = deque()  # the number, when
        self._since: float | None = None

    @property
    def ends_at(self) -> float:
        return float("inf") if self._since is None else self._since + SILENCE

    def keepalive(self, now: float, left: int) -> None:
        # When two carry the same number, the older one counts.
        if not self._sent or left < self._sent[-1][0]:
            self._sent.append((left, now))
        if self._since is None:
            self._since = now

    def alive(self, left: int) -> None:
        while self._sent and self._sent[0][0] > left:
            self._sent.popleft()
        if not self._sent or self._sent[0][0] != left:
            raise Fault("an answer to a keepalive never sent, or an older one")
        self._since = self._sent[0][1]
