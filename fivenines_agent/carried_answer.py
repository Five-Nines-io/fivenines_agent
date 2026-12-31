"""An answer a person waits for, kept until a payload that carried it was taken."""

# How many payloads may be sent with one answer and not be taken, should it be the
# reason: the rest of each is lost with it.
MAX_SENDS = 3


class CarriedAnswer:
    def __init__(self, block):
        # None once there is nothing left to send.
        self.block = block
        self._sends = 0
        # A payload that carries it is queued or being sent.
        self._carried = False
        # The last one was not taken: it leaves again once another config came
        # than the first one seen after that, which can be the answer to an
        # earlier payload.
        self._lost = False
        self._config = None

    def ready(self):
        return not self._carried and not self._lost

    def carry(self):
        self._carried = True
        return self._settled

    def _settled(self, taken):
        """On the synchronizer's thread, or on the loop's when the full queue
        dropped it: `taken` is None then, and it was not sent."""
        if taken is not None:
            self._sends += 1
        if taken or self._sends == MAX_SENDS:
            self.block = None
        self._config = None
        self._lost = True
        self._carried = False

    def seen(self, config):
        """Each config that comes is another object."""
        if self._lost:
            if self._config is None:
                self._config = config
            elif config is not self._config:
                self._lost = False
                self._config = None
