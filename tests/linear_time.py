"""Checks that what a reading costs follows the length it reads."""

import math
import time

# The least time measured, well over what a busy machine adds to one measure.
# Windows counts a process's time in steps of about 16 ms.
_LEAST = 0.25
# Seconds of this process's own time, wide: only a reading that would hardly
# end goes past it.
CEILING = 120
# What the tests hold growth() under: twice what a linear reading shows, half of
# what a quadratic one does.
LIMIT = 8
# A pair of measures at or under this ends growth() at once: a quadratic reading
# shows some 16, so one such pair is enough to tell that the cost is linear.
_LINEAR = 6


def _cost(read, text, times):
    begun = time.process_time()
    for _ in range(times):
        read(text)
    return time.process_time() - begun


def growth(read, short, long):
    """How many times what `read(short)` costs `read(long)` costs, `long` being
    four times as long: some 4 when the cost follows the length, 16 when it
    follows its square. The first pair of measures that reads as linear, else
    the best of three pairs, in this process's own time: a limit in seconds
    would measure the machine. `short` is read four times as often, so that both
    measures last as long: a machine whose speed changes meanwhile weighs on
    both alike.

    The tests that hold it under LIMIT catch a cost that grows faster than its
    input; they do not guard a constant overhead."""
    times, once = 1, _cost(read, long, 1)
    spent = once
    while once < _LEAST:
        times = math.ceil(times * (min(10, 1.2 * _LEAST / once) if once else 10))
        once = _cost(read, long, times)
        spent += once
    costs = []
    for _ in range(3):
        if costs:  # the first pair takes the measure that set `times`
            once = _cost(read, long, times)
            spent += once
        costs.append((_cost(read, short, 4 * times), once))
        spent += costs[-1][0]
        assert spent < CEILING
        if 4 * once <= _LINEAR * costs[-1][0]:
            return 4 * once / costs[-1][0]
    best_short, best_long = map(min, zip(*costs))
    return 4 * best_long / best_short
