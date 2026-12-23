// Two clocks, for a limit that must not be missed: a browser may stop the first in its sleep,
// and a person may change the second. The longer time counts.
export const now = () => ({ steady: performance.now(), day: Date.now() })
export const since = (then, at = now()) => Math.max(at.steady - then.steady, at.day - then.day)

// How late what the page shows is, in seconds, told from the time each keepalive says is left:
// a session never ends later than its longest time after the request. Seconds on the steady clock.
export const lateness = (askedAt, longest) => {
  let earliest = askedAt + longest
  return (at, left) => {
    earliest = Math.min(earliest, at + left)
    return at + left - earliest
  }
}
