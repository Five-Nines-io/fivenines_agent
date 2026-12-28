// 101 seconds are "1:41", an hour and one minute "1:01:00".
export const countdown = (seconds) => {
  const left = Math.max(0, Math.ceil(seconds))
  const [hours, minutes, rest] = [Math.floor(left / 3600), Math.floor(left / 60) % 60, left % 60]
  const two = (number) => String(number).padStart(2, '0')
  return hours > 0 ? `${hours}:${two(minutes)}:${two(rest)}` : `${minutes}:${two(rest)}`
}

// The time of day where the person is: "14:26", or "14:03:09".
export const clockTime = (t, date = new Date(), { seconds = false } = {}) =>
  date.toLocaleTimeString(t.lang, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23', ...(seconds && { second: '2-digit' }) })
