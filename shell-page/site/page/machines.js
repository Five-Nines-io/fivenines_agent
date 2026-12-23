// The machines this browser knows: the lasting key of each, under its name. Whoever holds the
// key can prove it, so a name that comes with another key is another machine until a person
// says otherwise. A browser that keeps nothing meets every machine for the first time.
import { pointHash } from './protocol.js'

const PREFIX = 'machine:'

const all = () => {
  try {
    return Object.keys(localStorage).filter((key) => key.startsWith(PREFIX)).map((key) => ({ name: key.slice(PREFIX.length), key: localStorage.getItem(key) }))
  } catch { return [] }
}

// What two names have in common for an eye that reads fast: web-1, web1 and web-l.
const looks = (name) => name.replace(/[._-]/g, '').replaceAll('0', 'o').replace(/[1i]/g, 'l')

// { is: 'known', before } where `before` is its last name, if another; 'changed'; 'lookalike'
// of the name `like`, another machine's; or 'new'.
export const recognize = async ({ name, identity }) => {
  const key = await pointHash(identity)
  const known = all()
  const here = known.find((machine) => machine.name === name)
  if (here) return { is: here.key === key ? 'known' : 'changed' }
  // Before anything its key says: a machine known by its key may take the name of another.
  const like = known.find((machine) => machine.key !== key && looks(machine.name) === looks(name))
  if (like) return { is: 'lookalike', like: like.name }
  const before = known.find((machine) => machine.key === key)
  return before ? { is: 'known', before: before.name } : { is: 'new' }
}

// One name for a key, and one key for a name.
export const remember = async ({ name, identity }) => {
  const key = await pointHash(identity)
  try {
    for (const machine of all()) if (machine.key === key) localStorage.removeItem(PREFIX + machine.name)
    localStorage.setItem(PREFIX + name, key)
  } catch { /* nothing is kept */ }
}
