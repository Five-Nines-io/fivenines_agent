import { h } from './dom.js'
import { facts, field, form, linkButton, showCard, submitButton } from './card.js'
import { HOME, KEYS, keyCreated } from './addresses.js'
import { createKey, holdsKey, isClosed, keepKey, keptKey } from './keys.js'
import { isLabel } from './link.js'
import { showCommand } from './command-card.js'

const LABEL_MOST = 24
const DEVICE_MOST = 60 // the app's

const card = (t, { title, lead }, rest) => showCard(t, { eyebrow: t.key.eyebrow, title, lead, ...rest })
const end = (t, words, label, href) => card(t, words, { body: [linkButton(label, href, { primary: true })] })

// To the app, for good: until the tab is there, no button works a second time.
const leave = (address) => { location.replace(address); return new Promise(() => {}) }

const expired = (t) => end(t, t.key.expired, t.back, HOME)
const unusable = (t, href, act) => {
  const button = linkButton(t.tryAgain, href, { primary: true })
  if (act) button.addEventListener('click', (event) => { event.preventDefault(); act() })
  card(t, t.key.unusable, { body: [button] })
}

// #new=: the passkey is made here, its public half goes to the app, which sends the tab back.
const create = (t, link) => {
  const { state, email, organization } = link
  const words = t.key.create
  const account = (label) => words.account(`shell-${isLabel(label) ? label : '...'}`)
  const label = field({ name: 'label', label: words.label, value: link.label, most: LABEL_MOST, hint: account(link.label), plain: true })
  const device = field({ name: 'device', label: words.device, value: link.device, most: DEVICE_MOST, hint: words.deviceHint })
  label.input.addEventListener('input', () => label.hint(account(label.input.value)))

  card(t, words, {
    body: form(async () => {
      const typed = { label: label.input.value.trim(), device: device.input.value.trim() }
      if (!isLabel(typed.label)) { label.fault(t.key.rename.invalid); return label.input.focus() }
      let made
      try {
        made = await createKey(email)
      } catch (error) {
        return isClosed(error) ? undefined : unusable(t, KEYS, () => create(t, { ...link, ...typed }))
      }
      keepKey({ ...made, ...typed })
      return leave(keyCreated({ state, ...made, ...typed }))
    },
    facts([[words.person, email], [words.organization, organization]]),
    label.element,
    device.element,
    submitButton(words.act, { iconName: 'key' }),
    h('p', { class: 'note centered' }, words.then))
  })
}

// #refused= with a name to correct: the passkey exists, only its name is asked again.
const rename = (t, { code, credential, state }) => {
  const kept = keptKey(credential)
  if (!kept || !state) return expired(t)
  const words = t.key.rename
  const label = field({ name: 'label', label: t.key.create.label, value: kept.label, most: LABEL_MOST, plain: true })
  label.fault(code === 'label_taken' ? words.taken : words.invalid)
  card(t, words, {
    body: form(() => {
      const next = { ...kept, label: label.input.value.trim() }
      if (!isLabel(next.label)) { label.fault(words.invalid); return label.input.focus() }
      keepKey(next)
      return leave(keyCreated({ state, ...next }))
    }, label.element, h('p', { class: 'note' }, words.why), submitButton(words.act))
  })
  label.input.focus()
}

const refused = (t, link) => {
  const back = (words) => () => end(t, words, t.back, HOME)
  const answers = {
    label_taken: () => rename(t, link),
    label_invalid: () => rename(t, link),
    key_invalid: () => unusable(t, KEYS),
    key_taken: back(t.key.taken),
    too_many_keys: () => end(t, t.key.tooMany, t.key.seeKeys, KEYS),
    not_allowed: back(t.key.notAllowed)
  }
  return Object.hasOwn(answers, link.code) ? answers[link.code]() : expired(t)
}

// #saved=: the command of the key this browser made, and of no other.
const saved = (t, { credential }) => {
  const kept = keptKey(credential)
  if (kept) return showCommand(t, kept)
  end(t, t.key.show, t.key.show.act, KEYS)
}

// #show=: the key comes from our server, so the passkey first proves that it is the person's.
const show = (t, link) => {
  const words = t.key.show
  card(t, words, {
    body: form(async () => {
      let theirs
      try {
        theirs = await holdsKey(link)
      } catch (error) {
        return isClosed(error) ? undefined : unusable(t, KEYS)
      }
      if (theirs) showCommand(t, link)
      else end(t, t.key.notYours, t.key.seeKeys, KEYS)
    }, facts([[words.account, `shell-${link.label}`]]), submitButton(words.act, { iconName: 'key' })),
    foot: [[words.none, ' ', h('a', { href: KEYS }, words.create)]]
  })
}

export const keyCards = { new: create, refused, saved, show }
