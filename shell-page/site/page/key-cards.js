import { h } from './dom.js'
import { facts, field, form, linkButton, showCard, submitButton } from './card.js'
import { HOME, KEYS, keyCreated } from './addresses.js'
import { cannotServe, createKey, holdsKey, keepKey, keptKey, nameOf } from './keys.js'
import { isLabel } from './link.js'
import { showCommand } from './command-card.js'
import { errorName, unsignedPlace } from './unsigned.js'

const LABEL_MOST = 24
const DEVICE_MOST = 60 // the app's
const LEAVE_WITHIN = 10_000 // milliseconds

const card = (t, { title, lead }, rest) => showCard(t, { eyebrow: t.key.eyebrow, title, lead, ...rest })
const end = (t, words, label, href) => card(t, words, { body: [linkButton(label, href, { primary: true })] })

// To the app. The button that did it rests while the tab leaves, then works again: a person
// can stop a page that is slow to come.
const leave = (address) => {
  location.replace(address)
  return new Promise((next) => setTimeout(next, LEAVE_WITHIN))
}

const expired = (t) => end(t, t.key.expired, t.back, HOME)
const unusable = (t, href, act, error) => {
  const button = linkButton(t.tryAgain, href, { primary: true })
  if (act) button.addEventListener('click', (event) => { event.preventDefault(); act() })
  card(t, t.key.unusable, { body: [button, error && h('p', { class: 'note centered' }, errorName(error))] })
}

// Once sent with a key, a name stays: the app may have kept it, however late its answer. It is
// asked again only when the app says that it is taken, or no name.
const send = (label, address) => {
  label.input.readOnly = true
  return leave(address)
}

const account = (t, label) => t.key.create.account(`shell-${isLabel(label) ? label : '...'}`)

// #new=: the passkey is made here, its public half goes to the app, which sends the tab back.
const create = (t, link, signal) => {
  const { state, email, organization, machine, fresh } = link
  const words = t.key.create
  const label = field({ name: 'label', label: words.label, value: link.label, most: LABEL_MOST, hint: account(t, link.label), plain: true })
  const device = field({ name: 'device', label: words.device, value: link.device, most: DEVICE_MOST, hint: words.deviceHint })
  label.input.addEventListener('input', () => label.hint(account(t, label.input.value)))
  const unsigned = unsignedPlace(t)
  let made // once: a second try sends the same passkey

  card(t, words, {
    body: form(async () => {
      const typed = { label: label.input.value.trim(), device: device.input.value.trim() }
      if (!isLabel(typed.label)) { label.fault(t.key.rename.invalid); return label.input.focus() }
      unsigned.clear()
      try {
        made ??= await createKey({ device: typed.device, email }, signal)
      } catch (error) {
        if (signal.aborted) return
        return cannotServe(error) ? unusable(t, KEYS, () => create(t, { ...link, ...typed }, signal), error) : unsigned.say(error, words.notMade)
      }
      if (signal.aborted) return
      keepKey({ ...made, ...typed, machine, fresh })
      return send(label, keyCreated({ state, ...made, ...typed }))
    },
    unsigned.element,
    facts([[words.person, email], [words.organization, organization]]),
    label.element,
    device.element,
    submitButton(words.act, { iconName: 'key' }),
    h('p', { class: 'note centered' }, words.then))
  })
}

// #refused= with a name to correct: the passkey exists, only its name is asked again.
const rename = (t, { code, credential, state }) => {
  const words = t.key.rename
  const why = code === 'label_taken' ? words.taken : words.invalid
  const kept = keptKey(credential)
  // Without the passkey, or the state to answer with, there is nothing to correct.
  if (!kept || !state) {
    return card(t, { title: words.title, lead: why }, {
      body: [h('p', { class: 'note' }, t.key.expired.lead), linkButton(t.back, HOME, { primary: true })]
    })
  }
  const label = field({ name: 'label', label: t.key.create.label, value: kept.label, most: LABEL_MOST, plain: true })
  label.fault(why)
  label.input.addEventListener('input', () => label.hint(account(t, label.input.value)))
  card(t, words, {
    body: form(() => {
      const next = { ...kept, label: label.input.value.trim() }
      if (!isLabel(next.label)) { label.fault(words.invalid); return label.input.focus() }
      keepKey(next)
      return send(label, keyCreated({ state, ...next }))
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
// It proves the key and not the name, which is an account on each machine: this browser's own
// record of that key goes before the link's name. The way back and the kind of machine are the
// link's alone: those kept with the key are the ones of the day it was made.
const show = (t, link, signal) => {
  const words = t.key.show
  const kept = keptKey(link.credential)
  const ours = kept?.key === link.key ? kept : link
  const unsigned = unsignedPlace(t)
  card(t, words, {
    body: form(async () => {
      let theirs
      unsigned.clear()
      try {
        theirs = await holdsKey(link, signal)
      } catch (error) {
        if (signal.aborted) return
        return cannotServe(error) ? unusable(t, KEYS, null, error) : unsigned.say(error, nameOf(error) === 'KeyNotAsked' ? words.notThisKey(ours.device) : words.notSigned)
      }
      if (signal.aborted) return
      if (theirs) showCommand(t, { ...ours, machine: link.machine, fresh: link.fresh })
      else end(t, t.key.notYours, t.key.seeKeys, KEYS)
    }, unsigned.element, facts([[words.account, `shell-${ours.label}`]]), submitButton(words.act, { iconName: 'key' })),
    foot: [[words.none, ' ', h('a', { href: KEYS }, words.create)]]
  })
}

export const keyCards = { new: create, refused, saved, show }
