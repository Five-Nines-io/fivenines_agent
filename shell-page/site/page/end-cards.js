// The card that takes the terminal's place, or the one that says why there is none: what
// happened, whose side it is on, what to do.
import { banner, linkButton, showCard } from './card.js'
import { HOME, INSTANCES, SUPPORT, help, instance, recording } from './addresses.js'
import { command } from './command.js'

const TURN_ON = 'sudo /opt/fivenines/fivenines_agent shell on'
const LOOK_AT_AGENT = 'sudo systemctl status fivenines-agent'

// Each reason: the family it belongs to when the machine itself says so, its sentences, its
// buttons (the first in color), and a command. `update`: what installs packages gets 10
// minutes, the machine says so for these.
const CARDS = {
  exit: ['closed', 'exit', ['instance', 'replay'], { update: true }],
  closed: ['closed', 'closedByPerson', ['instance', 'replay'], { update: true }],
  time_limit: ['closed', 'timeLimit', ['instance', 'replay'], { update: true }],
  idle: ['closed', 'idle', ['instance', 'replay'], { update: true }],
  page_silent: ['cut', 'lost', ['instance', 'replay'], { update: true }],
  recording_full: ['closed', 'recordingFull', ['instance', 'replay'], { update: true }],
  recording_not_stored: ['closed', 'notRecorded', ['instance', 'support'], { update: true }],
  error: ['cut', 'broken', ['instance', 'support'], { update: true }],
  shell_off: ['closed', 'shellOff', ['instance'], { run: TURN_ON }],
  key_removed: ['closed', 'keyRemoved', ['command', 'instance']],
  machine_stopping: ['closed', 'machineStopping', ['instance', 'replay']],

  ended_by_admin: ['closed', 'admin', ['instance', 'replay']],
  ended_in_app: ['closed', 'ended', ['instance', 'replay'], { update: true }],
  ended: ['closed', 'ended', ['instance', 'replay']],
  right_lost: ['closed', 'access', ['home']],
  member_removed: ['closed', 'access', ['home']],
  key_revoked: ['closed', 'keyRevoked', ['home']],
  signed_out: ['closed', 'signedOut', ['signIn']],
  plan: ['closed', 'plan', ['instance'], { update: true }],
  host_deleted: ['closed', 'deleted', ['instances', 'replay'], { update: true }],
  stopped: ['closed', 'stopped', ['instance', 'replay']],
  server_unreachable: ['closed', 'serverProblem', ['instance'], { update: true }],
  replaced: ['closed', 'replaced', ['instance']],

  key_unknown: ['notOpened', 'keyUnknown', ['command', 'instance']],
  machine_silent: ['notOpened', 'noAnswer', ['home'], { run: LOOK_AT_AGENT }],
  relay_down: ['notOpened', 'ourSide', ['home']],
  not_signed: ['notOpened', 'notSigned', ['instance']],
  dropped_early: ['notOpened', 'droppedEarly', ['home']],
  busy: ['notOpened', 'busy', ['home']],
  cleaning: ['notOpened', 'cleaning', ['again']],
  not_cleaned: ['notOpened', 'notCleaned', ['help', 'instance']],
  machine_limit: ['notOpened', 'busy', ['home']],
  organization_limit: ['notOpened', 'organizationLimit', ['home']],
  relay_limit: ['notOpened', 'noRoom', ['home']],
  request_changed: ['notOpened', 'requestChanged', ['support', 'instance'], { danger: true }],
  refused: ['notOpened', 'refused', ['support', 'instance']],
  no_recording: ['notOpened', 'noRecording', ['home', 'support']],
  off: ['notOpened', 'off', ['home'], { run: TURN_ON }],
  machine_changed: ['notOpened', 'copied', ['home'], { run: TURN_ON }],
  wrong_key: ['notOpened', 'wrongKey', ['instance']],

  used: ['shell', 'used', ['home']],
  reloaded: ['shell', 'reloaded', ['home']],
  no_passkeys: ['shell', 'noPasskeys', ['home']]
}

const BUTTONS = {
  // Before the machine gave its name, its page is only the way back.
  instance: (t, { name, machine }) => [name ? t.over.backTo(name) : t.back, instance(machine)],
  again: (t, { machine }) => [t.tryAgain, instance(machine)],
  help: (t) => [t.over.help, help(t.lang)],
  command: (t, { machine }) => [t.over.command, instance(machine)],
  replay: (t, { session }) => [t.over.replay, recording(session)],
  instances: (t) => [t.over.backToInstances, INSTANCES],
  support: (t) => [t.over.support, SUPPORT],
  signIn: (t) => [t.over.signIn, HOME],
  home: (t) => [t.back, HOME]
}

// These two say in their own words that the machine closes it by itself.
const SAY_IT = ['lost', 'replaced']

// What an end that the machine did not say is, before the shell was open.
const NEVER_OPEN = ['ended', 'ended_in_app', 'replaced']

// `facts`: { name, session, machine, opened, isClosed, most, idle, minutes, at }, those that are known.
export const showEnd = (t, why, facts = {}) => {
  const { opened, isClosed } = facts
  const [kind, words, buttons, { run, danger, update } = {}] = CARDS[!opened && NEVER_OPEN.includes(why) ? 'dropped_early' : why]
  // "Closed" is the machine's to say. Without its sealed close, an open shell is only cut, and
  // one that was not open yet never was.
  const cut = Boolean(opened && !isClosed && kind !== 'shell')
  const family = isClosed || kind === 'shell' ? kind : cut ? 'cut' : 'notOpened'
  const [title, said] = t.over[cut && words === 'ended' ? 'cutOff' : words](facts)
  const sentence = cut && !SAY_IT.includes(words) ? `${said} ${t.over.machineCloses(facts.name)}` : said
  const lead = update && opened ? `${sentence} ${t.over.update}` : sentence
  showCard(t, {
    eyebrow: family === 'shell' ? t.shell : t.over[family],
    title,
    lead: danger ? null : lead,
    body: [
      danger && banner('danger', 'warning', lead),
      run && command(t, run),
      // A shell that never opened has nothing to see again.
      ...buttons.filter((button) => button !== 'replay' || opened).map((button, at) => linkButton(...BUTTONS[button](t, facts), { primary: at === 0 }))
    ]
  })
}
