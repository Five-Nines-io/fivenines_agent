export default {
  lang: 'en',
  shell: 'Shell',
  separate: 'shell.fivenines.io is separate from the app, which can never use your passkey.',
  readSource: 'Read its source',
  openFivenines: 'Open Fivenines',
  terminal: 'Terminal',
  back: 'Back to Fivenines',
  tryAgain: 'Try again',
  copy: 'Copy',
  copied: 'Copied',
  key: {
    eyebrow: 'Shell key',
    create: {
      title: 'Create your key',
      lead: 'It opens shells where root adds it, and does nothing else.',
      person: 'Person',
      organization: 'Organization',
      label: 'Your name on the machines',
      account: (name) => `Your account there: ${name}. Small letters, digits and hyphens.`,
      device: 'This device',
      deviceHint: 'So that you know which key to revoke if you lose it.',
      act: 'Create the key',
      then: 'Your browser then asks for your fingerprint, your face or your PIN.'
    },
    rename: {
      title: 'Choose another name',
      lead: 'Your passkey is made and kept. Only the name has to change.',
      taken: 'Somebody else in your organization has this name.',
      invalid: 'A small letter first, then small letters, digits or hyphens. 24 characters at most.',
      why: 'It names your account on the machines, so it belongs to one person, for good. Small letters, digits and hyphens, like marc-d.',
      act: 'Use this name'
    },
    show: {
      title: 'Show your command',
      lead: 'Your passkey first: it proves that the key in the command is yours.',
      account: 'Account on the machines',
      act: 'Show my command',
      none: 'This device does not hold a key yet?',
      create: 'Create one'
    },
    command: {
      title: 'Your key is ready',
      lead: 'Now have root add it on each machine you need. Until then, it opens nothing.',
      which: 'Which machine',
      existing: 'A machine already in Fivenines',
      fresh: 'A new machine',
      run: 'Run this on the machine, as root. Once per machine.',
      addAtEnd: 'In the app, open Add instance and copy the install command. Before you run it, add this at its end:',
      whole: 'The whole command then ends like this:',
      giveSudo: (name) => `Give ${name} sudo`,
      withoutSudoNow: (name) => `Off, it is an ordinary account: it can look around, not change the system. If ${name} has sudo there today, this command takes it away.`,
      withoutSudo: 'Off, it is an ordinary account: it can look around, not change the system.',
      withSudo: 'It can then do everything root can, with every key you have on that machine.',
      warning: "With sudo, this key is worth the machine's root password",
      warningWhy: 'Whoever holds this device and its PIN is root on every machine where you run this command.',
      answer: 'What the machine shows you back',
      compare: 'The fingerprint of your key. Say yes only if it is this one:',
      compareNew: 'The fingerprint of your key. It must be this one:',
      code: ["Then the machine's own code, like ", '. Keep it: you compare it here the first time you open a shell.'],
      again: 'You can come back to this command from the app.',
      otherWay: 'Keep another way into this machine, like SSH: a shell needs Fivenines.'
    },
    expired: {
      title: 'The 10 minutes are over',
      lead: 'Start again from Fivenines, with Create my key. The passkey you just made opens nothing: you can delete it.'
    },
    unusable: {
      title: 'This passkey cannot be used',
      lead: 'It signs in a way your machines cannot check (they need ES256). Use another device or security key.'
    },
    taken: {
      title: 'This passkey is already a key',
      lead: 'Fivenines knows it already. Use it as it is, or start again with another device or security key.'
    },
    tooMany: {
      title: 'You already have 20 keys',
      lead: 'That is the most for one person. Revoke one you no longer use, then start again.'
    },
    notAllowed: {
      title: 'Your role does not open shells',
      lead: 'So this key was not saved. An admin of your organization can change your role.'
    },
    notYours: {
      title: 'This key is not yours',
      lead: 'Your passkey does not match the key that Fivenines gave this page, so there is no command to show.'
    },
    seeKeys: 'See my keys'
  },
  nothing: {
    title: 'Nothing to open here',
    lead: "A shell starts from an instance's page in Fivenines, with Open a shell."
  }
}
