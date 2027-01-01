# The shell page

The page of shell.fivenines.io, where a person opens a shell on one of their instances with
a passkey. It is a site of its own because a passkey belongs to a site: the app cannot use
it, and neither can anybody who would take the app over.

Two things are held as hostile here, whatever they say: the link that opens the page, and
what the machine at the other end prints.

## Read it, build it, compare it

```bash
npm ci --ignore-scripts
npm run build
```

`site/` is what is served, as it is written: no bundler, nothing transformed or minified.
The build copies it to `dist/`, adds the terminal library from npm, and prints the SHA-256
of every file, so that a file received from the site can be compared with this folder.

| Package | Why |
|---------|-----|
| `@xterm/xterm` | the terminal; the only code served that is not written here |
| `playwright-core` | drives the browsers of the tests; never served |
| `ws` | the WebSocket server of the tests' relay; never served |

## What it takes from a link

What follows the `#` of a link never reaches a server. It is read once, then leaves the
address bar. A browser may still write the whole link in its history file, as Chromium and
Firefox do. By then its first ticket is used, or too old after a minute; with the second, good
for a day, whoever reads that file can cut the shell and nothing more. Each value has one
shape (`site/page/link.js`), and a link with another opens nothing. From a link, the page
never takes:

- an address: every one it leads to is written in `site/page/addresses.js`;
- a sentence: a code chooses among the page's own, and an unknown code has its card too;
- the key of a command, on its word: the person's passkey signs first, and the key must be
  the one that signed. The screens that show a command repeat nothing of the link but the name
  of the account, and the id of an instance in the address of their button.

No passkey proves that name. In the browser that made the key, the page shows the name typed
there, whatever the link says. In another one it can only show the link's: whoever runs the
command reads in it the account that it opens. Once sent to the app, the name of a key stays as
it is, unless the app says that it is taken or no name: the browser never keeps another one than
the app may have.

A link may also name the instance the person comes from. It is an id or nothing, and gives one
thing: the button that goes back to that instance's page in the app. Without it, and
beside a command for a new machine, that button goes to the list of the instances.

A link may also say that the person comes from "Add instance" (`fresh`, and only `true` counts).
The card of the command then opens on a new machine; the person can choose the other one.

The command that root runs is built from a key and a name that match their grammar, or not
at all (`keyLine` in `site/page/keys.js`).

The public half of the keys made in a browser is kept there, under the site's storage, with the
name, the device, that instance and that word. This page cannot read a passkey's private half. It stays in
the device that made it or, when the passkey is synced, in each of the person's devices that have
it.

## A shell

The link brings two tickets, which only the relay can read into anything, and the public
halves of the person's passkeys. The rest is between this page and the machine, sealed for
the two of them (`docs/remote-shell-protocol.md`), and the relay carries it unread.

| File of `site/page/` | What it does |
|----------------------|--------------|
| `open-cards.js` | the cards before the terminal: who answers, for which account, the signature |
| `machines.js` | the machines this browser knows, each by its lasting key |
| `protocol.js`, `frames.js` | the messages and the sealed frames; every point is checked in one place |
| `transport.js` | what waits, what was said held, what is sent again after a drop |
| `session.js` | one shell from its link to its end, across the connections that drop |
| `terminal-screen.js` | the terminal, its bar, what is said before it closes |
| `unsigned.js` | what the card says when a passkey did not answer, there and where keys are made |
| `end-cards.js` | the card that says why a shell ended or never opened, a general one for a reason it does not know |

- **A machine is known by its key, not by its name.** The first time, the page shows the code
  that root saw on the machine. When a known name comes with another key, or a name looks
  like a known one, the page asks for that code, and never prints it.
- **The passkey signs one request**: this machine, this account, this session, these limits.
- **Nothing sent wrong is skipped.** A frame that does not open, that comes out of its turn or
  that the protocol does not name ends the shell, on both sides.
- **A passkey that did not answer is said, with a name.** The browser gives one error for a window
  closed, a passkey that is not there and a password manager that failed, so the card gives no
  reason: it shows the error's name, and the console has the browser's sentence. Neither is sent.
  A password manager may give back a passkey that the page did not ask for: the card then says that
  the machine does not take it. Each try signs a new request, written before the touch, which asks
  for the passkey itself.
- **A refusal and a close code are not signed.** They choose which card is shown, and nothing
  else: an unknown one has its card, and none of its words is repeated.
- **"Shell closed" is the machine's to say**, in its own sealed `close`. When the relay ends the
  shell, or the connection never comes back, the card says "Shell cut", and that the machine
  closes it by itself.
- **A shell did not start when the machine says so**, with the words `[fivenines] The shell cannot
  start:` in the first bytes of the output. The terminal stays then, with the reason that follows
  them, until the page is left.
- **What a person does is told apart from what the terminal answers by itself**, because only
  the first keeps an idle shell open. A printed file can be full of questions, and the terminal
  answers each. They leave together and take half of what may be on its way at most: a key finds
  room beside them. When a paste has taken it all, up to 4 KB of answers wait in their turn, for a
  minute at most. The others are left out, and the program that asked goes on without them. No
  answer that waits ends the shell. Nothing is taken from a person while the connection is down:
  typed blind, it would arrive late, on another line.
- **Every time shown comes from the machine's keepalives.** Two clocks count the limits of the
  page: one may stop while a computer sleeps, the other may be changed.
- **The page says that it holds output once the terminal has read it.** A slow screen slows the
  machine. After 60 seconds it says so in any case, when a message comes: a hidden tab may
  draw nothing, and its timers hardly run.
- **Nobody waits for ever.** The relay says that no machine came, the machine that nobody
  signed. If neither does, the page says it, after 90 seconds and 130.

## The terminal's frame

A terminal library reads whatever a machine prints. It runs in a frame (`site/terminal/`)
that is sandboxed without an origin. Code that took it over would see all that this shell shows and
all that is typed in it, passwords too, and could type there itself. It gets nothing else:

- it cannot read the page nor its storage, and never has the passkey nor the keys of the session;
- its requests go to this site alone. An address can carry what the terminal shows, and so can a
  name: no content policy governs what a browser does ahead of a request (`dns-prefetch`,
  `preconnect`), so it could make the browser look up a name elsewhere, or begin a connection to it;
- it goes nowhere: a frame that loads a second document is closed, and it cannot move the tab
  through its history;
- the page and the frame share one message port, handed over once. The page takes five
  facts from it, checks the shape of each, and listens to no other message;
- the library is given text, not bytes: it drops what is not UTF-8, which the recording keeps as
  U+FFFD, so the same bytes could hide on the screen what the recording shows;
- an order to repeat something is held to the size of the screen, as a real terminal does: the
  library would count to two thousand million. What the machine prints is read in small pieces,
  because some browsers run the frame and the page on one thread, and "End session" must
  answer whatever is printed;
- at most 16 characters without a width (accents, mostly) stay on a letter, as in the replay of
  a recording: a browser takes seconds to draw a letter that has a hundred thousand;
- the first key in the frame gives the keyboard to the library: WebKit lets a frame focus its
  content only once a person did something in it;
- a link, a title or a clipboard order printed by the machine does nothing.

The content policy refuses `<style>` elements and `style` attributes, which the library
writes. `site/terminal/policy.js` hands the same rules to the CSS object model instead, so
the policy needs no exception. It also removes WebRTC, which no content policy governs, and the tab's history.

## The headers

`site/_headers`, in the format of the host. Two rules that match one address are joined, so
a rule that replaces a header first removes it.

- The page: its own scripts, styles, fonts and images, one connection (the relay), no
  other site around it, and no text turned into code (Trusted Types).
- `/terminal`: its own scripts, styles and fonts, and nothing else: no connection, no image. Not
  Trusted Types either: what keeps code there harmless is that it has no origin. `sandbox` says
  so again, for whoever opens the frame's address by itself. Only our page may frame it.
- `/fonts/`: readable from any origin, because the frame has none.
- An unknown address answers 404 with a page of its own: a host that answers "200" would
  also answer a browser asking which other sites may use the passkeys.

## Publish it, and check what is served

`shell-page-publish.yml` sends the page to its host. A person starts it by hand, from `main`,
and names in full the commit they read. It runs every test, builds the page, prints the
SHA-256 of each file and sends `dist/`. Then another machine builds the same commit and
compares the site with it. To go back, revert on `main` and publish that.

It publishes from the environment `shell-page` of the repository, which must exist **before** the
first run: it admits the branch `main` alone, a person approves each run, and the two secrets are
there and nowhere else. GitHub makes an environment that is missing, without any rule, and the
checks written in the workflow are no barrier by themselves: a branch can change them.

The files are not all: two settings of the domain's zone, at Cloudflare, cannot be carried by them.

- **A Cache Rule for the host `shell.fivenines.io`, "Bypass cache".** Without it, the zone's Browser
  Cache TTL takes the place of our `Cache-Control`, and a browser keeps an old script for 4 hours
  after a publication.
- **Speed Brain off.** It adds a header, `speculation-rules`, which the check below refuses. It is
  one switch for the whole zone, with none for a single host.

Anybody can make the same comparison, at any time, from the commit that is served:

```bash
npm ci --ignore-scripts --omit=dev
npm run build
npm run check                                 # https://shell.fivenines.io
npm run check -- https://another.example
```

It asks for every file and compares it byte for byte, then for every address and compares
all its headers. A header that this folder does not know is a fault, unless it is one of the
host's own that changes nothing for the page (`publish/check.mjs` lists them). It also asks for
an address with no page, and for the one where a browser asks which other sites may use
the passkeys: both must answer 404.

It cannot know what else a site serves. The host may keep a file for a week after a
publication without it. To see that one is gone, name it:
`npm run check -- https://shell.fivenines.io /page/old.js`.

`publish/` has its own packages, so that nothing the publication needs can reach the page.
Its `overrides` asks for `ws` 8.23.4, where wrangler brings an older one: take it out
once wrangler brings 8.23.4 or later.

## Tests

```bash
npm run browsers -- chromium firefox webkit   # into .browsers/
npm test
SHELL_PAGE_BROWSERS=chromium npm test         # one engine
```

`test/host.mjs` answers as the host does (`test/answers.mjs`), with these exact headers, for
the name shell.fivenines.io: the browser reaches it through a proxy that refuses, and writes down,
every other name. `test/frame.test.mjs` is the proof of the frame: the terminal works and
the policy refuses nothing, then a hostile stream, then hostile code inside the frame. Each
way to the network is first seen to work from a page without a policy (WebRTC in Chromium
alone: the other engines send nothing to a local address, even there).

`sh publish/local.sh`, after `npm ci --ignore-scripts` in `publish/`, serves `dist/` with the
host's own server on this machine and runs the check above on it. It is the proof that
`test/answers.mjs` answers as the host does: two rules joined, and a real 404.

`test/keys.test.mjs` makes keys with a passkey in software (`test/passkey.mjs`), and once
with Chromium's own virtual authenticator. The app is a stand-in that answers as each test says.

`test/machine.mjs` is a machine behind its relay, written from the protocol's document on
Node's own cryptography: it shares no code with the page. `test/protocol.test.mjs` holds the
page to the protocol's vectors, in Node and in each browser; the machine's side answers to
the same file;
`test/open.test.mjs`, `test/shell.test.mjs` and `test/ends.test.mjs` are a shell in each engine.

`test/hidden.test.mjs` starts Chromium by itself, because a browser driven by a test never
hides a tab. It leaves a loud command in a hidden tab for 80 seconds, with the slowest timers
a browser has. Measured with Chromium 161: at most 1 second between two acknowledgements,
and 1 second for a whole window of 256 KB. The machine gives up after 180.

Every file is ASCII but the French and German sentences, which hold the characters of their
language and no other (`test/strings.test.mjs`).
