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

## What it takes from a link

What follows the `#` of a link never reaches a server. It is read once, then leaves the
address bar. Each value has one shape (`site/page/link.js`), and a link with another opens
nothing. From a link, the page never takes:

- an address: every one it leads to is written in `site/page/addresses.js`;
- a sentence: a code chooses among the page's own, and an unknown code has its card too;
- the key of a command, on its word: the person's passkey signs first, and the key must be
  the one that signed. The screens that show a command repeat nothing else of the link.

The command that root runs is built from a key and a name that match their grammar, or not
at all (`keyLine` in `site/page/keys.js`).

The public half of the keys made in a browser is kept there, under the site's storage. A
passkey's private half never leaves the device that holds it: this page cannot read it.

## The terminal's frame

A terminal library reads whatever a machine prints. It runs in a frame (`site/terminal/`)
that is sandboxed without an origin, so that a fault in it gives nothing else:

- it cannot read the page, its storage or its keys, nor use its passkey;
- it can load nothing from elsewhere and send no request, and it goes nowhere: a frame that
  loads a second document is closed, and it cannot move the tab through its history;
- the page and the frame share one message port, handed over once. The page takes three
  facts from it, checks the shape of each, and listens to no other message;
- a link, a title or a clipboard order printed by the machine does nothing.

The content policy refuses `<style>` elements and `style` attributes, which the library
writes. `site/terminal/policy.js` hands the same rules to the CSS object model instead, so
the policy needs no exception. It also removes WebRTC, which no content policy governs, and the tab's history.

## The headers

`site/_headers`, in the format of the host. Two rules that match one address are joined, so
a rule that replaces a header first removes it.

- The page: its own scripts, styles, fonts and images, one connection (the relay), no
  other site around it, and no text turned into code (Trusted Types).
- `/terminal`: the same, without connection nor image, and `sandbox` again, for whoever
  opens the frame's address by itself. Only our page may frame it.
- `/fonts/`: readable from any origin, because the frame has none.
- An unknown address answers 404 with a page of its own: a host that answers "200" would
  also answer a browser asking which other sites may use the passkeys.

## Tests

```bash
npm run browsers -- chromium firefox webkit   # into .browsers/
npm test
SHELL_PAGE_BROWSERS=chromium npm test         # one engine
```

`test/host.mjs` answers as the host does, with these exact headers, for the name
shell.fivenines.io: the browser reaches it through a proxy that refuses, and writes down,
every other name. `test/frame.test.mjs` is the proof of the frame: the terminal works and
the policy refuses nothing, then a hostile stream, then hostile code inside the frame. Each
way to the network is first seen to work from a page without a policy (WebRTC in Chromium
alone: the other engines send nothing to a local address, even there).

`test/keys.test.mjs` makes keys with a passkey in software (`test/passkey.mjs`), and once
with Chromium's own virtual authenticator. The app is a stand-in that answers as each test says.

Every file is ASCII but the French and German sentences, which hold the characters of their
language and no other (`test/strings.test.mjs`).
