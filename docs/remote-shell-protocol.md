# The remote shell's protocol, version 1

A person opens a terminal on a machine from a web page. What goes between the two passes through
servers that must be able neither to read it, nor to change it, nor to open a terminal themselves. What
the terminal showed is recorded, sealed on the machine for one reader.
This page says, to the byte, what the two ends exchange.

- **The machine** is the root-side program of a host. It has one lasting P-256 key, made on the host,
  that never leaves it.
- **The page** runs in the person's browser. The person has a passkey (WebAuthn, ES256).
- **The machine's administrator** wrote on the machine which passkeys may open a shell. Nothing that
  comes over the network adds one.

Status: **released** since version 1.25.0 of the agent. Machines run releases of different ages: what this
page says of version 1 does not change any more, and a change is a new version.

The vectors, [`tests/fixtures/remote_shell/protocol.json`](../tests/fixtures/remote_shell/protocol.json),
hold good and bad examples of each section. They are made by
[`tests/remote_shell_reference.py`](../tests/remote_shell_reference.py), a second, plain writing of
this page. An implementation is right when it accepts every good one, and refuses every bad one for the
reason named.

## 1. Conventions

- `a || b` is one after the other. `u16`, `u32` and `u64` are unsigned, big-endian. Text is UTF-8.
- **base64url** is without padding, and has one spelling only: a reader refuses `=`, any other
  character, and stray bits in the last character.
- **A point** is a P-256 public key as 65 bytes, `04 || X || Y`. A reader refuses a point that is not on the curve,
  and any other form, even one its library takes, such as the 65 bytes that start with `06` or `07`: one key would
  have two fingerprints.
- **Strict JSON**: one object, valid UTF-8, no byte order mark, no `NaN` or `Infinity`. A writer writes an integer as
  one, and names a member once. **The machine, as a reader, refuses anything else**: `60.0`, `6e1` and `true` are not
  integers, and a member named twice, at any depth, is a fault. The page reads with the browser's `JSON.parse`, which
  takes `60.0` and `6e1` for integers and the last of two members; what it reads, the hello, was signed by the machine,
  which writes none of these. So a page may take or refuse them in a hello. That is for the hello only: in a request,
  the machine refuses them. The page decodes the bytes so that a wrong one, or a byte order mark, is refused (`new
  TextDecoder("utf-8", {fatal: true, ignoreBOM: true})`).
- **The labels.** Everything signed or hashed starts with one, so that a signature made for one use never
  passes for another. Each ends with a zero byte, and none is the beginning of another:

| For | Label |
|---|---|
| the machine's signature of a hello | `fivenines-shell/hello` `00` |
| the hash of a request, which the passkey signs | `fivenines-shell/request` `00` |
| the machine's signature of a recording so far | `fivenines-shell/recording` `00` |
| the machine's signature of a whole recording | `fivenines-shell/recording-end` `00` |
| the code of 12 characters | `fivenines-shell/code` `00` |
| sealing the key of a recording | `fivenines-shell/recording-key` `00` |

- **The machine's signatures** are ECDSA over SHA-256, as 64 bytes `r || s`, 32 each: what WebCrypto
  reads. The passkey's signature is DER, as WebAuthn gives it.

## 2. Names and keys

- A **label** names a person on a machine: `[a-z][a-z0-9-]{0,23}`. Their account is `shell-<label>`.
- A machine's **name**: 1 to 64 lower-case letters, digits, `.`, `_` and `-`, the first and the last a letter
  or a digit. The machine puts a host name in lower case by itself.
- A **session** is a UUID in lower case.
- A line of the machine's `authorized_keys` is `p256:<point, base64 with its padding> <label>`, with one
  space, and nothing before or after. An empty line, or one that starts with `#`, is ignored. Any other line that is
  not of this form is ignored and logged. **The same point on two lines: neither is used**, and both are logged. The
  first 50 keys are used, the lines after them logged. The commands that write the file never leave it so.
- The **fingerprint** of a key, a machine's or a passkey's, is `base64url(SHA-256(point))`, 43 characters.
  Nothing else is hashed.

**The code** lets a person compare the machine they see in the page with the one they manage:

    raw    = PBKDF2-HMAC-SHA256(password = the machine's lasting point, 65 bytes,
                                salt     = "fivenines-shell/code" 00 || name,
                                600,000 rounds, 8 bytes)
    number = the first 60 bits of raw
    code   = number as 12 characters of 5 bits, the highest first, written XXXX-XXXX-XXXX

The alphabet is `0123456789ABCDEFGHJKMNPQRSTVWXYZ`: no I, L, O or U. When a person types a code, spaces
and hyphens are dropped, letters are put in upper case, `O` is read as `0`, `I` and `L` as `1`. What is not
12 characters of the alphabet after that is no code. A code is compared whole: a part of it proves little.

An impostor would have to find a key whose code is the same. The rounds make each try cost over a million
hashes, and the name in the salt makes the tries for one machine useless against another.

## 3. The messages

Each is one binary WebSocket message. Its first byte is its type.

| Type | Name | From | After the type | Whole size |
|---|---|---|---|---|
| `01` | hello | machine | signature, 64. JSON | 67 to 8,192 |
| `02` | request | page | point, 65. Four parts (section 5) | 67 to 8,192 |
| `03` | refusal | machine | one word, ASCII, `[a-z_]{1,64}` | 2 to 65 |
| `10` | frame | both | number, u64. Sealed bytes (section 7) | 10 to 65,536 |
| `11` | ack | both | number, u64 | 9 |

Three more carry the recording (section 10), from the machine to the server that keeps it, on a connection
of its own. That server cannot open it.

| Type | Name | From | After the type | Whole size |
|---|---|---|---|---|
| `20` | recording data | machine | offset of its first byte, u64. Bytes of the sealed file | 10 to 65,536 |
| `21` | recording end | machine | whole size of the sealed file, u64. Why it ended, 1 byte | 10 |
| `22` | stored | server | how many bytes of the sealed file it holds for good, u64 | 9 |

A session is: the hello, the request, then frames and acks. A refusal takes the place of the hello, or is the
answer to the request in place of the machine's first frame; the connection then ends.

**Anything else is a fault, and a fault ends the session**, for both ends: a type that is not in the table or
that does not come from that side, a size that is not in the table, a message out of its turn, a refusal once a
frame was sent. Nothing is skipped.

**The refusal is not signed**, and the servers between can make one up. It explains, no more: the page
shows what it knows of the word, and never opens, retries or remembers anything because of it.

## 4. The hello

`01 || signature || JSON`. The signature is the lasting key's, of `"fivenines-shell/hello" 00 || JSON`,
the bytes as they are sent.

```json
{"v":1,"session":"0b8f...","nonce":"...","identity":"...","once_key":"...","name":"web-1",
 "accounts":[{"key":"...","user":"shell-seb","sudo":false}],"max_minutes":60,"idle_minutes":15}
```

| Member | |
|---|---|
| `v` | the highest version the machine speaks, an integer from 1. It speaks all those before |
| `session` | the session |
| `nonce` | 32 random bytes, base64url, new for each hello |
| `identity` | the lasting point, base64url |
| `once_key` | the point of a key made for this hello and used once, base64url |
| `name` | the machine's name |
| `accounts` | 1 to 50, one for each of its keys: `key`, the passkey's fingerprint; `user`; `sudo`, true or false |
| `max_minutes` | the longest session, 1 to 1,440 |
| `idle_minutes` | how long without a person before it ends, 1 to 1,440 |

With 50 accounts and the longest names it takes less than 6,000 bytes.

The page looks in this order, and stops with the first word that applies: `size`, or another type; `form`
(strict JSON, every member there, of its type and within its limits); `version` (`v` under 1, seen before the other
members); `key` (`identity` or `once_key` is not a point); `signature`; `session` (not the one the page
opened). A member it does not know is ignored. A later version keeps all of these members, and their meaning.

A good signature says "the one who holds this lasting key wrote this", not "this is the right machine".
The page compares `identity` with the one it remembers for that name, or shows the code.

The page then finds the person's account by the fingerprint of the passkey it will ask for. When the
person has several, on different accounts, they choose first, and the page asks for that one only.

## 5. The request

    02 || the passkey's point, 65
       || u16 || authenticator data, exactly 37
       || u16 || client data JSON,   1 to 2,048
       || u16 || signature, DER,     1 to 72
       || u16 || request JSON,       1 to 4,096

and nothing after. Each `u16` is the size of the part that follows it.

```json
{"v":1,"action":"shell.open","session":"0b8f...","hello":"...","nonce":"...","machine":"...",
 "once_key":"...","page_key":"...","name":"web-1","user":"shell-seb","sudo":false,"max_minutes":60}
```

| Member | |
|---|---|
| `v` | the version of the session: the highest that both speak, never over the hello's |
| `action` | `shell.open` |
| `session`, `nonce`, `name`, `once_key` | the hello's |
| `hello` | `base64url(SHA-256(the hello's JSON))` |
| `machine` | the fingerprint of the hello's `identity` |
| `page_key` | the point of a key made for this request and used once, base64url |
| `user`, `sudo` | those of the account |
| `max_minutes` | an integer, 1 to the hello's |

The page asks the passkey for an assertion with

    challenge = SHA-256("fivenines-shell/request" 00 || request JSON)

with user verification required, and no extension. The bytes hashed are the bytes sent.

**The machine checks, in this order**, and answers with the first word that applies. The keys are those
of its `authorized_keys`, **read when the request arrives**, not before: a key taken out after the hello opens
nothing. The site (`rpId` and origin) is in its own settings, never in what it receives.

| Word | When |
|---|---|
| `malformed` | the message does not cut into its parts, as above |
| `key_unknown` | the passkey's point is not one of its keys, byte for byte |
| `signature` | it is not this key's signature of `authenticator data \|\| SHA-256(client data)`, or its DER is not the shortest |
| `webauthn_client_data` | the client data is not strict JSON |
| `webauthn_type` | `type` is not `webauthn.get` |
| `webauthn_origin` | `origin` is not the site's, character for character |
| `webauthn_cross_origin` | `crossOrigin` is there and is not `false`, or `topOrigin` is there |
| `webauthn_rp` | bytes 0 to 31 of the authenticator data are not SHA-256 of the `rpId` |
| `webauthn_user_present` | bit 0 of the flags (byte 32) is not set |
| `webauthn_user_verified` | bit 2 is not set |
| `webauthn_flags` | bit 6 or 7 is set (more data follows), or bit 4 without bit 3 (backed up, yet cannot be) |
| `challenge` | `challenge` is not `base64url` of the hash above |
| `request_form` | the request is not strict JSON with exactly the members above, each of its type |
| `request_version` | `v` is not from 1 to the hello's |
| `request_action`, `request_session`, `request_hello`, `request_nonce`, `request_machine`, `request_once_key`, `request_name`, `request_user`, `request_sudo` | that member is not what the machine expects |
| `request_max_minutes` | not from 1 to the hello's |
| `request_page_key` | not a point |

Members of the client data that are not named here are ignored: browsers add some, on purpose. The
signature counter is ignored too: a synced passkey sends 0, and the nonce already makes a request good
for one hello only. **A hello takes one request**: whatever the answer, its nonce and its `once_key`
are never used again.

**The other words.** In place of the hello: `off`, `no_key`, `machine_changed`, `busy`, `cleaning`,
`not_cleaned`, `error`. After a request: `timeout` (none came in 120 seconds), `off`, `account`, `busy`,
`cleaning`, `not_cleaned`, `error`. `busy`: at the moment when the places were counted, every one was a session
that was open. The other two: a session that was killed left a place, and the machine ends what still runs of it,
once a package manager at work in it has finished (section 10). `cleaning`: another try can pass, in a few seconds,
or when that package manager is done. `not_cleaned`: to end it lasts for more than a minute, or could not be
started, or it is not known whether it was. A recording that cannot start is `close` 9, since the
machine's first frame leaves before it. A page that does not know a word says that the shell
could not be opened, without the word: a refusal is not signed, and the servers between could have written it.

## 6. The keys of the session

    shared            = ECDH(page_key, once_key): X, 32 bytes
    salt              = the challenge, 32 bytes
    page to machine   = HKDF-SHA256(shared, salt, "fivenines-shell/1 page to machine", 32 bytes)
    machine to page   = HKDF-SHA256(shared, salt, "fivenines-shell/1 machine to page", 32 bytes)

`1` is the version of the request. The salt covers the request, which covers the hello, so two ends that
did not see the same bytes have different keys. Both sides forget their one-time private key and `shared`
once they have the two keys.

## 7. Frames

    sealed = AES-256-GCM(key of that direction, nonce = 00000000 || counter as u64, plaintext, no other data)

with its tag of 16 bytes at the end. **The counter is each side's own**: 1 for the first frame of that
direction, then one more each time. The number in the message (section 8) is the transport's, and is
never used to open a frame. A frame is sealed once. To send it again is to send the same bytes.

    plaintext = kind || u16, size of the body || body || zeros

padded to the next multiple of 128 bytes, and not one block more. The reader checks the kind, the size,
the zeros and their number.

| Kind | Name | From | Body |
|---|---|---|---|
| `01` | typed | page | 1 to 32,768 bytes: what the person did (a key, a paste, a click, the wheel) |
| `02` | answer | page | 1 to 32,768 bytes: what the terminal says by itself (where the cursor is, its colors, focus, a mouse that only moves) |
| `03` | resize | page | u16 columns, u16 rows, each 1 to 1,000 |
| `04` | stay | page | nothing: the person asks for more time before the idle limit |
| `05` | alive | page | u32: the second number of the keepalive it answers. Sent for each, when it arrives |
| `06` | close | page | nothing: the person ends the session |
| `81` | output | machine | 1 to 32,768 bytes of the terminal |
| `82` | keepalive | machine | u32, u32: the seconds left before the idle close, and before the time limit. Every 10 seconds |
| `83` | close | machine | 1 byte, why (below) |

- **The start**, in this order. The machine accepts the request and sends a keepalive, its first frame. The page
  sends no frame, and takes no typing, before it has opened it; an `ack` (section 8) is no frame. Then it sends a
  resize, its first frame, and the `alive` that answers the keepalive, then what it likes. The machine starts the
  terminal, at that size, when two things are there: that `alive`, which proves that the page has the keys, and the
  first `stored` of the recording (section 10), 0 included. Typing that it reads before, even before that `alive`, is
  kept, and given to the terminal in order. **At 60 seconds after it accepted the request** and no terminal, the
  machine ends the session: `close` 9 without a `stored`, else 5. It looks at the time before it uses what arrives.
- **The page shows bytes that are not UTF-8 as U+FFFD, exactly as the recording writes them** (section 9): one decoder
  for the whole session, as the [WHATWG standard](https://encoding.spec.whatwg.org/#utf-8-decoder) says, and its text
  goes to the terminal, never the bytes. A U+FEFF at the start is kept (`ignoreBOM: true` in a browser).
- **The page and the recording come from the same bytes, in the same order.** A recording that is `whole` (section 9)
  has all the bytes that the page got. It has more when the page did not get them all: what was sent and never
  arrived, a window at most (section 8), the output that waited when a `close` left at once, what the terminal
  still held then, and what a package manager showed after it (section 10). A character that is cut where the page
  stops is a U+FFFD on the page, and whole in the recording if the terminal gave its end.
- **The machine puts texts of its own in the output**, each once: the first lines, before anything of the shell,
  which say that the session is recorded and that all that is started there ends with it, and to an account with sudo
  how to keep a command running; why the shell cannot start, when it cannot, on a line of its own that begins with
  exactly `[fivenines] The shell cannot start:`, the words that the page looks for; and, later, that the recording is
  almost full (`near_limit`, section 9). When a read cut a character, that last one waits for its end, at most 3 more bytes.
  It can still cut a color or cursor sequence, or a character that follows bytes that are none: that one is lost, on
  the page as in the recording.
- **`typed` and `answer` both reach the program.** Only `typed` and `stay` count as a person for the idle
  limit. The page tells them apart.
- **One clock, the machine's.** The page counts down between two keepalives, and takes each new one as it
  comes, up or down: typing and `stay` show in the next, and the idle clock can stand still: it does
  while a package manager that was started in the session holds its lock.
- **`close` is the last frame of its direction.** Without one, the page says that the session was cut, not
  that it ended. When the shell exited (1), the output that waits for the window (section 8) leaves first, then the
  `close`. For any other reason the `close` leaves at once, and what waits is thrown away. **The machine closes the
  WebSocket, with 1000, once its `close` is acknowledged, or 180 seconds after it sealed it.** Closed before that, a
  slow connection would lose the end of the output, and the page would say that the session was cut.
- **The 180 seconds.** The machine ends the session 180 seconds after it **sent** the newest keepalive that was
  answered; before any answer, after it sent the first one. Sent means sealed, whether a connection was there
  or not. **It looks at the time before it uses a frame of the page**: at 180 seconds or later the frame is not used,
  whatever it is, an `alive` included. So a drop, a silence and a delay have one limit. The time since the last
  frame *received* would not do: old frames let through one by one would keep it going.
- **What a person typed is given to the terminal within 240 seconds, or never**: at most 60 in the page, waiting
  for the window (section 8), and 180 on the way. One thing can hold it longer, as at any terminal: a program that
  does not read what is typed, for example while its long output waits for a slow connection.
- **When the page gives up.** It stops trying, forgets its keys and says that the session was cut 180 seconds
  after the last keepalive it opened arrived, or after it sent the request when none came. That keepalive was
  sent before it arrived, so the machine has ended by then. When none came, no terminal was started.
- **The clocks.** The machine counts the time it was suspended: on Linux `CLOCK_BOOTTIME`, not `CLOCK_MONOTONIC`.
  The page counts these 180 seconds, and the 60 of section 8, on two clocks, one that never jumps
  (`performance.now()`) and the time of day, and takes the longer: a browser may stop the first in its sleep.
- The number in an `alive` is one that the machine sent, and never goes back up: anything else is a fault. The
  same number again is allowed. If two keepalives carried it, the older one counts.
- **A late display.** The time limit runs from the moment the machine accepts the request, so it is never later than
  when the page sent the request, plus `max_minutes`, plus the time a message takes. That is the first end the page
  knows. A keepalive that arrives at `t` with `n` seconds before the time limit puts the end at `t + n`, and the page
  keeps the earliest. When a keepalive puts it more than 30 seconds after the earliest, what the page shows is that
  late, and it says so. `t` is read from the clock that never jumps, not from the time of day. When several arrive at
  once, after a drop, each is answered, in order, and the newest one counts for what is shown.
- **Any fault ends the session**: a frame that does not open, an unknown kind or one of the other side, a
  body outside its limits, padding that is not as above, a first frame that is not the one named, a frame
  after a `close`. Nothing is skipped.

Why it ended: 0 unknown, 1 the shell exited, 2 the person closed it, 3 the time limit, 4 idle, 5 nothing
from the page, 6 the recording is full, 7 the shell was turned off on the machine, 8 the key was removed,
9 the recording could not be stored, 10 ended by the server, 11 the machine is stopping, 12 an error. A number the
page does not know is no fault: it says that the session ended.

## 8. The transport

It brings the frames across a connection that drops. It knows nothing of what is in them.

- Each direction numbers its frames from 1. `ack` N says "I hold all of yours up to N"; 0 is none.
- A frame is kept until it is acknowledged. The next number is taken; one already held is ignored; any
  other, 0 included, ends the session. So does an `ack` lower than the last one, or of a frame that never
  left, on this connection or an earlier one: a frame that is only kept has not left.
- **After a drop**, the first message of each side is its `ack`. Each reads the other's, forgets up to
  there, and sends the rest again, the same bytes under the same numbers. A frame made before the other's `ack` is
  read is kept, and leaves with the rest. Anything read before that `ack` ends the session. It is the same when the
  page has no frame yet: the connection dropped between its request and the machine's first frame.
- **The window**: not acknowledged at most, 262,144 bytes from the machine, 65,536 from the page. Every frame
  counts, whole messages. One that would pass it waits, and what comes after it waits behind it, in order, except
  `keepalive`, `alive` and `close`, which count and never wait. **It waits before it is sealed**, so a keepalive never
  stands behind more than a window, and a slow link can drain it in the 180 seconds.
- **In the page, a frame waits 60 seconds at most.** At 60 the page throws away all that waits, sends `close`, and
  says that the session was cut. It looks at the time before it uses an `ack`: one that comes at 60 seconds or
  later frees nothing. The page may leave out an `answer`, one that finds no room or that waited those 60 seconds:
  that ends nothing, and the program that asked gets no answer.
- **In the machine, a frame waits 180 seconds at most for its `ack`**, counted from when it was sealed, whether a
  connection was there or not. At 180 it ends the session (`close` 5). It looks at the time before it uses an `ack`,
  here too.
- An `ack` should leave within 50 ms of a frame, and at once when half of the other's window is held. This is
  an aim: a browser slows the timers of a hidden tab to one a second, then to one a minute. A late `ack` makes
  the other side wait. The page's never ends a session before those 180 seconds; the machine's can, when a frame of
  the page has waited its 60.
- **The machine holds its `ack` while more than 1,048,576 bytes of typing wait for the terminal**, before it starts or
  when the program there reads nothing. What counts is the bodies of the `typed` and the `answer` that the terminal
  has not taken. The other kinds are used at once, never behind the typing. The `ack` says the newest frame that was
  read the last time that no more than this waited. So the window stops the page, and no typing is lost. More
  than 1,114,112 bytes (this and the page's window) is a fault.
- **After a drop, the machine says this number too, not the last one it read.** The page then sends again frames that
  the machine has already read: they are ignored, as above. Used twice, a line would run twice.
- **The terminal gets typing only while its output is read**, which stops when the page's window or the store is full
  (section 10). So nothing that a person types runs with an output that nobody would record.
- **When the session ends, for any reason, the typing that still waits is thrown away**, never given to the terminal.
  The machine then ends the programs, reads what the terminal still holds, and only then ends the recording. A program
  that the kernel does not let go is waited for 2 seconds, no more. A package manager at work may finish first
  (section 10).
- **The page acknowledges output once the terminal has drawn it**, and at the latest when a message arrives 60
  seconds or more after that output, drawn or not.

## 9. The recording

What the terminal showed, never what was typed. This section is the text; the next one seals it, and the
text never leaves the machine otherwise. It is an [asciicast v3](https://docs.asciinema.org/manual/asciicast/v3/)
file: UTF-8, one JSON value per line, each line ended by one line feed.

```json
{"version":3,"term":{"cols":80,"rows":24,"type":"xterm-256color"},"timestamp":1798000000,"fivenines":{"v":1,"session":"0b8f...","name":"web-1","user":"shell-seb","machine":"<the lasting point, base64url>"}}
[0.200,"o","$ "]
[0.600,"r","120x40"]
[298.000,"s","<signature, base64url>"]
```

An event is `[seconds since the one before, code, text]`, with three decimals. Times are rounded to the
millisecond from the start of the session, then subtracted, so that the errors do not add up.

**A line is 262,144 bytes at most**, its line feed included, so that a reader can keep one in memory. An `o` holds at most
32,768 bytes read from the terminal, and what waited of a cut character; at six characters for a byte, that is under
200,000. A longer line is `changed`, ended or not.

| Code | |
|---|---|
| `o` | output. A character cut between two reads waits for its end; bytes that are not UTF-8 become U+FFFD, as in the page (section 7) |
| `r` | the new size, `COLUMNSxROWS`, when it is not the one before |
| `m` | a mark: `connection_lost`, `connection_back`, `near_limit`, or `output_left_out` (section 10: what came next after the end had no room). A reader shows one it does not know as it is |
| `s` | the lasting key's signature, 64 bytes, of `label \|\| SHA-256(every byte of the file before this line)`, the line feeds and the earlier `s` lines included |

An `s` line comes every 5 minutes under the label `recording`, and **the last line of the file is one under
the label `recording-end`**. Without the second label, a file cut right after a signature would look whole.
**A file holds 1,000 `s` lines at most**, the last one included, since each costs its reader a check; one more is
`changed`. The longest session, a day, makes 291 at most: one each 5 minutes, two more while a package manager
finishes (section 10), and the last one.

A reader is given three things: the file, the session it asked for, and the machine's fingerprint **from elsewhere**
than the file. Without the fingerprint it can still read, but the file alone does not say who made it. It answers:

- `whole`: every line is good, every signature is good, and the last line is the one that ends it.
- `unchecked`: the same, but the reader was given no fingerprint. It shows the one of the first line, says that
  it was not checked, and **never says `whole`**.
- `cut`: the end is missing, and only the first `proven_bytes` are proven. The beginning of a good file, even an
  empty one, is always `cut`, and so is a well-formed text that nobody signed, with 0 bytes proven. Without the
  fingerprint, the reader says here too that the signer was not checked.
- `changed`: anything else.

The first line is good when it is an object with `version` 3; `term`, with `cols` and `rows`, integers from 1 to
1,000, and `type`, a text; `timestamp`, an integer; and `fivenines`, with `v` 1, `session`, the one asked for, `name`
and `user`, texts, and `machine`, a point, whose fingerprint is the one given. More members are ignored.

Any other line is good when it is **exactly a list of three**: a number from 0 to 1,000,000,000 (compared once read
as a 64-bit float), one of the four codes, and a text. For an `s`, the text is a good signature. An empty line, an
unknown code or a fourth value is `changed`, and so is anything after the last signature, even part of a line.
Elsewhere, a last line without its line feed is a line cut short, and is not read. No input makes a reader fail: it
always answers one of these words.

**What is proven** is the file up to its last good signature, that line included, whatever the answer: its first
`proven_bytes`, as the vectors call them. Only the time written in that last line is covered by no signature. Without
the fingerprint nothing is proven, and `proven_bytes` is 0.

## 10. The sealed recording

The machine seals the text for **one recipient**, a P-256 key. Its public half comes with the machine's
software, or from the machine's administrator, and **never from the network**. The agent that carries the
bytes, and the servers that keep them, cannot read them.

    head  = "FNSHELL1"                                      8
         || key id: the first bytes of SHA-256(recipient)   8
         || the session's UUID, raw                        16
         || SHA-256(the machine's lasting point)           32
         || enc: a point used once                         65
         || the recording's key, sealed                    48
    file  = head || chunk || chunk || ...

The recording's key is 32 random bytes, new for each recording. It is sealed with HPKE
([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)), base mode, one message: DHKEM(P-256, HKDF-SHA256) `0010`,
HKDF-SHA256 `0001`, AES-256-GCM `0002`, no additional data, and

    info = "fivenines-shell/recording-key" 00 || the first 64 bytes of the head

so the session and the machine in the head cannot be changed.

    chunk     = u16, size of sealed || sealed
    sealed    = AES-256-GCM(the recording's key, nonce = 00000000 || counter as u64, plaintext, no other data)
    plaintext = kind || u16, size of the text || text || zeros

The counter is 1 for the first chunk, then one more each time. The plaintext is padded as a frame's is (section
7). The text of a chunk is 1 to 32,768 bytes, cut anywhere, inside a line or a character. The kind is `01`, or
**`02` for the last chunk**, which nothing follows. So `sealed` is 144 to 32,912 bytes, a multiple of 128 plus 16.

- **The text is not compressed.** The size of compressed text tells whether it repeats something shown before,
  to somebody who sees the sizes and can put words on the screen.
- A chunk leaves at the latest 5 seconds after the first of its text.
- **What a crash of the machine loses**: up to 5 seconds of text not sealed yet, and what was sealed and not stored,
  which is 180 seconds at most, and 1,048,576 bytes at most, plus what one read of the terminal makes (under 200,000
  bytes), and what the terminal held when the shell ended by itself, when the session ended, then once its programs
  had ended (four reads at most for each): 3,650,000 bytes at most in all.
  When only the root-side program is killed, the same is lost, less the bytes already on their way, which can
  still be stored. The text stored since the last signature, 5 minutes at most, can be read but is not proven.
  Once the session has ended, the machine goes on trying to store what is left for 600 seconds: a crash in that time
  can lose more than 180 seconds of it, within the same bytes.
  What a killed program leaves running is ended by the machine. A package manager at work may finish first there too,
  within the 600 seconds of the next point, and nothing records what it still prints.
- **After the `close`, a package manager may finish**, 600 seconds at most, and 90 seconds at most when the machine
  stops: stopped in the middle of its work, it leaves the machine half configured. Nobody types any more, but the
  recording goes on with what the terminal shows, and its last chunk comes only then. The 600 seconds above count
  from that chunk. **From the end of the session to the last try to store, 1,200 seconds at most, whatever drops or
  starts again in between.** What the terminal held when
  the session ended is recorded whole (131,072 bytes at most), whatever room there is, and so is what it still holds
  once the programs have ended. Of the output between the two, the text over 8 MiB, counted from the end of the
  session, or that comes while 1,048,576 bytes wait for their `stored`, is read and thrown away, under one mark
  `output_left_out` each time it begins (a character that is cut there is a U+FFFD, before the mark): a program that
  nobody reads would wait, and be stopped after all. Nothing is waited for when the key is removed, the shell is
  turned off, or our server ends the session with another word than these four: it ended it for
  the person, the instance is deleted, the plan ended, or the server that knows could not be asked. **Once a
  session has ended, a right that is taken away may not shorten these 600 seconds**; `off` and `remove` always end
  what is still at work. `remove` also ends whatever runs under the number of the account that it closes, inside a
  container too: the shell gives its accounts numbers from 60706 to 61183.
  A question that it asks gets no answer after the `close`: it waits until the 600 seconds are over. One that is
  stopped before its end leaves what it was at work on: with dpkg, the package is unpacked and not configured, a file
  that the person had changed is as it was, and apt refuses all work until it is repaired: `sudo dpkg --configure -a`
  finishes what was begun; if `sudo dpkg --audit` still says that a package must be reinstalled:
  `sudo apt install --reinstall PACKAGE`, or `sudo dpkg -i` with the same file.
- **Then the rest is hung up, and has 5 seconds at most to clean**, as under ssh: the terminal is closed, and what is
  still in it is recorded whole first. Nothing can be shown after that, and what a program still writes goes nowhere.
  What the terminal did not tell is told after 2 seconds, or at once when the shell had ended. What still runs after
  the 5 seconds is stopped. They are over as soon as nothing runs, there are none in the cases above where nothing is
  waited for, and when the machine stops they are within the 90 seconds. A package manager that begins meanwhile is
  waited for as above, within the same 600 seconds, and then the rest is stopped at once. As under ssh, the shell
  hangs up its own jobs wherever they run: one that is still its job from another unit (`systemd-run --scope`,
  `podman run` in front) hears it too. What we tell ourselves never leaves the session's units.
- Offsets, `stored`, and the bytes that wait for a `stored` are bytes of the file. They are kept until
  stored, and sent again as they are. Nothing is sealed twice.
- **The server says first how many bytes it holds**, 0 for a new file. Then it stores as the bytes come, and says
  `stored` each time, not at the end.
- **When 1,048,576 bytes or more wait for their `stored`, the machine stops reading the terminal**, until fewer do.
  Text that is not sealed yet counts too. A resize that comes meanwhile is used at once, and written then, the last
  one only. Each drop of the page's connection still adds its two marks, about 60 bytes for both, which the bound
  above does not count. The machine opens a connection again at most once a second, and a byte waits 180 seconds at
  most: they never make more than 20,000 bytes.
- **The `recording end` leaves after the last byte**, and again on each later connection, after the server's first
  `stored`. The server answers it with one more `stored`, then closes with 1000: nothing is left to do.
- **A byte waits 180 seconds at most for its `stored`**, counted from when its chunk was sealed, whether a connection
  was there or not. At 180 the machine ends the session (`close` 9); it looks at the time before it uses a `stored`.
  A `stored` lower than the last one, or higher than what was sealed, ends the session the same way.
- Whoever has the recipient's public key can seal a file. **Only the signatures inside say who wrote it.**

A reader is given the session and the machine's fingerprint here too. It looks at the head, then opens the chunks in
order and stops at the first fault. Its answer covers the file and the text in it, which it reads as section 9 says:

- `unknown_key`: the key id is not one of its keys. It says so, and not that the file is damaged.
- `changed`: another magic; a head that does not name the session and the machine given; a sealed key or a chunk that
  does not open; a size that no chunk has; a kind, a text size or a padding that is not as above; something after the
  last chunk; a first line that does not name the session and the machine of the head, whether the reader was given
  the fingerprint or not; or a text that is `changed`.
- `cut`: the end is missing, and only the first `proven_bytes` of the text are proven. The beginning of a good file is
  `cut`, even when all the text is there and only the last chunk is missing, and so is a last chunk whose text has no
  last signature. Sealing takes only the public key, so a text made up on the way, with no signature, is `cut` too,
  with 0 bytes proven.
- `whole`, or `unchecked` without the fingerprint: the last chunk is there, and so is the text to its end.

Text read before a fault can be shown, with the answer. What is proven in it is as in section 9.

## 11. Limits

- **A machine restored from a snapshot of its running memory** goes on with the counters and the keys it had, so
  the same counter can seal two different things, and what was typed since can be played again to the copy.
  Whoever takes such a snapshot already controls the machine. A machine restored from its disk alone has no
  session to go on with.
- The servers between can always cut a session, delay it within the 180 seconds, or lose a recording.
- A machine that was paused (a live migration, a snapshot) can come back with a clock that did not move. The page
  then says that the display is late until the session ends, although it is not: it cannot tell a pause from a
  server that delays. The end never moves later to repair this.
- These servers see how much is sent, in blocks of 128 bytes, and when.
