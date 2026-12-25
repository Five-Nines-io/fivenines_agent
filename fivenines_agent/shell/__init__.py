"""The machine's end of the remote shell: a program of its own, run as root.

Two parts. The protocol, docs/remote-shell-protocol.md in code (`session.py`,
`handshake.py` and what they use): bytes and times come in, bytes come out, so
every rule can be tried with the page's vectors. And what is around it, for Linux
only: root's files (`files.py`, `settings.py`), the places of the sessions
(`places.py`), the messages with the agent (`local.py`), the way to an accepted
request (`opening.py`), the session that follows (`running.py`) and the process
itself (`program.py`): the sockets and the clock are all in this part. What a
killed session left is ended by another process (`cleaner.py`), which loads
neither the protocol nor its cryptography.

It trusts nothing of the agent: it imports none of it
(tests/test_shell_package.py). It loads everything it needs at its start: the
release a session runs from can be deleted under it by an update.
"""
