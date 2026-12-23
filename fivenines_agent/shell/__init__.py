"""The machine's end of the remote shell: docs/remote-shell-protocol.md, in code.

Nothing here opens a socket, a file or a terminal, reads a clock or starts a
thread: bytes and times come in, bytes come out, so every rule can be tried with
the page's vectors. It runs as root, so it imports nothing of the agent
(tests/test_shell_package.py), and everything it needs when it is loaded: the
release a session runs from can be deleted under it by an update.
"""
