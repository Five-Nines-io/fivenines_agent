"""The remote shell under SELinux, enforcing: whose domain the person's programs
run in, from a socket that systemd opens itself.

    sudo PYTHON -m ci.remote_shell_selinux

at the root of the repository, on a throwaway machine, like ci.remote_shell_real.
ci/test-selinux-vm.sh runs it, then looks for denials.
"""

import os
import re
import sys

from ci import remote_shell_real as real
from ci.remote_shell_real import check, runs, said, session

# Root's services, unless a policy says otherwise. Never the agent's domain.
DOMAIN = "system_u:system_r:unconfined_service_t:s0"


def the_socket_starts():
    """systemd makes the socket in the domain of its service, which a policy can
    refuse: seen only when it starts."""
    said("systemctl", "stop", real.UNITS[0])
    out = said("systemctl", "start", real.UNITS[0])
    state = real.show("ActiveState", real.UNITS[0])
    check("the socket starts", state == "active", (state, out))
    the_label("")
    out = said("systemctl", "try-restart", real.UNITS[0])
    the_label(" once an update started it again")


def the_label(when):
    seen = said("ss", "-xlpz", "src", str(real.RUN / "shell.sock"))
    # Without -p, the ss of Rocky 9 says nothing of a context.
    label = re.findall(r"sock_ctx=([^,)]+)", seen)
    check(f"the socket's label is its service's{when}", label == [DOMAIN], seen)


def the_units():
    for unit in real.UNITS:
        label = said("stat", "-c", "%C", str(real.SYSTEMD / unit))
        check(
            f"an update leaves {unit} its label",
            ":systemd_unit_file_t:" in label,
            label,
        )


def a_session():
    agent = session()
    seen = runs(agent, "id -Z; sudo -n id -Z")
    check("the domain, and sudo's", seen == f"{DOMAIN}\n{DOMAIN}", seen)
    seen = runs(
        agent,
        "echo a > ~/a && cat ~/a; sudo -n sh -c 'echo b > /etc/b && cat /etc/b; rm /etc/b'",
    )
    check("it writes at home, and as root in /etc", seen == "a\nb", seen)
    agent.type("typed", b"exit\n")
    agent.end()
    check("the page is told why it ended", agent.page.closed == 1, agent.page.closed)
    check("the recording is whole", agent.store.verdict()[0] == "whole")
    real.leaves_nothing("after an exit")


def main():
    if os.geteuid() != 0 or said("getenforce") != "Enforcing":
        sys.exit("this runs as root, on a machine that enforces SELinux")
    real.starts_clean()
    real.install()
    try:
        the_socket_starts()
        a_session()
        real.an_update_of_the_units()
        the_label(" after an update")
        the_units()
    except Exception as error:
        check("all of it ran", False, repr(error))
    if real.failed:
        print(said("journalctl", "-u", "fivenines-shell*", "--no-pager", "-n", "80"))
    real.ends_clean()
    print(f"{len(real.failed)} checks failed")
    sys.exit(bool(real.failed))


if __name__ == "__main__":
    main()
