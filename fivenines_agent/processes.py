import psutil

from fivenines_agent.debug import debug
from fivenines_agent.env import is_windows


ATTRS = [
    'pid',
    'ppid',
    'name',
    'memory_percent',
    'cpu_percent',
    'cpu_times',
    'num_threads',
    'status',
]


def _user_name(uid):
    """The name of *uid*, or its number as text when it has none: what
    psutil's username() answers."""
    import pwd  # Unix only, like the caller's by_uid

    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


@debug('processes')
def processes():
    processes = []
    # psutil's username() asks the system again for each process, and a uid
    # without a name (an unprivileged container's) goes through every source
    # of nsswitch.conf, systemd included: about two fifths of this
    # collector's CPU on a server with hundreds of them. Each uid is looked
    # up once per tick, and nothing is kept for the next, so a renamed user
    # reads right at once.
    # Windows has no uid: psutil's own way there.
    by_uid = not is_windows()
    attrs = ATTRS + ['uids' if by_uid else 'username']
    names = {}

    for proc in psutil.process_iter():
        # Skip PID 0. On Windows this is the "System Idle Process" pseudo-
        # process - it accounts for CPU time the cores spent doing NOTHING
        # and routinely reports ~(cpu_count * 100)% CPU. Including it in
        # the payload makes it dominate every "Top CPU" view, which is
        # exactly the opposite of useful. On Linux PID 0 is the kernel
        # scheduler and not exposed via /proc, so this branch is a no-op
        # there (the filter just costs one integer comparison per tick).
        if proc.pid == 0:
            continue
        try:
            process = proc.as_dict(attrs=attrs)
        except psutil.NoSuchProcess:
            continue
        if by_uid:
            uids = process.pop('uids')
            if uids is None:  # not readable
                process['username'] = None
            else:
                if uids.real not in names:
                    names[uids.real] = _user_name(uids.real)
                process['username'] = names[uids.real]
        processes.append(process)
    return processes
