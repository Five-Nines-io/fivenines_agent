"""The account of a person on this machine, from `shell allow` to `shell remove`.

One that `allow` did not make is never touched. One whose last key is gone is never
used again: who held a key can have left a way back in it. It is deleted, its home is
put aside, and the next one has a number that nobody ever had.
"""

import contextlib
import grp
import os
import pwd
import random
import re
import signal
import stat
from collections.abc import Iterator

from fivenines_agent.shell.files import (
    Unusable,
    open_directory,
    read_file,
    write_file,
)
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.processes import (
    above,
    accounts_of,
    end_those,
    ends_with_logins,
    login_of,
    numbers_in_use,
    one_of,
    started_at,
)
from fivenines_agent.shell.settings import (
    EXPIRED,
    SHADOW_MAX,
    Made,
    read_accounts,
)
from fivenines_agent.shell.units import (
    LATE,
    Who,
    must,
    only_root_writes,
    run,
    run_with_terminal,
)

# sudo asks PAM whether the account has expired, and would refuse ours.
WORD = "pam_acct_mgmt"
RULE = """# Written by `fivenines_agent shell allow`, removed by `shell remove`.
{word}{user} ALL=(ALL:ALL) NOPASSWD: ALL
"""
SKELETON = "/etc/skel"
UNFINISHED = ".fivenines-unfinished"  # in a home that `allow` made and still fills
PROCESS_LIMIT = 10.0
JOB_ROUNDS = 3
# Ours alone. The processes of a container show the numbers of its image to the whole
# machine, and images take 1000, 1001 and round ones, as `useradd` and people do. An
# account that had the same one could signal them, and `remove` would kill them all.
# Above those that `useradd` gives by itself (UID_MAX, 60000): it takes the one after
# the highest in use, so it would come among ours, and give one of them again. systemd
# keeps those around these for others.
NUMBERS = range(60_706, 61_184)
PUT_ASIDE = re.compile(r"shell-.*\.([0-9]{1,10})")


def write_accounts(machine: Machine, user: str, number: int, sudo: bool) -> None:
    """The line of this account; the others stay as they are."""
    made = {one[:2]: one for one in read_accounts(machine)}
    made[user, number] = Made(user, number, sudo)
    text = "".join(
        f"{name} {'?' if given is None else given}{' sudo' * one.sudo}\n"
        for (name, given), one in made.items()
    )
    write_file(
        machine.file("accounts"), text.encode(), 0o600, machine.top, machine.root
    )


def find(machine: Machine, user: str) -> pwd.struct_passwd | None:
    """None: there is no such account. Never one with a number that is another's."""
    try:
        found = machine.user(user)
    except KeyError:
        return None
    names = {one.pw_name for one in machine.users() if one.pw_uid == found.pw_uid}
    if found.pw_uid == 0 or names - {user}:
        raise Unusable(f"{user} has the number of another account: {found.pw_uid}")
    return found


def check_same(machine: Machine, account: pwd.struct_passwd) -> None:
    """Before what goes by the name alone: another account can have it since."""
    now = find(machine, account.pw_name)
    if now is None or now.pw_uid != account.pw_uid:
        raise Unusable(
            f"{account.pw_name} is not the account that it was: the one that has this "
            "name now is not touched"
        )


# --- opened ---------------------------------------------------------------------------


def _is_known(number: int) -> bool:
    """As an account or a group, of any service that this machine asks."""
    for ask in (pwd.getpwuid, grp.getgrgid):
        with contextlib.suppress(KeyError):
            ask(number)
            return True
    return False


def _homes(machine: Machine) -> str:
    """Where `useradd` makes one."""
    rows = [row.partition("=") for row in must("useradd", "-D").splitlines()]
    above = next((value for name, _, value in rows if name == "HOME"), "/home")
    return _real(machine, above)


def _check_limits(machine: Machine) -> None:
    for path in machine.login_defs:
        data = read_file(path, machine.top, machine.root) or b""
        for line in data.decode("utf-8", "replace").splitlines():
            words = line.split()
            if len(words) > 1 and words[0] in ("UID_MAX", "GID_MAX"):
                if words[1].isdigit() and int(words[1]) >= NUMBERS[0]:
                    raise Unusable(
                        f"{path} has {words[0]} {words[1]}: `useradd` would give the "
                        f"numbers of our accounts to others, {NUMBERS[0]} to "
                        f"{NUMBERS[-1]}. Put it below"
                    )


def free_number(machine: Machine) -> int:
    """One that was never given: files of an account that is gone can be left, one that
    acts as its owner too. At random, so that where `accounts` was lost the same ones
    do not come back in the same order."""
    _check_limits(machine)
    aside = map(PUT_ASIDE.fullmatch, os.listdir(_homes(machine)))
    taken = {int(found[1]) for found in aside if found}
    taken |= {one.number for one in read_accounts(machine) if one.number}
    taken |= numbers_in_use()
    for path in (machine.subuid, machine.subgid):
        for _, some in _ranges(machine, path):
            taken |= {number for number in NUMBERS if number in some}
    left = [number for number in NUMBERS if number not in taken]
    random.SystemRandom().shuffle(left)
    for number in left:
        if not _is_known(number):
            return number
    raise Unusable(
        f"no number is left for an account: {NUMBERS[0]} to {NUMBERS[-1]} are for "
        f"those of the shell, and {machine.file('accounts')} says which were given"
    )


@contextlib.contextmanager
def not_stopped() -> Iterator[None]:
    """A Ctrl-C goes to the commands that we start as well: it comes after them."""
    stops = {signal.SIGINT, signal.SIGTERM, signal.SIGQUIT}
    before = signal.pthread_sigmask(signal.SIG_BLOCK, stops)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def create(machine: Machine, user: str) -> pwd.struct_passwd:
    """No password, and expired since its birth: ssh, cron, `at`, `su` and a user's
    services ask PAM, which refuses it (sshd without PAM looks at it too), and the shell
    does not. Its line is written first: the account is ours however soon after it
    `allow` is stopped."""
    number = free_number(machine)
    write_accounts(machine, user, number, False)
    shell = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
    ends = {"MIN": NUMBERS[0], "MAX": NUMBERS[-1]}
    limits = [f"-K{kind}_{end}={ends[end]}" for kind in ("UID", "GID") for end in ends]
    with not_stopped():
        must(
            *("useradd", "--create-home", "--uid", str(number), "--user-group"),
            *limits,  # its group gets the same number
            *("--expiredate", EXPIRED.decode()),
            *("-s", shell, "-c", "Five Nines remote shell", user),
        )
    account = find(machine, user)
    if account is None or account.pw_uid != number:
        raise Unusable(f"{user} is not there after `useradd`")
    return account


Ranges = list[tuple[str, range]]


def _ranges(machine: Machine, path: str) -> Ranges:
    """The numbers that a user namespace can take beside its account's own, and whose
    they are: `shell-seb:165536:65536`, a name or a number first."""
    data = read_file(path, machine.top, machine.root, most=SHADOW_MAX) or b""
    found = []
    for line in data.decode("utf-8", "surrogateescape").splitlines():
        words = line.split(":")
        if len(words) == 3 and all(w.isascii() and w.isdigit() for w in words[1:]):
            first, many = int(words[1]), int(words[2])
            found.append((words[0], range(first, first + many)))
    return found


def take_ranges(machine: Machine, user: str) -> None:
    """`useradd` gives some to every account. A process with one of them is not found by
    the account's number. Taken away after it: its versions do not read a
    `SUB_UID_COUNT` of 0 alike."""
    for path, option in (
        (machine.subuid, "--del-subuids"),
        (machine.subgid, "--del-subgids"),
    ):
        for whose, one in _ranges(machine, path):
            if whose == user and one:
                must("usermod", option, f"{one[0]}-{one[-1]}", user)


def put_date(user: str, date: bytes) -> None:
    must("usermod", "--expiredate", os.fsdecode(date), user)


def expire(user: str) -> None:
    put_date(user, EXPIRED)


def take_logins(user: str) -> None:
    """The sudo of this machine refuses an account that has expired, whatever our rule
    says: then ssh opens it too."""
    put_date(user, b"")


def close_home(machine: Machine, account: pwd.struct_passwd) -> None:
    """The home is the account's and nobody else reads it, whatever the machine's
    usual mode is: two people must not read each other's files."""
    with _above(machine, account) as (above, name):
        made = False
        with contextlib.suppress(FileExistsError):
            os.mkdir(name, 0o700, dir_fd=above)  # root deleted it
            made = True
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=above)
        try:
            if made:
                os.close(os.open(UNFINISHED, os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd))
            if made or _is_unfinished(machine, fd):
                _fill(account, fd)
            if os.fstat(fd).st_uid != account.pw_uid:
                raise Unusable(
                    f"{account.pw_dir} is not {account.pw_name}'s: look at what is "
                    "there, then move it away"
                )
            os.fchmod(fd, 0o700)
            with contextlib.suppress(OSError):
                os.unlink(UNFINISHED, dir_fd=fd)
        finally:
            os.close(fd)


def _is_unfinished(machine: Machine, home: int) -> bool:
    """As an `allow` that was stopped left it, which its own file says. What root put
    there by hand is no home of the account, whatever is in it."""
    found = os.fstat(home)
    if found.st_uid != machine.root or stat.S_IMODE(found.st_mode) != 0o700:
        return False
    skeleton = os.listdir(SKELETON) if os.path.isdir(SKELETON) else []
    names = set(os.listdir(home))
    return UNFINISHED in names and names <= {UNFINISHED, *skeleton}


def _fill(account: pwd.struct_passwd, fd: int) -> None:
    """What `useradd` puts in a new home. It is root's until all of it is there."""
    home = account.pw_dir
    if os.path.isdir(SKELETON):
        must("cp", "-ruT", SKELETON, home)
    run("restorecon", "-R", home)  # where there is SELinux
    owner = f"{account.pw_uid}:{account.pw_gid}"
    # Opened again: on btrfs a directory shows what was there when it was opened.
    now = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
    try:
        names = os.listdir(now)
    finally:
        os.close(now)
    if inside := [os.path.join(home, name) for name in names]:
        must("chown", "-R", "-h", owner, *inside)
    os.fchown(fd, account.pw_uid, account.pw_gid)


def _real(machine: Machine, path: str) -> str:
    """Without its links: /home can be one, to another volume. Root's, all the way."""
    try:
        return only_root_writes(
            path, machine.top, machine.root, "give it to root, and `chmod go-w`"
        )
    except OSError as error:
        raise Unusable(f"{path}: {error.strerror}") from None


def check_home(machine: Machine, account: pwd.struct_passwd | None) -> None:
    """Whether the account can have its home, before anything is made."""
    if account:
        _real(machine, os.path.dirname(os.path.normpath(account.pw_dir)))
    else:
        _homes(machine)


def check_group(user: str) -> None:
    """`useradd` would refuse, once the account is asked for."""
    try:
        grp.getgrnam(user)
    except KeyError:
        return
    raise Unusable(f"there is a group {user} without its account: `groupdel {user}`")


@contextlib.contextmanager
def _above(machine: Machine, account: pwd.struct_passwd) -> Iterator[tuple[int, str]]:
    """The directory that holds the home, which is root's, and its name there."""
    parent, name = os.path.split(os.path.normpath(account.pw_dir))
    real = _real(machine, parent)
    fd = open_directory(real, machine.top, machine.root) if name else None
    if fd is None:
        raise Unusable(f"{account.pw_name} has no home: {account.pw_dir}")
    try:
        yield fd, name
    except OSError as error:
        raise Unusable(f"{account.pw_dir}: {error.strerror}") from None
    finally:
        os.close(fd)


# --- sudo -----------------------------------------------------------------------------


def _rule(machine: Machine, user: str) -> str:
    return os.path.join(machine.sudoers, f"fivenines-{user}")


def has_rule(machine: Machine, user: str) -> bool:
    return os.path.lexists(_rule(machine, user))


def can_have_sudo(machine: Machine) -> bool:
    return os.path.isdir(machine.sudoers) and _visudo("-V")[0] == 0


def _visudo(*words: str) -> tuple[int, str]:
    """A machine that is busy has a sudo all the same, and has not said what it knows."""
    status, said = run("visudo", *words)
    if status == LATE:
        raise Unusable(f"{said}: type the same command again")
    return status, said


def _text(user: str, word: bool) -> bytes:
    said = f"Defaults:{user} !{WORD}\n" if word else ""
    return RULE.format(word=said, user=user).encode()


def _ask_visudo(machine: Machine, user: str, rule: bytes) -> tuple[int, str]:
    """sudo reads no name with a point: a rule that it refuses would stop all of it."""
    trial = os.path.join(machine.sudoers, f".fivenines-{user}.trial")
    write_file(trial, rule, 0o440, machine.top, machine.root)
    try:
        return _visudo("-cf", trial)
    finally:
        os.unlink(trial)


def sudo_knows(machine: Machine, user: str) -> bool:
    """Whether the sudo of this machine has our word. One can warn, and answer 0."""
    status, said = _ask_visudo(machine, user, _text(user, True))
    return not status and WORD not in said


def as_account(account: pwd.struct_passwd) -> Who:
    """Not by `su`, which refuses an account that has expired."""
    groups = os.getgrouplist(account.pw_name, account.pw_gid)
    return Who(account.pw_uid, account.pw_gid, groups)


def give_sudo(machine: Machine, account: pwd.struct_passwd, word: bool) -> None:
    """The rule stays only when sudo does what it says, asked as the account."""
    user, path = account.pw_name, _rule(machine, account.pw_name)
    rule = _text(user, word)
    status, said = _ask_visudo(machine, user, rule)
    if status:
        raise Unusable(f"visudo refuses the rule of {user}: {said or status}")
    write_file(path, rule, 0o440, machine.top, machine.root)
    status, said = run_with_terminal("sudo", "-n", "true", who=as_account(account))
    if status:
        os.unlink(path)
        if status == LATE:
            raise Unusable(f"{said}, and the rule of {user} is taken back")
        raise Unusable(
            f"sudo refuses {user} with its rule, which is taken back: {said or status} "
            f"(/etc/sudoers must have the line `#includedir {machine.sudoers}`)"
        )


def takes_logins_for_sudo(machine: Machine, user: str) -> bool:
    """Whether `allow` let it be opened by something else than the shell."""
    rule = read_file(_rule(machine, user), machine.top, machine.root)
    return rule is not None and WORD.encode() not in rule


def take_rule(machine: Machine, user: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(_rule(machine, user))


def take_sudo(machine: Machine, user: str, number: int) -> None:
    """The two together: `accounts` never says less than what the account can do."""
    take_rule(machine, user)
    write_accounts(machine, user, number, False)


# --- closed ---------------------------------------------------------------------------


def lock(machine: Machine, account: pwd.struct_passwd) -> None:
    """Expired as well: a locked password alone does not stop cron."""
    check_same(machine, account)
    must("usermod", "--expiredate", "1", "--lock", account.pw_name)


def end_jobs(machine: Machine, account: pwd.struct_passwd) -> bool:
    """What starts by itself: user services, the crontab, the jobs of `at`. The files
    and not the commands, which can refuse an account that has expired. Whether there
    was one."""
    check_same(machine, account)
    there = False
    if run("loginctl", "disable-linger", account.pw_name)[0] == 0:
        run("loginctl", "terminate-user", account.pw_name)
    for where in machine.crontabs:
        with contextlib.suppress(FileNotFoundError, NotADirectoryError):
            os.unlink(os.path.join(where, account.pw_name))
            there = True
    for where in machine.at_jobs:
        try:
            names = os.listdir(where)
        except (FileNotFoundError, NotADirectoryError):
            continue
        for name in names:
            path = os.path.join(where, name)
            with contextlib.suppress(FileNotFoundError):
                found = os.lstat(path)
                if found.st_uid == account.pw_uid and stat.S_ISREG(found.st_mode):
                    os.unlink(path)
                    there = True
    return there


def end_jobs_again(machine: Machine, account: pwd.struct_passwd) -> None:
    """After the processes: one of them can have written its crontab again, and cron
    can have started one from it since."""
    for _ in range(JOB_ROUNDS):
        if not end_jobs(machine, account):
            return
        end_processes(machine, account)
    raise Unusable(
        f"the crontab of {account.pw_name}, or a job of `at`, comes back each time"
    )


def runs_us(account: pwd.struct_passwd) -> bool:
    """Whether what `end_processes` ends has started this program: `sudo` in a login of
    the account, by ssh for one, whose name the audit keeps."""
    number = account.pw_uid
    return any(login_of(pid) == number or number in accounts_of(pid) for pid in above())


def end_processes(machine: Machine, account: pwd.struct_passwd) -> None:
    """Those that have the account's number, those that the audit names it for (as root
    too: what this person started by hand with sudo after a login, but not what root
    has put in a unit of its own: a virtual machine, a service), and those with a
    number of a range that root gave it. Such a range is written by hand, and can be
    somebody else's too: then nobody can tell, and it is said."""
    user, number = account.pw_name, account.pw_uid
    ranges: Ranges = []
    wrong: Unusable | None = None
    try:
        ranges = _ranges(machine, machine.subuid)
    except Unusable as error:  # the others end all the same
        wrong = error
    ours = [one for whose, one in ranges if whose in (user, str(number))]
    others = [one for whose, one in ranges if whose not in (user, str(number))]
    unknown: set[int] = set()

    def is_theirs(pid: int) -> bool:
        login, numbers = login_of(pid), accounts_of(pid)
        if number in numbers:
            return True
        taken = {n for n in numbers if any(n in one for one in ours)}
        if login == number:
            return bool(taken) or ends_with_logins(pid)
        if login is not None or not taken:
            return False
        if any(n in one for n in taken for one in others) or any(map(_is_known, taken)):
            unknown.add(pid)
            return False
        return True

    if not end_those(is_theirs, PROCESS_LIMIT):
        if (pid := one_of(is_theirs)) is None:
            raise Unusable(f"it cannot be told whether all that {user} runs has ended")
        # Its number can be another one, and `ps -u` would not show it.
        raise Unusable(f"process {pid} of {user} does not end: `ps -fp {pid}`")
    if left := sorted(pid for pid in unknown if started_at(pid) is not None):
        raise Unusable(
            f"process {left[0]} can be {user}'s or somebody else's: {machine.subuid} "
            "gives its number to both. End it if it is theirs, and correct that file"
        )
    if wrong:
        raise wrong


def _path(account: pwd.struct_passwd) -> str:
    return os.path.normpath(account.pw_dir or "/")


def _aside(account: pwd.struct_passwd) -> str:
    return f"{_path(account)}.{account.pw_uid}"


def _mount_point(line: bytes) -> bytes:
    """The table writes a blank, a tab, a new line and a backslash as \\040, \\011,
    \\012 and \\134. Root's `/home` can be a link to a path that has one."""
    escaped = line.split(b" ")[4]
    return re.sub(rb"\\([0-3][0-7]{2})", lambda m: bytes([int(m[1], 8)]), escaped)


def _check_mounts(machine: Machine, path: str, inside: bool) -> None:
    """Nothing is mounted there, nor `inside` of it when that is asked. What cannot be
    read for sure is an error too: nothing is moved nor deleted then."""
    above, name = os.path.split(path)  # the home itself is no link
    try:
        home = os.fsencode(os.path.join(os.path.realpath(above, strict=True), name))
        # In bytes: their names are no text, people choose them.
        with open(machine.mounts, "rb") as f:
            mounts = [_mount_point(line) for line in f]
    except (OSError, IndexError) as error:
        look = getattr(error, "filename", None) or machine.mounts
        raise Unusable(
            f"it cannot be told what is mounted in {path}: look at {look}"
        ) from None
    for one in mounts:
        if one == home or (inside and one.startswith(home + b"/")):
            there = os.fsdecode(one)
            raise Unusable(f"{there} is mounted there: `umount` it, then try again")


def _look(machine: Machine, path: str) -> os.stat_result | None:
    """What is there. A file system that a person mounted over their home answers
    nobody else, not even root."""
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        _check_mounts(machine, path, False)
        raise Unusable(f"{path}: {error.strerror}") from None


def _is_its_home(
    machine: Machine, account: pwd.struct_passwd, found: os.stat_result
) -> bool:
    """Whether `remove` may take it: the account's own, or one that a stopped `allow`
    left to root, under the name that `allow` gives. Any other one was there before the
    account, or root chose it since: what is in it is not this person's."""
    if not stat.S_ISDIR(found.st_mode):
        return False
    if found.st_uid == account.pw_uid:
        return True
    if os.path.basename(_path(account)) != account.pw_name:
        return False
    fd = os.open(_path(account), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return _is_unfinished(machine, fd)
    finally:
        os.close(fd)


def _stays(account: pwd.struct_passwd, path: str) -> str:
    return f"{path} stays as it is: it does not belong to {account.pw_name}."


def put_home_aside(machine: Machine, account: pwd.struct_passwd) -> str | None:
    """In a directory that only root opens, beside where it was: moved in one step, and
    nothing that this person left there is read or copied. What to say of it."""
    path = _path(account)
    found = _look(machine, path)
    if found is None:  # moved before, or root deleted it
        name = os.path.basename(path)
        there = os.path.isdir(os.path.join(_aside(account), name))
        return _where(account, name) if there else None
    if not _is_its_home(machine, account, found):
        return _stays(account, path)
    _check_mounts(machine, path, False)
    with _above(machine, account) as (above, name):
        aside = f"{name}.{account.pw_uid}"
        with contextlib.suppress(FileExistsError):
            os.mkdir(aside, 0o700, dir_fd=above)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(aside, flags, dir_fd=above)
        try:
            os.fchmod(fd, 0o700)
            os.rename(name, name, src_dir_fd=above, dst_dir_fd=fd)
        finally:
            os.close(fd)
    return _where(account, name)


def _where(account: pwd.struct_passwd, name: str) -> str:
    return (
        f"Its home is now {_aside(account)}/{name}, for root alone. Copy documents back "
        "from there, never start-up files, ~/.ssh nor programs."
    )


def delete_home(machine: Machine, account: pwd.struct_passwd) -> str | None:
    """Nothing of the account runs any more, so nobody changes it meanwhile. One that a
    `remove` put aside before it was stopped goes too. What to say of it."""
    path, aside = _path(account), _aside(account)
    said = None
    if (found := _look(machine, path)) is not None:
        if _is_its_home(machine, account, found):
            _delete(machine, account)
        else:
            said = _stays(account, path)
    if (found := _look(machine, aside)) is not None:
        # As `put_home_aside` makes it.
        if (found.st_uid, found.st_mode) == (machine.root, stat.S_IFDIR | 0o700):
            more = _delete_aside(machine, account)
        else:
            more = _stays(account, aside)
        said = " ".join(filter(None, (said, more))) or None
    return said


def _delete_aside(machine: Machine, account: pwd.struct_passwd) -> str | None:
    """The home that `put_home_aside` moved there, then its directory, once it is
    empty: what root put beside the home is root's. What to say of it."""
    aside = _aside(account)
    home = os.path.join(aside, os.path.basename(_path(account)))
    moved = pwd.struct_passwd([*account[:5], home, account[6]])
    if (found := _look(machine, home)) is not None:
        if not _is_its_home(machine, moved, found):
            return _stays(account, home)
        _delete(machine, moved)
    if os.listdir(aside):
        return f"{aside} stays: what else is in it was not put there by the shell."
    os.rmdir(aside)
    return None


def _delete(machine: Machine, account: pwd.struct_passwd) -> None:
    path = _path(account)
    _check_mounts(machine, path, True)
    with _above(machine, account):
        pass  # root alone can move it away
    # However deep it is, and however long it takes.
    must("rm", "-rf", "--one-file-system", "--", path, limit=None)


def delete_account(machine: Machine, account: pwd.struct_passwd) -> str | None:
    """Its number is never given again: `accounts` keeps it. Neither `-r`, the home is
    not there any more, nor `-f`, which would not mind a process. What to say of it."""
    user = account.pw_name
    check_same(machine, account)
    with not_stopped():
        must("userdel", user)
    if find(machine, user):
        raise Unusable(f"{user} is still there after `userdel`")
    try:
        group = grp.getgrnam(user)
    except KeyError:
        return None
    if group.gr_mem or group.gr_gid != account.pw_gid:
        why = f"its number, {group.gr_gid}, is not the one that the account had"
        if group.gr_mem:
            why = f"others are in it: {', '.join(group.gr_mem)}"
        return (
            f"The group {user} stays, {why}. "
            f"`groupdel {user}` before `shell allow` for this name."
        )
    must("groupdel", user)
    return None


def name_mailbox(machine: Machine, account: pwd.struct_passwd) -> str | None:
    """It stays: others can write in that directory, so root deletes nothing there by
    its name."""
    path = os.path.join(machine.mail, account.pw_name)
    if not os.path.lexists(path):
        return None
    return f"Its mailbox, {path}, stays: look at it, then `rm` it."
