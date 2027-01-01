"""`shell allow` and `shell remove`: who can enter this machine.

A key is written last, once its account is ready for it, and is taken away first.
Every step can be done again: a command that was stopped is run once more. An account
without a key is never opened again: `allow` closes it as `remove` does, and makes
another one.
"""

import argparse
import contextlib
import datetime
import os
import time
from collections.abc import Callable
from pwd import struct_passwd
from typing import NamedTuple

from fivenines_agent.shell import accounts, units
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.forms import (
    KEYS_MAX,
    PERSON,
    fingerprint,
    from_base64url,
    read_key_line,
    write_key_line,
)
from fivenines_agent.shell.machine import SUDO, Machine
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.root import (
    LINK,
    LOG,
    Mark,
    Refusal,
    alone,
    check_answer,
    check_installer,
    check_mark,
    confirm,
    keep_on,
    mark_of,
    new_key,
    say,
    say_machine,
    say_people,
    settle,
    turn_on,
    wait_for_installer,
    write,
)
from fivenines_agent.shell.settings import (
    EXPIRED,
    Made,
    dates_of,
    has_passed,
    living,
    read_accounts,
    read_identity,
    read_people,
    read_settings,
    takes_logins,
    usual_name,
    why_nobody,
    why_not,
)

PLACE_LIMIT = 2.0
CLOSED = b"1"  # a day that has passed, and is not ours
ROOT_GROUPS = {"docker", "libvirt", "lxd", "incus-admin", "disk"}


def _lines(machine: Machine) -> list[tuple[str, bytes | None, str]]:
    """Each line of `authorized_keys` as it is, with its key and its label when it
    has them: `remove` takes out one that is there twice too."""
    found: list[tuple[str, bytes | None, str]] = []
    data = (machine.read("authorized_keys") or b"").removesuffix(b"\n")
    for line in data.decode("utf-8", "surrogateescape").split("\n") if data else []:
        try:
            found.append((line, *read_key_line(line)))
        except ValueError:
            found.append((line, None, ""))
    return found


def _write_lines(machine: Machine, lines: list[str]) -> None:
    text = "".join(f"{line}\n" for line in lines)
    write(machine, "authorized_keys", text.encode("utf-8", "surrogateescape"))


def _hash(point: bytes) -> str:
    return "SHA256:" + fingerprint(point)


# --- allow ----------------------------------------------------------------------------


def _check_key(machine: Machine, point: bytes, label: str) -> list[bytes]:
    """The other keys of this person."""
    lines = _lines(machine)
    same = [other for _, found, other in lines if found == point]
    if any(other != label for other in same):
        raise Refusal(f"this key is there already, as the key of {same[0]}")
    if len(same) > 1:
        path = machine.file("authorized_keys")
        raise Refusal(f"this key is in {path} {len(same)} times: take the others away")
    keys = [found for _, found, _ in lines if found]
    if not same and len(keys) >= KEYS_MAX:
        raise Refusal(f"{KEYS_MAX} keys are the most a machine takes: remove one first")
    return [key for _, key, other in lines if key and other == label and key != point]


def _agent_is_root(machine: Machine) -> list[str]:
    account = machine.user(machine.agent)
    return sorted(ROOT_GROUPS & machine.groups(account))


class Plan(NamedTuple):
    """What the question says that `allow` will do."""

    user: str
    label: str
    account: struct_passwd | None  # that stays: this person has a key
    old: struct_passwd | None  # without a key: it is closed first
    date: bytes  # on which the one that stays expires, today
    sudo: bool
    word: bool  # the sudo of this machine takes an account that has expired
    ends: bool  # it can be opened by ssh today, and what came in so ends

    @property
    def takes_logins(self) -> bool:
        return self.sudo and not self.word


def _account(machine: Machine, user: str) -> tuple[struct_passwd | None, Made | None]:
    """The one of this name, and its line when `allow` made it."""
    return accounts.find(machine, user), living(machine, read_accounts(machine), user)


def _plan(machine: Machine, label: str, given: argparse.Namespace) -> Plan:
    """Says the whole state that the account will have, and what ends for that."""
    user = "shell-" + label
    account, made = _account(machine, user)
    if account and not made:
        raise Refusal(
            f"{user} is an account of this machine that `allow` did not make: it is "
            "not touched. Ask for a key with another name, or delete that account: "
            f"`userdel -r {user}` deletes its files too"
        )
    has_key = any(key and other == label for _, key, other in _lines(machine))
    old, account = (None, account) if has_key else (account, None)
    accounts.check_home(machine, account)
    if not (account or old):
        accounts.check_group(user)
    had = bool(account) and (
        bool(made and made.sudo) or accounts.has_rule(machine, user)
    )
    if had and given.sudo is None and given.yes:
        raise Refusal(f"{user} has sudo today: say --sudo or --no-sudo with --yes")
    sudo = bool(given.sudo)
    if sudo and not accounts.can_have_sudo(machine):
        raise Refusal("sudo is not installed here: install it, or leave --sudo out")
    word = sudo and accounts.sudo_knows(machine, user)
    opened = account is not None and takes_logins(machine, user)
    date = next(iter(dates_of(machine, user)), CLOSED)
    ends = opened and (word or not sudo)
    plan = Plan(user, label, account, old, date, sudo, word, ends)
    if closes := old or (account if plan.ends else None):
        _check_where(machine, set(), user)
        _check_login(closes)
    if not account:
        accounts.free_number(machine)  # whether there is one
        say(f"Account:  {user}, a new one")
        if old:
            say("          The one that is there has no key, and is closed first, as")
            say("          `remove` does: all that runs under it ends, and its home is")
            say("          put aside, for root alone, when it belongs to that account")
    elif why_not(machine, user):
        say(f"Account:  {user}, which was closed: this opens it again, with its files")
    else:
        say(f"Account:  {user}")
    if sudo:
        say("Sudo:     yes: this person can do anything here, as root")
        if account and not had:
            say("          So can what is already in this account: its start-up files,")
            say("          its programs, whoever put them there")
        if not word:
            say("          The sudo of this machine refuses an account that only the")
            say("          shell opens, so ssh can open this one too: with a key that")
            say("          this person puts in their home, without a passkey. `off`")
            say(f"          does not close that, `{LINK} remove {label}` does")
    elif had:
        say(f"Sudo:     no: {user} has it today, this takes it away")
        if not ends:
            say(
                "          A session that is open keeps what already runs as root there"
            )
    else:
        say("Sudo:     no")
    if account and date != EXPIRED and (day := _day(machine, date)):
        say(f"Date:     {user} ends on {day}, as root wrote it. This takes that")
        say(f"          date away: the end is made with `{LINK} remove {label}`")
    if ends:
        say(f"Sessions: {user} can be opened by ssh today. This closes that: its")
        say("          sessions end, and all that runs under it")
        if had:
            _say_what_root_runs()
    return plan


def _check_same(machine: Machine, user: str, said: struct_passwd | None) -> None:
    """After the question, before anything is changed: somebody can have deleted the
    account meanwhile, or made another one of its name."""
    now = accounts.find(machine, user)
    if (now and now.pw_uid) != (said and said.pw_uid):
        raise Refusal(
            f"the account {user} changed while the question stood, and nothing was "
            "done: type the same command again"
        )


def _day(machine: Machine, date: bytes) -> str:
    """On which an account will expire, empty when it never does, or has."""
    if not date or has_passed(machine, date):
        return ""
    try:
        return str(datetime.date(1970, 1, 1) + datetime.timedelta(int(date)))
    except OverflowError:
        return f"the day {int(date)}"


def _say_what_root_runs() -> None:
    say("          and what it started as root by hand after a login (ssh). A")
    say("          virtual machine or a service that it started goes on")


def _look_again(machine: Machine, mark: Mark) -> None:
    """Before each thing that `allow` gives: what came before it can take longer than
    `off` waits. An uninstaller that has ended took the mark away, and the key of the
    machine too."""
    check_mark(machine, mark)
    if machine.read("machine_key", private=True) is None:
        raise Refusal("the shell was uninstalled meanwhile")


def _give(machine: Machine, plan: Plan, account: struct_passwd, mark: Mark) -> None:
    """`accounts` never says less than what the account can do."""
    user, had = plan.user, accounts.has_rule(machine, plan.user)
    accounts.write_accounts(machine, user, account.pw_uid, plan.sudo or had)
    accounts.close_home(machine, account)
    if not plan.account:
        accounts.take_ranges(machine, user)  # nobody uses the account yet
    _look_again(machine, mark)
    (accounts.take_logins if plan.takes_logins else accounts.expire)(user)
    if plan.sudo:
        accounts.give_sudo(machine, account, plan.word)
    else:
        accounts.take_sudo(machine, user, account.pw_uid)
    if plan.ends:  # a login that is there outlives the date
        _end_sessions(machine, set(), user)
        accounts.end_processes(machine, account)
    _look_again(machine, mark)


def _take_back(machine: Machine, plan: Plan, number: int, had: bool) -> str:
    """What this command gave, and no more. What to say of the account then.

    One that root had closed is closed again: its date is put back. But without its
    rule of sudo, an account is never left open to ssh."""
    user, label, date = plan.user, plan.label, plan.date
    if not had:
        accounts.take_rule(machine, user)
    if not (rule := accounts.has_rule(machine, user)):
        with contextlib.suppress(Unusable):  # an uninstaller took the directory
            accounts.write_accounts(machine, user, number, False)
    if not plan.account or not (rule or has_passed(machine, date)):
        date = EXPIRED
    said = ""
    try:
        accounts.put_date(user, date)
    except Unusable as error:
        said = f"The date of {user} may have changed (chage -l {user}): {error}. "
    if plan.account:
        return said + (
            f"The keys of {label} are as they were: type the same command again"
        )
    return said + (
        f"The account {user} is there, without a key. Type the same command again, or "
        f"`{LINK} remove {label}`; once the shell is uninstalled, `userdel -r {user}`, "
        "which deletes its files too"
    )


def _say_its_name(machine: Machine) -> None:
    """A copy has the name that root wrote for its model."""
    name = read_settings(machine).name
    if name != usual_name(machine):
        say(f"          {name} is written in {machine.file('config')}, and can be the")
        say("          name of the machine that this one is a copy of. To change it,")
        say(f"          and the code with it: `{LINK} on --name NAME`")


def allow(machine: Machine, given: argparse.Namespace) -> int:
    try:
        point, label = read_key_line(given.key.strip())
    except ValueError:
        raise Refusal(
            "this is no key: copy the whole command from the page, quotes included"
        ) from None
    wait_for_installer(machine)
    release = units.check_installation(machine)
    with alone(machine):
        read_settings(machine)  # a mistake there would open nothing
        mark = mark_of(machine)
        check_installer(machine)
        there = machine.read("machine_key", private=True) is not None
        new = not there or read_identity(machine)[1] is not None
        others = [one for one in read_people(machine)[0] if one.point != point]
        # Those of its model, whom a new key would let in too.
        if new and others and why_nobody(machine, others) is None:
            raise Refusal(
                "this machine needs a new key (it is a copy, or its key is gone), and "
                f"others could enter with it: `{LINK} on` first, which shows them"
            )
        more = _check_key(machine, point, label)
        say(f"Key:      {_hash(point)}")
        say(f"Person:   {label}")
        for other in more:
            say(
                f"          {label} has another key, for the same account: {_hash(other)}"
            )
        plan = _plan(machine, label, given)
        if new and others:  # and `on` would refuse
            say("This machine gets a new key. These have a key here too:")
            say_people(machine)
        for group in _agent_is_root(machine):
            say(
                f"Warning:  {machine.agent}, the agent's account, is in the group "
                f"{group}, which is as good as root"
            )
        tries = not machine.is_off()  # else `on` does it
        if tries:
            sudo = {None: "", True: " --sudo", False: " --no-sudo"}[given.sudo]
            command = f"{LINK} allow '{given.key.strip()}'{sudo}"
            check_answer(machine, command, given.yes)
        confirm(
            "Is it the fingerprint that your page shows, and may it enter?", given.yes
        )

        def check() -> None:
            _check_same(machine, plan.user, plan.account or plan.old)

        if tries:
            settle(machine, release, mark, given.yes, check)
        check()
        check_mark(machine, mark)
        keep_on()
        if new:
            new_key(machine)
        if plan.old:
            _close_first(machine, plan.old)
        had = accounts.has_rule(machine, plan.user) and plan.account is not None
        if not plan.account:
            accounts.take_rule(machine, plan.user)  # of one that root deleted
        account = plan.account or accounts.create(machine, plan.user)
        with contextlib.ExitStack() as stack:  # a Ctrl-C comes before the key is
            try:  # written, or after all this
                _give(machine, plan, account, mark)
                stack.enter_context(accounts.not_stopped())
                lines = [line for line, key, _ in _lines(machine) if key != point]
                _write_lines(machine, [*lines, write_key_line(point, label)])
            except (Refusal, Unusable, OSError, KeyboardInterrupt) as error:
                with accounts.not_stopped():
                    left = _take_back(machine, plan, account.pw_uid, had)
                why = str(error) or "stopped before its end"
                raise Unusable(f"{why}. {left}") from None
        if machine.is_off():
            say(f"The key is there. The shell is off: `{LINK} on` brings it back.")
        else:
            try:
                turn_on(machine, release)
            except (Refusal, Unusable, OSError, KeyboardInterrupt) as error:
                raise Unusable(
                    f"{str(error) or 'stopped before its end'}. The key of {label} is "
                    "there all the same, and opens where the shell listens already. "
                    f"`{LINK} on` finishes this, `{LINK} remove {label}` takes it back"
                ) from None
            say(f"{label} can enter.")
        say_machine(machine)
        if new and (there or others):
            _say_its_name(machine)
    return 0


# --- remove ---------------------------------------------------------------------------


class Whom(NamedTuple):
    label: str  # empty: a session that is being opened does not say it yet
    gone: set[str]  # the fingerprints of the keys that go
    last: bool  # no key of this person stays


def _places(machine: Machine) -> list[dict[str, str]]:
    if not os.path.isdir(machine.run):
        return []  # nothing listened since the machine started
    return Places(machine.run, machine.top, machine.root).sessions()


def _is_unfinished(machine: Machine, user: str) -> bool:
    """Of somebody who has no key, and no account that `allow` made: whether there is
    something to do all the same. A `remove` that failed is typed again."""
    if accounts.has_rule(machine, user):
        return True
    if any(place.get("user") == user for place in _places(machine)):
        return True
    return not any(key for _, key, _ in _lines(machine)) and units.is_listening()


def _is_ours(machine: Machine, user: str) -> bool:
    return living(machine, read_accounts(machine), user) is not None


def _whom(machine: Machine, text: str) -> Whom:
    keys = [(fingerprint(key), label) for _, key, label in _lines(machine) if key]
    if PERSON.fullmatch(text):
        gone, user = {key for key, label in keys if label == text}, "shell-" + text
        if (
            not gone
            and not _is_ours(machine, user)
            and not _is_unfinished(machine, user)
        ):
            raise Refusal(f"nobody is called {text} here: `{LINK} list` says who is")
        return Whom(text, gone, True)
    hashed = text.removeprefix("SHA256:")
    try:
        wanted = from_base64url(hashed)
    except ValueError:
        wanted = b""
    if len(wanted) != 32:
        raise Refusal("this is neither a name nor a fingerprint")
    found = {label for key, label in keys if key == hashed}
    if not found:  # a `remove` took it away, and what it opened did not end
        found = {
            place.get("user", "").removeprefix("shell-")
            for place in _places(machine)
            if place.get("key") == hashed
        }
        found = found - {""} or found  # another session with it says for whom
    if not found:
        raise Refusal(f"no key here has this fingerprint: `{LINK} list` says who has")
    if len(found) > 1:
        raise Refusal(f"it is the key of {' and '.join(sorted(found))}: remove by name")
    [label] = found
    return Whom(
        label, {hashed}, all(key == hashed for key, one in keys if one == label)
    )


def _is_theirs(place: dict[str, str], gone: set[str], user: str | None) -> bool:
    return place.get("key") in gone or place.get("user", "") == user


def _check_login(account: struct_passwd) -> None:
    """The same for a login that is not a session of ours."""
    try:
        ends = accounts.runs_us(account)
    except OSError:
        ends = True
    if ends:
        raise Refusal(
            f"this is typed in a login of {account.pw_name}, which it would end before "
            "all is done: type it from another account, or the machine's console"
        )


def _check_where(machine: Machine, gone: set[str], user: str | None) -> None:
    """Typed in a session that it ends, `remove` would end with it, before the account
    is closed. When it cannot be told whose session this is, it can be that one."""
    try:
        ours = units.ours(machine)
        if ours is None:
            return
        pid = units.main_pid(ours)
        mine = [place for place in _places(machine) if place.get("pid") == pid]
    except (Unusable, OSError):
        mine = []
    if not mine or any(_is_theirs(place, gone, user) for place in mine):
        raise Refusal(
            "this is typed in a session that it would end, before all is done: type "
            "it from another login, ssh or the machine's console"
        )


def _end_sessions(machine: Machine, gone: set[str], user: str | None) -> None:
    """Those opened with one of these keys, or in this account, being opened
    included: a place says its key before the program reads `authorized_keys`,
    which is written by now. So one of the two sees the other.

    One that is being opened with a key that nobody has goes too: typed again with the
    name alone, `remove` does not know the key any more."""
    if not os.path.isdir(machine.run):
        return
    known = {fingerprint(key) for _, key, _ in _lines(machine) if key}

    def theirs() -> set[str]:
        return {
            place.get("pid", "")
            for place in _places(machine)
            if _is_theirs(place, gone, user)
            or ("user" not in place and place.get("key") not in known)
        }

    pids = theirs()
    names = [name for name in units.instances() if units.main_pid(name) in pids]
    many, left = units.end_sessions(only=names)
    say(f"Sessions ended: {many - len(left)}")
    if left:
        raise Unusable(f"{left[0]} does not end: `systemctl status {left[0]}`")
    until = time.monotonic() + PLACE_LIMIT  # one that no unit has can be ending
    while (still := pids & theirs()) and time.monotonic() < until:
        time.sleep(0.1)
    if still:
        pid = min(still)
        raise Unusable(
            f"a session of theirs has no unit: `ps -fp {pid}` says what it is"
        )


Step = tuple[Callable[..., object], tuple[object, ...]]


def _close_account(machine: Machine, account: struct_passwd, purge: bool) -> list[Step]:
    """What it can start, what runs, and what it can have started meanwhile: then
    nobody is there to change the home."""
    user, both = account.pw_name, (machine, account)
    return [
        (accounts.lock, both),
        (accounts.take_sudo, (machine, user, account.pw_uid)),
        (accounts.end_jobs, both),
        (accounts.end_processes, both),
        (accounts.end_jobs_again, both),
        (accounts.delete_home if purge else accounts.put_home_aside, both),
        (accounts.delete_account, both),
        (accounts.name_mailbox, both),
    ]


# These need all that comes before them.
LAST = (
    accounts.delete_home,
    accounts.put_home_aside,
    accounts.delete_account,
    accounts.name_mailbox,
)


def _close_first(machine: Machine, account: struct_passwd) -> None:
    steps: list[Step] = [(_end_sessions, (machine, set(), account.pw_name))]
    if wrong := _do(steps + _close_account(machine, account, False)):
        raise Unusable(
            f"the account that is there is not closed: {'. '.join(wrong)}. Look at "
            "that, then type the same command again"
        )


def _stop_without_keys(machine: Machine) -> None:
    if not any(key for _, key, _ in _lines(machine)):
        units.stop_listening()
        say("Nobody has a key here any more: the shell does not listen.")


def _do(steps: list[Step]) -> list[str]:
    """What went wrong. One that fails does not keep the others from being done, but
    for the `LAST`. A text that one gives back is said."""
    wrong: list[str] = []
    for step, values in steps:
        if wrong and step in LAST:
            continue
        try:
            note = step(*values)
        except Exception as error:  # one that nobody thought of too
            wrong.append(str(error) or type(error).__name__)
        else:
            if isinstance(note, str):
                say(note)
    return wrong


def _say_what_stays(machine: Machine, label: str, sudo: bool) -> None:
    user = f"shell-{label}"
    if takes_logins(machine, user):
        say(f"ssh is an open door of {user}: a key in its home opens it, without a")
        say("passkey, and whoever had that one can have put a key there.")
    say(f"What was left in {user} with that key stays too. If that key was lost")
    say("or stolen, take the account away, then let this person in again:")
    say(f"    {LINK} remove {label}")
    for line, key, other in _lines(machine):
        if key and other == label:
            say(f"    {LINK} allow '{line}'{' --sudo' * sudo}")


def _remove(machine: Machine, given: argparse.Namespace) -> int:
    label, gone, last = _whom(machine, given.whom)
    user = "shell-" + label
    made = living(machine, read_accounts(machine), user)
    account: struct_passwd | None = None
    stays: list[str] = []
    try:
        account = accounts.find(machine, user) if last and made else None
    except Unusable as error:  # the key and the rule of sudo go all the same
        stays.append(f"{error}. `userdel` the one that should not have it")
    rule = last and accounts.has_rule(machine, user)
    sudo = account and made and (made.sudo or rule)
    if given.purge and not last:
        raise Refusal(f"--purge goes with the last key: `{LINK} remove {label}`")
    ends = user if last else None
    _check_where(machine, gone, ends)
    if account:
        _check_login(account)
    for key in sorted(gone):
        say(f"Key:      SHA256:{key}")
    say(f"Person:   {label or 'not known yet, this one is being opened'}")
    if account:
        home = "deleted" if given.purge else "put aside, for root alone"
        say(f"Account:  {user} is deleted, with all that runs under it")
        if sudo:
            _say_what_root_runs()
        say(f"          Its home, {account.pw_dir}, is {home}")
        say(f"          (when it belongs to {user}: any other one stays as it is)")
    elif not last:
        say(f"Account:  {user} stays: this person has another key")
    for why in stays:
        say(f"Account:  not touched: {why}")
    confirm("Take this away, and end the sessions opened with it?", given.yes)
    if account:
        _check_same(machine, user, account)
    # The key is gone soon: by then only the name says who is meant, or, for one key
    # of two, the session that was opened with it.
    whom = label if label and last else f"SHA256:{min(gone)}"
    again = f"{LINK} remove {whom}{' --purge' * given.purge}"
    try:
        keep_on()
        lines = _lines(machine)
        kept = [
            line for line, key, _ in lines if not key or fingerprint(key) not in gone
        ]
        _write_lines(machine, kept)
        steps: list[Step] = [(_end_sessions, (machine, gone, ends))]
        if account:
            steps += _close_account(machine, account, given.purge)
        elif rule:  # the account is gone, or another one has its name
            steps.append((accounts.take_rule, (machine, user)))
        steps.append((_stop_without_keys, (machine,)))
        wrong = _do(steps)
    except (Unusable, OSError) as error:
        wrong = [str(error)]
    except KeyboardInterrupt:
        wrong = ["This was stopped before its end."]
    wrong += stays
    if sudo:
        say(f"{user} had sudo: what this person changed as root stays. The recordings")
        say(f"say what it was, and `{LOG}` says when they were here.")
    if made and not last:
        _say_what_stays(machine, label, made.sudo)
    for text in wrong:
        say(text)
    say(f"It is not finished. Look at that, then type: {again}" if wrong else "Done.")
    return 1 if wrong else 0


def remove(machine: Machine, given: argparse.Namespace) -> int:
    with alone(machine):
        return _remove(machine, given)


def say_not_closed(machine: Machine) -> None:
    """An account of ours that nobody has a key for: `allow` or `remove` was stopped
    before its end, or somebody took the key out by hand. And one that something else
    than the shell can open, though `allow` did not let it."""
    with_key = {one.user for one in read_people(machine)[0]}
    made = read_accounts(machine)
    for user in sorted({one.user for one in made}):
        there = living(machine, made, user) is not None
        rule = accounts.has_rule(machine, user)
        if user not in with_key and (there or rule):
            what = " and ".join(["is there"] * there + ["has its rule of sudo"] * rule)
            say(f"  {user} {what}, and no key is for it. This closes it:")
            say(f"      {LINK} remove {user.removeprefix('shell-')}")
        elif there and takes_logins(machine, user):
            label = user.removeprefix("shell-")
            day = _day(machine, max(dates_of(machine, user)))
            if accounts.takes_logins_for_sudo(machine, user):
                say(f"  {user} can be opened by ssh too: `allow` let it, for its sudo.")
                say(f"  `off` does not close that: `{LINK} remove {label}` does")
                continue
            if day:
                say(
                    f"  {user} ends on {day}, as root wrote it: until then ssh can open"
                )
                say("  it too. An end is made on that day, with")
                say(f"      {LINK} remove {label}")
                say("  and this closes ssh now, and takes that date away:")
            else:
                say(f"  {user} can be opened by ssh too: its date was changed. This")
                say("  closes that, but for the sessions that are open:")
            say(f"      {SUDO}usermod --expiredate {EXPIRED.decode()} {user}")
