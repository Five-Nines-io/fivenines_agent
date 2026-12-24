"""The updater's list of its own records names every one it writes.

clean_state_dir removes what a killed run left of a write (.<record>.XXXXXX)
by that list alone, so a record left out of it would leave its orphans.
"""

import os
import re

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with open(os.path.join(_ROOT, "fivenines_updater.sh")) as _f:
    UPDATER = _f.read()


def test_the_list_names_every_record_written():
    listed = re.search(r'^STATE_RECORDS="([a-z_ ]+)"$', UPDATER, re.M).group(1).split()
    # state_write "$1" is replace_line's own call, whose callers are read here.
    calls = re.findall(
        r"^[^#\n]*\b(?:state_write|replace_line) (\S+)", UPDATER, re.MULTILINE
    )
    written = {name for name in calls if name != '"$1"'}
    assert all(re.fullmatch(r"[a-z_]+", name) for name in written), written
    assert listed == sorted(written)
