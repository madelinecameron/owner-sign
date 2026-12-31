"""Fail on ast-grep findings that are not in the baseline file.

Reads `ast-grep scan --json=compact` on stdin. A baseline line is
`<rule id><TAB><file><TAB><matched text as a JSON string>`, so an entry
survives edits elsewhere in the file. Each finding needs its own line: the
check fails when a key occurs more often now than in the baseline. Run with
--write to rewrite the baseline from the current findings. Lines starting with
`#` are comments.
"""

import json
import sys
from collections import Counter

HEADER = "# Accepted ast-grep findings, one line each: <rule id><TAB><file><TAB><matched text as JSON>. Rewrite with make conventions-baseline.\n"


def key(match):
    return f"{match['ruleId']}\t{match['file']}\t{json.dumps(match['text'].strip())}"


def main():
    path = sys.argv[1]
    found = Counter(key(m) for m in json.load(sys.stdin))
    total = sum(found.values())
    if "--write" in sys.argv[2:]:
        with open(path, "w") as out:
            out.write(HEADER + "".join(f"{line}\n" for line in sorted(found.elements())))
        print(f"wrote {total} entries to {path}")
        return 0
    with open(path) as baseline:
        known = Counter(line.rstrip("\n") for line in baseline if line.strip() and not line.startswith("#"))
    new = found - known
    for line in sorted(new.elements()):
        print(f"new violation: {line}")
    count = sum(new.values())
    print(f"ast-grep: {total} findings, {total - count} baselined, {count} new")
    return 1 if count else 0


if __name__ == "__main__":
    sys.exit(main())
