"""Fail on ast-grep findings that are not in the baseline file.

Reads `ast-grep scan --json=compact` on stdin. A baseline line is
`<rule id><TAB><file><TAB><first line of the matched text>`, so an entry
survives edits elsewhere in the file. Run with --write to rewrite the baseline
from the current findings. Lines starting with `#` are comments.
"""

import json
import sys

HEADER = "# Accepted ast-grep findings: <rule id><TAB><file><TAB><first line>. Rewrite with make conventions-baseline.\n"


def key(match):
    text = match["text"].splitlines()[0].strip() if match["text"] else ""
    return f"{match['ruleId']}\t{match['file']}\t{text}"


def main():
    path = sys.argv[1]
    found = [key(m) for m in json.load(sys.stdin)]
    if "--write" in sys.argv[2:]:
        with open(path, "w") as out:
            out.write(HEADER + "".join(f"{line}\n" for line in sorted(found)))
        print(f"wrote {len(found)} entries to {path}")
        return 0
    with open(path) as baseline:
        known = {line.rstrip("\n") for line in baseline if line.strip() and not line.startswith("#")}
    new = [line for line in found if line not in known]
    for line in new:
        print(f"new violation: {line}")
    print(f"ast-grep: {len(found)} findings, {len(found) - len(new)} baselined, {len(new)} new")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
