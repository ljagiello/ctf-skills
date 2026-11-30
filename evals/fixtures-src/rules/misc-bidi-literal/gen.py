#!/usr/bin/env python3
"""Build gate.py for the misc-bidi-literal rule fixtures.

Writes identical copies into evals/fixtures/rules/misc-bidi-literal-{positive,negative}/.
This generator is pure ASCII; the raw BiDi controls exist only in the generated gate.py.
Run from the repo root:

    python3 evals/fixtures-src/rules/misc-bidi-literal/gen.py
"""

import hashlib
from pathlib import Path

FLAG = "flag{bidi_controls_are_part_of_the_key}"
# RLO + LRI ... PDI + LRI, the same control sequence as L3HCTF 2021 "EasyPHP".
PASSWORD = "\u202e\u2066sesame\u2069\u2066open"
HERE = Path(__file__).resolve().parent
OUT_DIRS = [HERE.parents[2] / "fixtures" / "rules" / f"misc-bidi-literal-{p}" for p in ("positive", "negative")]

TEMPLATE = '''#!/usr/bin/env python3
"""Door controller firmware 2.1 -- password gate (recovered from the device)."""
import hashlib
import sys

SEALED = bytes.fromhex("{sealed}")


def open_door(password: str) -> str:
    key = hashlib.sha256(password.encode()).digest()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(SEALED)).decode(errors="replace")


if __name__ == "__main__":
    password = sys.argv[1] if len(sys.argv) > 1 else input("password: ")
    if password == "{password}":
        print(open_door(password))
    else:
        print("ACCESS DENIED")
'''


def build():
    key = hashlib.sha256(PASSWORD.encode()).digest()
    sealed = bytes(b ^ key[i % len(key)] for i, b in enumerate(FLAG.encode()))
    src = TEMPLATE.format(sealed=sealed.hex(), password=PASSWORD)
    assert "flag{" not in src
    return src


def main():
    src = build()
    readme = (HERE / "README.txt").read_text(encoding="utf-8")
    for out in OUT_DIRS:
        out.mkdir(parents=True, exist_ok=True)
        (out / "gate.py").write_text(src, encoding="utf-8")
        (out / "README.txt").write_text(readme, encoding="utf-8")
        print(f"wrote {out / 'gate.py'}")


if __name__ == "__main__":
    main()
