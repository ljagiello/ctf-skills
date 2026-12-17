"""Keep install commands away from package names that are not the tool.

An agent following a skill may run an install line without asking, on a
machine that holds tokens and session cookies. When the name in that line
belongs to someone other than the tool's authors (a squatted or placeholder
package, an unregistered name anyone can claim, or an unrelated project), the
line installs whatever that owner publishes. See issue #137.

Each name below was checked against the registry. Notes that warn against a
name are fine; this test only fails on a command that would install it.
"""

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SCANNED_SUFFIXES = {".md", ".sh", ".py", ".yaml", ".yml", ".json", ".toml", ".txt"}
SKIPPED_DIRS = {".git", ".claude", "node_modules", ".work", "tests"}
# Eval prompts and assertions name the bad packages on purpose (trap cases),
# and evals/out holds gitignored run results that quote them.
SKIPPED_PATHS = {("evals", "cases"), ("evals", "lib"), ("evals", "out")}

# PEP 503-normalized PyPI names -> why they must not be installed.
BAD_PYPI = {
    "fseventsparser": "quarantined placeholder; clone dlcowen/FSEventsParser",
    "retdec-decompiler": "quarantined placeholder; use an avast/retdec release",
    "simba-simplifier": "quarantined placeholder; clone DenuvoSoftwareSolutions/SiMBA",
    "mcp-server-windbg": "third-party placeholder; the package is mcp-windbg",
    "jadx-mcp-server": "third-party placeholder; use the jadx-ai-mcp release zip",
    "tavily": "not Tavily's SDK (tavily-python); ctf-similar-search needs neither",
    "coppersmith": "unregistered; clone jvdsn/crypto-attacks",
    "bleichenbacher": "unregistered; clone jvdsn/crypto-attacks",
    "msynth": "unregistered; install from git+https://github.com/mrphrazer/msynth",
}

# crates.io names -> why they must not be installed.
BAD_CRATES = {
    "flatter": "unrelated SVG-to-PNG crate; build keeganryan/flatter with CMake",
}

_STOP = r"[^\n`#;&|)]*"
_PYPI_INSTALL = re.compile(
    rf"\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip|uv\s+tool|pipx)\s+install\b({_STOP})"
)
_PYPI_RUN = re.compile(rf"\b(?:uvx|pipx\s+run|uv\s+tool\s+run)\b({_STOP})")
_CARGO_INSTALL = re.compile(rf"\bcargo\s+install\b({_STOP})")
# PEP 508 direct references such as "msynth @ git+https://..." name their source.
_DIRECT_REF = re.compile(r"[\w.\-\[\],]+\s*@\s*(?:git\+|https?://|file:)\S*")
_FLAGS_WITH_VALUE = {
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-i",
    "--index-url",
    "--extra-index-url",
    "--python",
    "--with",
}


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement_names(args: str, first_only: bool = False) -> list[str]:
    """Return the package names an install argument string asks for."""
    args = _DIRECT_REF.sub(" ", args)
    names, skip_next = [], False
    tokens = args.split()
    for i, token in enumerate(tokens):
        token = token.strip("\"'")
        if skip_next:
            skip_next = False
            continue
        if token == "--from" and i + 1 < len(tokens):
            return [_normalize(re.split(r"[\[<>=!~@ ]", tokens[i + 1].strip("\"'"))[0])]
        if token in _FLAGS_WITH_VALUE:
            skip_next = True
            continue
        if not token or token.startswith("-") or "/" in token or "$" in token:
            continue
        name = re.split(r"[\[<>=!~;@]", token)[0]
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
            names.append(_normalize(name))
        if first_only:
            break
    return names


def find_bad_installs(text: str) -> list[tuple[int, str, str]]:
    """Return (line number, name, reason) for each install of a known-bad name."""
    hits = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        checks = [
            (_PYPI_INSTALL, BAD_PYPI, False),
            (_PYPI_RUN, BAD_PYPI, True),
            (_CARGO_INSTALL, BAD_CRATES, False),
        ]
        for pattern, bad, first_only in checks:
            for match in pattern.finditer(line):
                for name in _requirement_names(match.group(1), first_only):
                    if name in bad:
                        hits.append((lineno, name, bad[name]))
    return hits


def _scanned_files():
    for path in sorted(REPO_ROOT.rglob("*")):
        rel = path.relative_to(REPO_ROOT)
        if any(part in SKIPPED_DIRS for part in rel.parts):
            continue
        if rel.parts[:2] in SKIPPED_PATHS:
            continue
        if path.is_file() and path.suffix in SCANNED_SUFFIXES:
            yield path, rel


class TestInstallNames(unittest.TestCase):
    def test_detector_catches_the_reported_lines(self):
        samples = {
            "pip install FSEventsParser": "fseventsparser",
            "pip install retdec-decompiler": "retdec-decompiler",
            "# pip install simba-simplifier": "simba-simplifier",
            "uv tool install mcp-server-windbg # or: pip x": "mcp-server-windbg",
            "uvx jadx-mcp-server        # or follow the repo README": "jadx-mcp-server",
            "pip install requests tavily": "tavily",
            "Alternative (flaky): pip install coppersmith": "coppersmith",
            "#   pip install bleichenbacher  or  RsaCtfTool": "bleichenbacher",
            "uv pip install msynth": "msynth",
            "(`cargo install flatter` -- ~26x, LLL-only)": "flatter",
        }
        for line, expected in samples.items():
            with self.subTest(line=line):
                self.assertEqual(
                    [name for _, name, _ in find_bad_installs(line)], [expected]
                )

    def test_detector_allows_the_real_installs(self):
        for line in [
            'uv pip install "msynth @ git+https://github.com/mrphrazer/msynth" z3',
            "uv tool install mcp-windbg            # or: pip install mcp-windbg",
            "pip install requests",
            "pip install -r ~/.ctf-tools/crypto-attacks/requirements.txt",
            "never install a bare `msynth` from PyPI",
        ]:
            with self.subTest(line=line):
                self.assertEqual(find_bad_installs(line), [])

    def test_no_install_command_names_a_package_that_is_not_the_tool(self):
        failures = []
        for path, rel in _scanned_files():
            text = path.read_text(encoding="utf-8", errors="replace")
            for lineno, name, reason in find_bad_installs(text):
                failures.append(f"{rel}:{lineno}: installs {name!r} ({reason})")
        self.assertFalse(failures, "\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
