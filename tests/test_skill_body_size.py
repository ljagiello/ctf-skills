"""Keep every SKILL.md body small enough for skill loaders to read in full.

Antigravity loads only the first 24,000 bytes of a SKILL.md body (the text
after the YAML frontmatter) and silently drops the rest, so any section past
that point never reaches the agent. Longer material belongs in the skill's
reference files, linked from SKILL.md.
"""

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MAX_BODY_BYTES = 24_000


def _body_bytes(text: str) -> int:
    """Return the UTF-8 size of the text after the closing frontmatter marker."""
    lines = text.splitlines(keepends=True)
    if lines and lines[0].strip() == "---":
        for i, line in enumerate(lines[1:], start=1):
            if line.strip() == "---":
                return len("".join(lines[i + 1 :]).encode("utf-8"))
    return len(text.encode("utf-8"))


class TestSkillBodySize(unittest.TestCase):
    def test_skill_bodies_fit_loader_limit(self):
        skills = sorted(p.parent for p in REPO_ROOT.glob("*/SKILL.md"))
        self.assertGreater(len(skills), 0, "No SKILL.md files found")
        for skill_dir in skills:
            text = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
            size = _body_bytes(text)
            with self.subTest(skill=skill_dir.name):
                self.assertLessEqual(
                    size,
                    MAX_BODY_BYTES,
                    f"{skill_dir.name}/SKILL.md body is {size} bytes; only the "
                    f"first {MAX_BODY_BYTES} are loaded. Move one-liner "
                    f"sections into {skill_dir.name}/field-notes.md and "
                    f"link it from SKILL.md (see CONTRIBUTING.md).",
                )


if __name__ == "__main__":
    unittest.main()
