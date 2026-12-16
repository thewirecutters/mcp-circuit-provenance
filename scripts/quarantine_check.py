#!/usr/bin/env python3
"""
scripts/quarantine_check.py — Automated Gate G-05 Pre-Commit Sanitization Filter.
Blocks commits if any quarantined tokens appear anywhere in the repository.
"""
import pathlib
import re
import sys

FORBIDDEN_PATTERNS = [
    r"\b70627(?:-V)?\b",
    r"\bObsidian\s+Phoenix\b",
    r"\briver\s+bleed\b",
    r"\bmoon\s+is\s+still\s+orange\b",
    r"\bSovereign\s+Pledge\b",
    r"\blatent\s+space\s+surgery\b",
    r"\bCOMT\s+Val/Val\b",
    r"\bDMN-ECN\b",
    r"\bDark\s+Triad\b",
    r"\bDirective\s+(?:[1-9]|1[0-3])\b",
]

COMBINED_REGEX = re.compile("|".join(FORBIDDEN_PATTERNS), re.IGNORECASE)
SKIP_FILES = {"quarantine_check.py"}


def main() -> int:
    repo_root = pathlib.Path(".").resolve()
    violations = []

    for path in repo_root.rglob("*"):
        if not path.is_file() or path.name in SKIP_FILES or ".git" in path.parts:
            continue
        if path.suffix not in {
            ".py", ".rs", ".toml", ".md", ".v", ".c", ".h", ".cst", ".txt", ".json", ".yaml", ".yml"
        }:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        for line_no, line in enumerate(text.splitlines(), start=1):
            match = COMBINED_REGEX.search(line)
            if match:
                violations.append(
                    f"{path.relative_to(repo_root)}:{line_no}: forbidden token '{match.group(0)}'"
                )

    if violations:
        print("GATE G-05 FAILED — Quarantined tokens detected in repository:", file=sys.stderr)
        for v in violations:
            print(f"  [BLOCKED] {v}", file=sys.stderr)
        return 1

    print("GATE G-05 PASSED — Repository is 100% clean of quarantined lore tokens.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
