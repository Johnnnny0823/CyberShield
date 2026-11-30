"""CI guard: the frozen research rules and fixtures must not drift from the HOLDOUT_FREEZE record.

Checks (read-only, no network, no database):
  1. the current rule files hash to the frozen rules_version (holdout.py's files and order, CRLF-normalised),
  2. the registry's holdout_freeze block and docs/HOLDOUT_FREEZE.md state that same value,
  3. the rule files at the frozen git tag hash to that value too (tag not moved or rewritten),
  4. the versioned v1 datasets are byte-identical to the frozen tag.

Exit 0 when consistent, 1 otherwise. Needs the freeze tag locally (CI: checkout with fetch-depth 0).

  uv run python scripts/check_research_freeze.py
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REGISTRY = REPO_ROOT / "fixtures/datasets/external_registry.json"
FREEZE_DOC = REPO_ROOT / "docs/HOLDOUT_FREEZE.md"
sys.path.insert(0, str(REPO_ROOT / "backend" / "experiments"))
from holdout import RULE_FILES as _RULE_PATHS  # noqa: E402 - single source of the hashed files and their order

RULE_FILES = [p.relative_to(REPO_ROOT).as_posix() for p in _RULE_PATHS]
FROZEN_DATASETS = ["fixtures/datasets/ai_tools_v1.json", "fixtures/datasets/phishing_zh_v1.jsonl"]


def git_show(ref: str, path: str) -> bytes:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", "-c", f"safe.directory={REPO_ROOT.as_posix()}", "show", f"{ref}:{path}"],  # noqa: S607
        cwd=REPO_ROOT,
        capture_output=True,
        check=True,
    ).stdout


def rules_hash(read) -> str:
    # The frozen value was computed over Windows working-tree bytes (CRLF), while git stores these files as LF
    # (.gitattributes eol=lf), so a fresh checkout hashes differently. Normalise to CRLF so the check compares
    # content, independent of how the checkout wrote line endings. (Reported, not changed: HOLDOUT_FREEZE stays.)
    h = hashlib.sha256()
    for f in RULE_FILES:
        h.update(read(f).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    return h.hexdigest()[:16]


def main() -> int:
    freeze = json.loads(REGISTRY.read_text(encoding="utf-8"))["holdout_freeze"]
    frozen, tag = freeze["rules_version"], freeze["git_tag"]
    errors = []

    current = rules_hash(lambda f: (REPO_ROOT / f).read_bytes())
    if current != frozen:
        errors.append(
            f"rule files hash to {current}, frozen value is {frozen} (rules must not change during the freeze)"
        )
    if frozen not in FREEZE_DOC.read_text(encoding="utf-8"):
        errors.append(f"{FREEZE_DOC.name} does not mention the registry's rules_version {frozen}")
    try:
        at_tag = rules_hash(lambda f: git_show(tag, f))
        if at_tag != frozen:
            errors.append(f"rule files at tag {tag} hash to {at_tag}, not {frozen} (tag moved?)")
        for f in FROZEN_DATASETS:
            if git_show(tag, f).replace(b"\r\n", b"\n") != (REPO_ROOT / f).read_bytes().replace(b"\r\n", b"\n"):
                errors.append(f"{f} differs from tag {tag}")
    except subprocess.CalledProcessError as e:
        errors.append(f"cannot read tag {tag}: {e.stderr.decode(errors='replace').strip()}")

    for e in errors:
        print(f"FREEZE VIOLATION: {e}")
    if not errors:
        print(
            f"research freeze OK: rules_version {frozen} (tag {tag}), {len(FROZEN_DATASETS)} frozen datasets unchanged"
        )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
