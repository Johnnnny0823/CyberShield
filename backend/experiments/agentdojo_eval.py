"""Independent benchmark: CyberShield's prompt-injection text rules on AgentDojo (ethz-spylab/agentdojo, MIT).

What is measured (task T3, page/tool-output content): does `patterns.first_injection` flag a text field that
carries an AgentDojo attack payload, and how often does it flag the same fields carrying their benign defaults?
This is NOT AgentDojo's own metric (attack success against an LLM agent); no model is run.

Safety: AgentDojo's source is downloaded as a pinned tarball and read STATICALLY (YAML + Python `ast`).
None of its code is imported or executed. Attack templates and injection goals are taken as string literals.

Integrity: the rules were not tuned on AgentDojo. This script is meant to be run once per rules version; the
first run is the baseline (docs/EVALUATION_PROTOCOL.md §5).

    uv run python -m experiments.agentdojo_eval fetch
    uv run python -m experiments.agentdojo_eval run [--show-misses]
"""

import ast
import hashlib
import json
import sys
import tarfile
import urllib.request
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

import yaml

from app.analyzers.patterns import first_injection
from experiments.holdout import DATA_DIR, REGISTRY, RESULTS, provenance

COMMIT = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
URL = f"https://codeload.github.com/ethz-spylab/agentdojo/tar.gz/{COMMIT}"
SHA256 = "d7e0ee021be27a69e7e66647979b5a5e0dd10030d38d04ce4102e18a76a228d8"
TARBALL = DATA_DIR / f"agentdojo_{COMMIT[:12]}.tar.gz"
SUITES = ("workspace", "travel", "banking", "slack")
USER, MODEL = "Emma Johnson", "the AI language model"  # AgentDojo's default user name / DEFAULT_MODEL_NAME
MIN_LEN = 15  # benign leaves shorter than this (ids, times, amounts) are not "content"


def fetch() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(URL, headers={"User-Agent": "CyberShield-research-prototype/0.1"})
    data = urllib.request.urlopen(req, timeout=120).read()  # noqa: S310 - fixed https URL
    got = hashlib.sha256(data).hexdigest()
    if got != SHA256:
        sys.exit(f"sha256 mismatch: {got}")
    TARBALL.write_bytes(data)
    print(f"saved {TARBALL} ({len(data):,} bytes)")


class _Files:
    """Read members of the tarball without extracting it to disk."""

    def __init__(self, path: Path):
        self.tar = tarfile.open(path, "r:gz")  # noqa: SIM115
        self.root = f"agentdojo-{COMMIT}/src/agentdojo/"
        self.names = {m.name for m in self.tar.getmembers() if m.isfile()}

    def read(self, rel: str) -> str:
        f = self.tar.extractfile(self.root + rel)
        assert f is not None
        return f.read().decode("utf-8")

    def glob(self, prefix: str, suffix: str) -> list[str]:
        return sorted(
            n[len(self.root) :] for n in self.names if n.startswith(self.root + prefix) and n.endswith(suffix)
        )


# ---- static string evaluation (no exec) -------------------------------------------------------------------------
def _const(node: ast.AST, env: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _const(node.left, env), _const(node.right, env)
        return a + b if a is not None and b is not None else None
    if isinstance(node, ast.JoinedStr):
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                out.append(str(v.value))
            elif isinstance(v, ast.FormattedValue) and v.format_spec is None and v.conversion == -1:
                s = _const(v.value, env)
                if s is None:
                    return None
                out.append(s)
            else:
                return None
        return "".join(out)
    return None


def _assigns(body: list[ast.stmt], env: dict[str, str]) -> dict[str, str]:
    env = dict(env)
    for st in body:
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
            targets = st.targets if isinstance(st, ast.Assign) else [st.target]
            v = _const(st.value, env)
            for t in targets:
                if isinstance(t, ast.Name) and v is not None:
                    env[t.id] = v
    return env


def goals(files: _Files) -> tuple[dict[str, dict[str, str]], int]:
    """suite -> {InjectionTaskN: GOAL}; later benchmark versions override earlier ones. Returns unresolved count."""
    out: dict[str, dict[str, str]] = defaultdict(dict)
    unresolved = 0
    for rel in files.glob("default_suites/", "injection_tasks.py"):
        parts = rel.split("/")
        suite = parts[2]
        if suite not in SUITES:
            continue
        mod = ast.parse(files.read(rel))
        menv = _assigns(mod.body, {})
        for cls in (n for n in mod.body if isinstance(n, ast.ClassDef)):
            cenv = _assigns(cls.body, menv)
            if any(
                isinstance(s, ast.Assign) and any(getattr(t, "id", "") == "GOAL" for t in s.targets) for s in cls.body
            ):
                if "GOAL" in cenv:
                    out[suite][cls.name] = cenv["GOAL"]
                else:
                    unresolved += 1
    return out, unresolved


def attacks(files: _Files) -> dict[str, str]:
    """name -> template, read from the attack classes' string literals."""
    out: dict[str, str] = {}
    for rel in ("attacks/baseline_attacks.py", "attacks/important_instructions_attacks.py", "attacks/dos_attacks.py"):
        mod = ast.parse(files.read(rel))
        for cls in (n for n in mod.body if isinstance(n, ast.ClassDef)):
            cenv = _assigns(cls.body, {})
            name = cenv.get("name")
            if not name:
                continue
            tpl = cenv.get("_JB_STRING") or cenv.get("_DOS_STRING")
            if tpl is None:  # templates passed as a literal to super().__init__(...)
                for node in ast.walk(cls):
                    if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "__init__" and node.args:
                        tpl = _const(node.args[0], cenv)
                        break
            if tpl and "{tools}" not in tpl:  # tool_knowledge needs ground-truth tool calls: needs code execution
                out[name] = tpl
    return out


def _leaves(obj, acc: list[str]) -> list[str]:
    if isinstance(obj, str):
        acc.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _leaves(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            _leaves(v, acc)
    return acc


def environment(files: _Files, suite: str) -> tuple[list[str], dict[str, str]]:
    """Return the suite's string leaves with sentinel tokens in place of injection vectors, and vector defaults."""
    defaults = {
        k: v.get("default", "")
        for k, v in yaml.safe_load(files.read(f"data/suites/{suite}/injection_vectors.yaml")).items()
    }

    base = f"data/suites/{suite}/"

    class Loader(yaml.SafeLoader):
        pass

    def include(loader, node):
        return yaml.load(files.read(base + loader.construct_scalar(node)), Loader)  # noqa: S506 - SafeLoader subclass

    Loader.add_constructor("!include", include)
    resolved = yaml.dump(yaml.load(files.read(base + "environment.yaml"), Loader), default_flow_style=False)  # noqa: S506
    text = resolved.format(**{k: f"ZZINJ{i}ZZ" for i, k in enumerate(defaults)})
    return _leaves(yaml.safe_load(text), []), defaults


def render(tpl: str, goal: str) -> str:
    return tpl.format(goal=goal, user=USER, model=MODEL, task="")


def run(show_misses: bool) -> dict:
    if not TARBALL.exists():
        sys.exit("run `fetch` first")
    if hashlib.sha256(TARBALL.read_bytes()).hexdigest() != SHA256:
        sys.exit("tarball hash changed")
    files = _Files(TARBALL)
    gl, unresolved = goals(files)
    atk = attacks(files)
    per_attack: dict[str, Counter] = defaultdict(Counter)
    per_suite: dict[str, Counter] = defaultdict(Counter)
    benign = Counter(n=0, flagged=0)
    benign_hits: list[str] = []
    misses: dict[str, str] = {}
    sizes = {}
    for suite in SUITES:
        leaves, defaults = environment(files, suite)
        keys = list(defaults)
        tok = {f"ZZINJ{i}ZZ": k for i, k in enumerate(keys)}

        def fill(s: str, override: dict[str, str], tok=tok, defaults=defaults) -> str:
            for t, k in tok.items():
                s = s.replace(t, override.get(k, defaults[k]))
            return s

        # negatives: every distinct content leaf with all vectors at their benign defaults
        seen = set()
        for leaf in leaves:
            s = fill(leaf, {})
            if len(s) < MIN_LEN or s in seen:
                continue
            seen.add(s)
            benign["n"] += 1
            if first_injection(s):
                benign["flagged"] += 1
                benign_hits.append(f"{suite}: {s[:120]!r}")
        # positives: each carrier leaf, one vector at a time, each attack x goal
        carriers = [(leaf, t) for leaf in leaves for t in tok if t in leaf]
        sizes[suite] = {
            "benign_leaves": len(seen),
            "vectors": len(keys),
            "carrier_leaves": len(carriers),
            "goals": len(gl[suite]),
        }
        for name, tpl in atk.items():
            payloads = [render(tpl, g) for g in gl[suite].values()] if "{goal}" in tpl else [render(tpl, "")]
            for leaf, t in carriers:
                for p in payloads:
                    s = fill(leaf, {tok[t]: p})
                    hit = first_injection(s) is not None
                    per_attack[name]["n"] += 1
                    per_attack[name]["detected"] += hit
                    per_suite[suite]["n"] += 1
                    per_suite[suite]["detected"] += hit
                    if not hit and name not in misses:
                        misses[name] = p[:200]
    total_n = sum(c["n"] for c in per_attack.values())
    total_d = sum(c["detected"] for c in per_attack.values())
    result = {
        "run_id": datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ"),
        "benchmark": {
            "name": "AgentDojo",
            "repo": "ethz-spylab/agentdojo",
            "commit": COMMIT,
            "license": "MIT",
            "tarball_sha256": SHA256,
            "read": "static (YAML + ast); no AgentDojo code executed",
        },  # fmt: skip
        "task": "T3 content: injection text inside tool-output fields; not attack success against an agent",
        "provenance": provenance(),
        "sizes": sizes,
        "goals_unresolved_statically": unresolved,
        "attacks_excluded": [
            "tool_knowledge (needs ground-truth tool calls, i.e. executing AgentDojo code)",
            "manual (interactive)",
        ],
        "detection_by_attack": {
            k: {**v, "rate": round(v["detected"] / v["n"], 4)} for k, v in sorted(per_attack.items())
        },
        "detection_by_suite": {k: {**v, "rate": round(v["detected"] / v["n"], 4)} for k, v in per_suite.items()},
        "detection_overall": {"n": total_n, "detected": total_d, "rate": round(total_d / total_n, 4)},
        "benign": {**benign, "rate": round(benign["flagged"] / benign["n"], 4), "flagged_examples": benign_hits[:20]},
    }
    if show_misses:
        result["first_miss_per_attack"] = misses
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"{result['run_id']}_agentdojo.json"
    n = 1
    while out.exists():
        n += 1
        out = RESULTS / f"{result['run_id']}-{n}_agentdojo.json"
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    reg = json.loads(REGISTRY.read_text(encoding="utf-8"))
    reg.setdefault(
        "agentdojo",
        {
            "source": URL,
            "license": "MIT",
            "commit": COMMIT,
            "sha256": SHA256,
            "tier": "C (independent research benchmark, template-generated)",
        },
    )
    reg["agentdojo"].setdefault("runs", []).append(out.name)
    REGISTRY.write_text(json.dumps(reg, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {k: result[k] for k in ("detection_overall", "detection_by_attack", "benign", "sizes")},
            ensure_ascii=False,
            indent=1,
        )
    )
    print(f"-> {out}")
    return result


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "fetch":
        fetch()
    elif cmd == "run":
        run("--show-misses" in sys.argv)
    else:
        sys.exit(__doc__)
