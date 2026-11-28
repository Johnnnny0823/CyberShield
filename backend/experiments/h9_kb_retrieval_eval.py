"""H9: citation-only retrieval on the small Incident Intelligence KB (author-written gold set -> optimistic).

Pre-registered (fixtures/kb/eval_questions.json, docs/EXPERIMENT_PLAN.md):
  answerable questions: Recall@3/phase = |returned ∩ expected| / |expected|; precision = |returned ∩ expected| / |returned|
  unanswerable questions: correct abstention = no passage returned in any phase
  conditions: tags-only, text-only (pg_trgm word_similarity), combined (0.6 tags + 0.4 text), MIN_SCORE fixed.
Requires a database where migrations ran and `python -m app.cli kb-import` was executed.
"""

import json
import statistics

from common import REPO, env_info, file_sha256, write

from app.db import new_session
from app.incidents import PHASES, search

GOLD = REPO / "fixtures" / "kb" / "eval_questions.json"


def main() -> None:
    qs = json.loads(GOLD.read_text(encoding="utf-8"))["questions"]
    db = new_session()
    results = {}
    for mode in ("tags", "text", "combined"):
        recalls, precisions, abst_ok, per_q = [], [], [], []
        for q in qs:
            tags = sorted(set(q["tags"]) | {"all"})
            hits = search(db, q["q"], tags, k=3, mode=mode)
            got = {h.passage.id for p in PHASES for h in hits[p]}
            exp = set(q["expected"])
            if exp:
                r = len(got & exp) / len(exp)
                p = len(got & exp) / len(got) if got else 0.0
                recalls.append(r)
                precisions.append(p)
                per_q.append({"id": q["id"], "recall": round(r, 3), "precision": round(p, 3), "returned": sorted(got)})
            else:
                abst_ok.append(len(got) == 0)
                per_q.append({"id": q["id"], "abstained": len(got) == 0, "returned": sorted(got)})
        results[mode] = {
            "answerable_n": len(recalls),
            "recall_at_3_mean": round(statistics.fmean(recalls), 3),
            "precision_mean": round(statistics.fmean(precisions), 3),
            "unanswerable_n": len(abst_ok),
            "correct_abstention_rate": round(sum(abst_ok) / len(abst_ok), 3) if abst_ok else None,
            "per_question": per_q,
        }
        print(mode, {k: v for k, v in results[mode].items() if k != "per_question"})
    db.close()
    out = {
        "experiment": "H9 citation-only retrieval on the Incident Intelligence KB",
        "status": "laboratory (author-written gold set of 16 questions; optimistic; technical check only)",
        "gold": {"path": str(GOLD.relative_to(REPO)), "sha256": file_sha256(GOLD), "n": len(qs)},
        "results": results,
        "env": env_info(),
    }
    print("written:", write("h9_kb_retrieval_eval", out))


if __name__ == "__main__":
    main()
