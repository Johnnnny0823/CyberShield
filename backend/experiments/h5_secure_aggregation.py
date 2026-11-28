"""H5: correctness and cost of n-of-n additive secret-sharing aggregation vs plaintext summation.

In-process nodes (laboratory measurement on one machine; no network latency). Data RNG is seeded for
reproducibility; shares always use `secrets` (never seeded).
"""

import json
import random
import statistics
import time
import tracemalloc

from common import env_info, write

from app.federation.node import NodeState
from app.federation.sharing import Q, reconstruct_vector, share_vector

BOUND = 1_000_000
M = 3
REPS = 20


def run(n: int, dims: int, rng: random.Random) -> dict:
    vecs = [[rng.randrange(BOUND + 1) for _ in range(dims)] for _ in range(n)]
    t0 = time.perf_counter()
    plain = [sum(c) for c in zip(*vecs, strict=True)]
    t_plain = time.perf_counter() - t0
    plain_bytes = sum(len(json.dumps(v)) for v in vecs)

    tracemalloc.start()
    nodes = [NodeState(f"n{j}") for j in range(M)]
    for nd in nodes:
        nd.open_round("r", [f"p{i}" for i in range(n)], dims, Q)
    t1 = time.perf_counter()
    share_bytes = 0
    t_share = 0.0
    for i, v in enumerate(vecs):
        ts = time.perf_counter()
        svs = share_vector(v, M, BOUND)
        t_share += time.perf_counter() - ts
        for j, sv in enumerate(svs):
            payload = json.dumps({"participant": f"p{i}", "nonce": f"{i:032d}", "vector": sv})
            share_bytes += len(payload)
            nodes[j].submit("r", f"p{i}", f"{i:032d}", sv, len(payload))
    t2 = time.perf_counter()
    total = reconstruct_vector([nd.local_sum("r") for nd in nodes])
    t3 = time.perf_counter()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "correct": total == plain,
        "plain_ms": t_plain * 1000,
        "share_ms": t_share * 1000,
        "submit_total_ms": (t2 - t1) * 1000,
        "reconstruct_ms": (t3 - t2) * 1000,
        "secure_total_ms": (t3 - t1) * 1000,
        "plain_bytes": plain_bytes,
        "secure_bytes": share_bytes,
        "peak_mem_kb": peak / 1024,
    }


def summarize(xs):
    return {
        "median": round(statistics.median(xs), 3),
        "mean": round(statistics.fmean(xs), 3),
        "p95": round(sorted(xs)[int(0.95 * (len(xs) - 1))], 3),
    }


def main() -> None:
    rng = random.Random(20261128)
    grid = []
    for n in (3, 5, 10):
        for dims in (12, 100, 1000):
            runs = [run(n, dims, rng) for _ in range(REPS)]
            row = {
                "N": n,
                "dims": dims,
                "m": M,
                "reps": REPS,
                "correct_runs": sum(r["correct"] for r in runs),
                "bytes_plain": runs[0]["plain_bytes"],
                "bytes_secure": runs[0]["secure_bytes"],
                "bytes_ratio": round(runs[0]["secure_bytes"] / runs[0]["plain_bytes"], 2),
            }
            for k in ("plain_ms", "share_ms", "secure_total_ms", "reconstruct_ms", "peak_mem_kb"):
                row[k] = summarize([r[k] for r in runs])
            grid.append(row)
            print(
                f"N={n:2d} dims={dims:4d} correct={row['correct_runs']}/{REPS} "
                f"secure_total_ms(median)={row['secure_total_ms']['median']} bytes x{row['bytes_ratio']}"
            )
    out = {
        "experiment": "H5 secure aggregation correctness and cost",
        "status": "laboratory (single machine, in-process nodes, no network)",
        "params": {"q": str(Q), "bound": BOUND, "m": M, "data_seed": 20261128},
        "results": grid,
        "env": env_info(),
    }
    print("written:", write("h5_secure_aggregation", out))


if __name__ == "__main__":
    main()
