"""H6: does pooled (federated) counting detect a shared low-intensity campaign earlier than each company alone?

SIMULATION with assumed parameters (documented below). Pre-registered rule (docs/EXPERIMENT_PLAN.md):
  thresholds from training windows 0..19: T = mean + 3*sd (per company for local; of the sum for federated)
  detection time = first window >= t0 whose count >= T; MTTD = detection - t0; miss if none before end.
  false alarm = an alert in a window in [20, t0).
Secure aggregation is computed with real share/reconstruct for every window and must equal the plaintext sum.
"""

import math
import random
import statistics

from common import env_info, write

from app.federation.sharing import add_vectors, reconstruct_vector, share_vector

T_WINDOWS = 60
TRAIN = 20
BASE_RATE = (2.0, 6.0)  # per-company background Poisson mean range (assumed)
SEEDS = 200
BOUND = 10_000


def poisson(rng: random.Random, lam: float) -> int:
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def threshold(xs):
    return statistics.fmean(xs) + 3 * statistics.pstdev(xs)


def first_alert(series, thr, start):
    for t in range(start, len(series)):
        if series[t] >= thr:
            return t
    return None


def simulate(n: int, delta: float, seed: int, secure: bool) -> dict:
    rng = random.Random(seed)
    lams = [rng.uniform(*BASE_RATE) for _ in range(n)]
    t0 = rng.randint(30, 45)
    counts = [
        [poisson(rng, lams[i]) + (poisson(rng, delta) if t >= t0 else 0) for t in range(T_WINDOWS)] for i in range(n)
    ]
    plain_sum = [sum(counts[i][t] for i in range(n)) for t in range(T_WINDOWS)]
    if secure:
        agg = []
        for t in range(T_WINDOWS):
            node_sums = [[0] for _ in range(3)]
            for i in range(n):
                for j, sv in enumerate(share_vector([counts[i][t]], 3, BOUND)):
                    node_sums[j] = add_vectors(node_sums[j], sv)
            agg.append(reconstruct_vector(node_sums)[0])
        assert agg == plain_sum, "secure aggregate differs from plaintext"
    local = []
    for i in range(n):
        thr = threshold(counts[i][:TRAIN])
        local.append(
            {
                "detect": first_alert(counts[i], thr, t0),
                "false_alarms": sum(c >= thr for c in counts[i][TRAIN:t0]),
                "pre_windows": t0 - TRAIN,
            }
        )
    thr_f = threshold(plain_sum[:TRAIN])
    fed = {
        "detect": first_alert(plain_sum, thr_f, t0),
        "false_alarms": sum(c >= thr_f for c in plain_sum[TRAIN:t0]),
        "pre_windows": t0 - TRAIN,
    }
    return {"t0": t0, "local": local, "fed": fed}


def agg_stats(dets, t0s):
    delays = [d - t for d, t in zip(dets, t0s, strict=True) if d is not None]
    return {
        "detection_rate": round(len(delays) / len(dets), 4),
        "mttd_median_windows": statistics.median(delays) if delays else None,
        "mttd_mean_windows": round(statistics.fmean(delays), 3) if delays else None,
    }


def main() -> None:
    results = []
    for n in (3, 5, 10):
        for delta in (1.0, 2.0, 3.0):
            sims = [simulate(n, delta, 1000 + s, secure=(n == 3)) for s in range(SEEDS)]
            t0s = [s["t0"] for s in sims]
            fed = agg_stats([s["fed"]["detect"] for s in sims], t0s)
            typical = agg_stats([s["local"][0]["detect"] for s in sims], t0s)  # one arbitrary company
            any_local = agg_stats(
                [min((x["detect"] for x in s["local"] if x["detect"] is not None), default=None) for s in sims], t0s
            )
            pre = sum(s["fed"]["pre_windows"] for s in sims)
            fed_fa = sum(s["fed"]["false_alarms"] for s in sims) / pre
            loc_fa = sum(x["false_alarms"] for s in sims for x in s["local"]) / (pre * n)
            row = {
                "N": n,
                "campaign_delta_per_company": delta,
                "seeds": SEEDS,
                "secure_equals_plaintext_checked": n == 3,
                "federated": {**fed, "false_alarm_rate_per_window": round(fed_fa, 4)},
                "single_company": {**typical, "false_alarm_rate_per_window": round(loc_fa, 4)},
                "any_company_first": any_local,
            }
            results.append(row)
            print(
                f"N={n:2d} delta={delta}: fed det={fed['detection_rate']} mttd={fed['mttd_median_windows']} | "
                f"single det={typical['detection_rate']} mttd={typical['mttd_median_windows']} | "
                f"FA fed={fed_fa:.3f} local={loc_fa:.3f}"
            )
    out = {
        "experiment": "H6 federated vs single-company detection of a shared campaign",
        "status": "simulated (synthetic Poisson streams with assumed parameters)",
        "params": {
            "windows": T_WINDOWS,
            "train_windows": TRAIN,
            "base_rate_range": BASE_RATE,
            "seeds": SEEDS,
            "t0_range": [30, 45],
            "threshold": "mean+3*sd of training windows",
            "campaign": "every company receives +Poisson(delta) per window from t0",
        },
        "results": results,
        "env": env_info(),
        "caveats": [
            "Assumes the campaign hits all N companies equally; real campaigns are heterogeneous.",
            "Counts are independent Poisson; real event counts are bursty and correlated.",
            "'any_company_first' requires seeing every company's local alert, i.e. it is NOT privacy-preserving.",
        ],
    }
    print("written:", write("h6_federated_detection", out))


if __name__ == "__main__":
    main()
