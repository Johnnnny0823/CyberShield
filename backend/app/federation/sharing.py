"""n-of-n additive secret sharing over Z_q (ADR-012; R10/R11 background, NOT the R9 protocol).

Notation (docs/SPEC_REVIEW.md C1): N parties, m aggregation nodes (= shares per value), B per-party
per-dimension upper bound, q modulus. Correctness requires N*B < q so that the true total never wraps.

Security (honest-but-curious, nodes not all colluding): any m-1 shares of a value are uniformly random and
reveal nothing about it. The published TOTAL can still leak (e.g. N-1 colluding parties learn the last
party's input). No differential privacy, no protection against malicious inputs (see THREAT_MODEL T16–T20).
"""

import secrets

Q = 2**61 - 1  # Mersenne prime


class ParameterError(ValueError):
    pass


class InputRangeError(ValueError):
    pass


def check_params(n_parties: int, bound: int, m: int, q: int = Q) -> None:
    if m < 2:
        raise ParameterError("至少需要 2 個聚合節點")
    if n_parties < 1 or bound < 1:
        raise ParameterError("參與者數與上界必須為正")
    if n_parties * bound >= q:
        raise ParameterError(f"N·B = {n_parties * bound} 必須小於 q = {q}")


def share(x: int, m: int, q: int = Q) -> list[int]:
    if not (0 <= x < q):
        raise InputRangeError("輸入超出 [0, q)")
    parts = [secrets.randbelow(q) for _ in range(m - 1)]
    parts.append((x - sum(parts)) % q)
    return parts


def reconstruct(parts: list[int], q: int = Q) -> int:
    return sum(parts) % q


def share_vector(vec: list[int], m: int, bound: int, q: int = Q) -> list[list[int]]:
    """Returns m share-vectors; share_vectors[j] goes ONLY to node j. Rejects (never clips) out-of-range input."""
    for v in vec:
        if not isinstance(v, int) or isinstance(v, bool) or v < 0 or v > bound:
            raise InputRangeError(f"輸入值 {v!r} 不在允許範圍 [0, {bound}]")
    out = [[0] * len(vec) for _ in range(m)]
    for d, v in enumerate(vec):
        for j, s in enumerate(share(v, m, q)):
            out[j][d] = s
    return out


def add_vectors(a: list[int], b: list[int], q: int = Q) -> list[int]:
    if len(a) != len(b):
        raise ParameterError("向量長度不一致")
    return [(x + y) % q for x, y in zip(a, b, strict=True)]


def reconstruct_vector(node_sums: list[list[int]], q: int = Q) -> list[int]:
    dims = len(node_sums[0])
    return [sum(ns[d] for ns in node_sums) % q for d in range(dims)]
