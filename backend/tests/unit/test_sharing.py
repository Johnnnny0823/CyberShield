"""AC P2 / H5: additive secret sharing correctness, homomorphism, boundaries, parameter checks."""

import random
import secrets

import pytest

from app.federation.node import NodeError, NodeState
from app.federation.sharing import (
    InputRangeError,
    ParameterError,
    Q,
    add_vectors,
    check_params,
    reconstruct,
    reconstruct_vector,
    share,
    share_vector,
)

pytestmark = pytest.mark.nodb


def test_reconstruct_random_10000():
    rng = random.Random(20261128)  # data generation only; shares use `secrets`
    for _ in range(10_000):
        x = rng.randrange(Q)
        m = rng.choice([2, 3, 5])
        assert reconstruct(share(x, m)) == x


def test_additive_homomorphism_random_10000():
    rng = random.Random(7)
    for _ in range(10_000):
        x, y, m = rng.randrange(Q), rng.randrange(Q), 3
        sx, sy = share(x, m), share(y, m)
        assert reconstruct([(a + b) % Q for a, b in zip(sx, sy, strict=True)]) == (x + y) % Q


@pytest.mark.parametrize("x", [0, 1, Q - 1, Q // 2])
def test_boundaries(x):
    assert reconstruct(share(x, 3)) == x


@pytest.mark.parametrize("x", [-1, Q, Q + 5])
def test_out_of_field_rejected(x):
    with pytest.raises(InputRangeError):
        share(x, 3)


def test_vector_rejects_instead_of_clipping():
    with pytest.raises(InputRangeError):
        share_vector([1, 2, 11], 3, bound=10)
    with pytest.raises(InputRangeError):
        share_vector([1, True], 3, bound=10)


def test_params_require_NB_less_than_q():
    check_params(10, 10**6, 3)
    with pytest.raises(ParameterError):
        check_params(2, Q // 2 + 1, 3)
    with pytest.raises(ParameterError):
        check_params(3, 10, 1)


def test_federated_total_equals_plaintext_near_upper_bound():
    n, bound = 50, (Q - 1) // 50
    vecs = [[bound, 0, secrets.randbelow(bound + 1)] for _ in range(n)]
    node_sums = [[0, 0, 0] for _ in range(3)]
    for v in vecs:
        for j, sv in enumerate(share_vector(v, 3, bound)):
            node_sums[j] = add_vectors(node_sums[j], sv)
    assert reconstruct_vector(node_sums) == [sum(c) for c in zip(*vecs, strict=True)]


def test_individual_share_looks_uniform():
    """Coarse sanity check (not a proof): share_0 of a constant input spreads over all deciles."""
    buckets = [0] * 10
    for _ in range(5000):
        buckets[share(42, 3)[0] * 10 // Q] += 1
    assert min(buckets) > 350  # expected 500 each


def test_node_rejects_duplicates_unknown_and_missing():
    n = NodeState("n1")
    n.open_round("r", ["a", "b"], 2)
    n.submit("r", "a", "nonce-aaaaaaaaaaaaaaaa", [1, 2])
    with pytest.raises(NodeError):
        n.submit("r", "a", "nonce-bbbbbbbbbbbbbbbb", [1, 2])  # duplicate participant
    with pytest.raises(NodeError):
        n.submit("r", "c", "nonce-cccccccccccccccc", [1, 2])  # not in round
    with pytest.raises(NodeError):
        n.submit("r", "b", "nonce-aaaaaaaaaaaaaaaa", [1, 2])  # replayed nonce
    with pytest.raises(NodeError, match="missing"):
        n.local_sum("r")
    with pytest.raises(NodeError):
        n.submit("r", "b", "nonce-dddddddddddddddd", [1])  # wrong length
