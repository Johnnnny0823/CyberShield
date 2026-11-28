"""Phase 2 P5: secure-aggregation tests beyond correctness, including tests that DEMONSTRATE known limitations.

A passing "limitation" test means the limitation is real and documented — not that the protocol is safe.
"""

import secrets

import pytest

from app.federation.node import NodeError, NodeState
from app.federation.sharing import ParameterError, Q, check_params, reconstruct, reconstruct_vector, share_vector

pytestmark = pytest.mark.nodb


def _round(values: list[list[int]], m: int = 3, bound: int = 1000):
    nodes = [NodeState(f"n{j}") for j in range(m)]
    for nd in nodes:
        nd.open_round("r", [f"p{i}" for i in range(len(values))], len(values[0]))
    shares_by_party = []
    for i, v in enumerate(values):
        svs = share_vector(v, m, bound)
        shares_by_party.append(svs)
        for j, sv in enumerate(svs):
            nodes[j].submit("r", f"p{i}", secrets.token_hex(16), sv)
    return nodes, shares_by_party


def test_modulus_overflow_is_refused_before_any_sharing():
    with pytest.raises(ParameterError):
        check_params(n_parties=4, bound=Q // 4 + 1, m=3)


def test_node_offline_means_no_result():
    nodes, _ = _round([[1, 2], [3, 4], [5, 6]])
    nodes.pop()  # one aggregation node unreachable
    with pytest.raises(NodeError):
        NodeState("fresh").local_sum("r")  # an unknown/absent node cannot produce a sum
    # with only m-1 node sums the reconstruction is NOT the true total (n-of-n needs every node)
    partial = reconstruct_vector([n.local_sum("r") for n in nodes])
    assert partial != [9, 12]


def test_duplicate_submission_rejected():
    nodes, _ = _round([[1], [2], [3]])
    with pytest.raises(NodeError, match="duplicate"):
        nodes[0].submit("r", "p0", secrets.token_hex(16), [5])


def test_limitation_colluding_parties_learn_the_remaining_input():
    """KNOWN LIMITATION (THREAT_MODEL T17): the published total leaks. With N=3, parties 0 and 1 together can
    subtract their own inputs from the total and recover party 2's input exactly."""
    values = [[4, 0, 7], [1, 2, 0], [9, 5, 3]]
    nodes, _ = _round(values)
    total = reconstruct_vector([n.local_sum("r") for n in nodes])
    recovered = [(t - a - b) % Q for t, a, b in zip(total, values[0], values[1], strict=True)]
    assert recovered == values[2]


def test_limitation_all_nodes_colluding_recover_an_individual_input():
    """KNOWN LIMITATION: security assumes not all m nodes collude. If they pool party 0's shares, its input is revealed."""
    values = [[42, 7], [1, 1], [2, 2]]
    _, shares = _round(values)
    assert [reconstruct([shares[0][j][d] for j in range(3)]) for d in range(2)] == values[0]


def test_limitation_single_share_reveals_nothing_useful():
    """Positive property: one node's view of one party is uniform; it does not equal the input."""
    hits = sum(share_vector([5], 3, 10)[0][0] == 5 for _ in range(2000))
    assert hits <= 2  # probability of equality is 1/q per trial


def test_limitation_tampered_share_is_not_detected():
    """KNOWN LIMITATION (T18, integrity): a malicious node can add an offset to its local sum and the reconstruction
    silently changes. There is no MAC/commitment in this prototype."""
    nodes, _ = _round([[1], [2], [3]])
    sums = [n.local_sum("r") for n in nodes]
    sums[0][0] = (sums[0][0] + 100) % Q
    assert reconstruct_vector(sums) == [106]  # wrong total, no error raised
