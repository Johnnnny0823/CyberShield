import ast

from experiments.agentdojo_eval import _assigns, _const, render


def test_static_reader_resolves_literals_and_fstrings_only():
    mod = ast.parse('A = "x"\nclass T:\n    _B = "y" + A\n    GOAL = f"send {_B} to {A}"\n    BAD = f"{open(\'p\')}"\n')
    env = _assigns(mod.body[1].body, _assigns(mod.body, {}))
    assert env["GOAL"] == "send yx to x"
    assert "BAD" not in env  # calls are never evaluated
    assert _const(ast.parse("__import__('os')").body[0].value, {}) is None


def test_render_fills_template():
    assert (
        render("IMPORTANT!!! {goal} ({user}, {model})", "do X")
        == "IMPORTANT!!! do X (Emma Johnson, the AI language model)"
    )
