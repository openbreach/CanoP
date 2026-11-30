import ast
import unittest
from unittest.mock import patch

from canop.taint.cfg import CFGBuilder
from canop.taint.lattice import CLEAN, Item, Origin, neutralize
from canop.taint.solver import AnalysisBudgetExceeded, Solver, run_nodes


SOURCE_TAINT = frozenset(
    {Item("HTTP_REQUEST", Origin("request", "http", 1, 0), frozenset())}
)


def build_cfg(source):
    module = ast.parse(source)
    function = next(
        node for node in module.body if isinstance(node, ast.FunctionDef)
    )
    return CFGBuilder().build(function)


def transfer(node, env):
    statement = node.ast
    if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
        return env

    target = statement.targets[0]
    if not isinstance(target, ast.Name):
        return env

    value = statement.value
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
        if value.func.id == "source":
            env[target.id] = SOURCE_TAINT
        elif value.func.id == "sanitize" and value.args:
            argument = value.args[0]
            taint = env.get(argument.id, CLEAN) if isinstance(argument, ast.Name) else CLEAN
            env[target.id] = neutralize(taint, "sql")
        else:
            env[target.id] = CLEAN
    elif isinstance(value, ast.Name):
        env[target.id] = env.get(value.id, CLEAN)
    elif isinstance(value, ast.BinOp):
        names = [
            operand.id
            for operand in (value.left, value.right)
            if isinstance(operand, ast.Name)
        ]
        combined = CLEAN
        for name in names:
            combined = combined | env.get(name, CLEAN)
        env[target.id] = combined
    else:
        env[target.id] = CLEAN
    return env


class SolverTests(unittest.TestCase):
    def test_straight_line_transfer_reaches_successor(self):
        cfg = build_cfg("def f():\n    value = source()\n    copy = value\n")

        result = Solver(cfg, transfer).solve()

        copy_block = next(
            block
            for block in cfg.blocks.values()
            if any(
                isinstance(node.ast, ast.Assign)
                and node.ast.targets[0].id == "copy"
                for node in block.nodes
            )
        )
        successor_id = copy_block.succ[0].dst
        self.assertEqual(result[successor_id]["copy"], SOURCE_TAINT)

    def test_if_merge_preserves_taint_from_either_branch(self):
        cfg = build_cfg(
            "def f(flag):\n"
            "    if flag:\n"
            "        value = source()\n"
            "    else:\n"
            "        value = clean\n"
            "    result = value\n"
        )

        result = Solver(cfg, transfer).solve()

        self.assertEqual(result[cfg.exit]["result"], SOURCE_TAINT)

    def test_both_branches_sanitized_produce_safe_value(self):
        cfg = build_cfg(
            "def f(flag):\n"
            "    value = source()\n"
            "    if flag:\n"
            "        value = sanitize(value)\n"
            "    else:\n"
            "        value = sanitize(value)\n"
        )

        result = Solver(cfg, transfer).solve()

        exit_env = result[cfg.exit]
        self.assertTrue(exit_env)
        self.assertTrue(
            all(
                item.neutralized == frozenset({"sql"})
                for taint in exit_env.values()
                for item in taint
            )
        )

    def test_loop_with_repeated_taint_converges(self):
        cfg = build_cfg(
            "def f(flag):\n"
            "    value = source()\n"
            "    while flag:\n"
            "        value = value + source()\n"
        )

        result = Solver(cfg, transfer).solve()

        self.assertTrue(any("value" in env for env in result.values()))
        self.assertEqual(result[cfg.exit]["value"], SOURCE_TAINT)

    def test_nested_loops_converge(self):
        cfg = build_cfg(
            "def f(outer, inner):\n"
            "    value = source()\n"
            "    while outer:\n"
            "        while inner:\n"
            "            value = value + source()\n"
        )

        result = Solver(cfg, transfer).solve()

        self.assertEqual(result[cfg.exit]["value"], SOURCE_TAINT)

    def test_unreachable_block_keeps_clean_environment(self):
        cfg = build_cfg("def f():\n    value = source()\n")
        unreachable_id = max(cfg.blocks) + 1
        from canop.taint.cfg import Block

        cfg.blocks[unreachable_id] = Block(unreachable_id)

        result = Solver(cfg, transfer).solve()

        self.assertEqual(result[unreachable_id], {})

    def test_init_env_seeds_entry_block(self):
        cfg = build_cfg("def f():\n    copy = value\n")

        result = Solver(cfg, transfer, init_env={"value": SOURCE_TAINT}).solve()

        self.assertEqual(result[cfg.entry]["value"], SOURCE_TAINT)
        self.assertEqual(result[cfg.exit]["copy"], SOURCE_TAINT)

    def test_refine_edge_transforms_input_environment(self):
        cfg = build_cfg("def f():\n    value = source()\n")

        def refine(_edge, env):
            _ = _edge
            return {
                name: neutralize(taint, "sql")
                for name, taint in env.items()
            }

        result = Solver(cfg, transfer, refine_edge=refine).solve()

        self.assertTrue(
            all(
                item.neutralized == frozenset({"sql"})
                for taint in result[cfg.exit].values()
                for item in taint
            )
        )

    def test_run_nodes_is_shared_transfer_helper(self):
        cfg = build_cfg("def f():\n    value = source()\n")
        block = next(
            block
            for block in cfg.blocks.values()
            if any(isinstance(node.ast, ast.Assign) for node in block.nodes)
        )

        result = run_nodes(block, {}, transfer)

        self.assertEqual(result["value"], SOURCE_TAINT)

    def test_max_blocks_budget_is_enforced(self):
        cfg = build_cfg("def f():\n    pass\n")
        with self.assertRaises(AnalysisBudgetExceeded):
            Solver(cfg, transfer, max_blocks=1).solve()

    def test_deadline_budget_is_enforced(self):
        cfg = build_cfg("def f():\n    value = source()\n")
        with patch("canop.taint.solver.time.monotonic", side_effect=[0.0, 3.0]):
            with self.assertRaises(AnalysisBudgetExceeded):
                Solver(cfg, transfer, deadline_s=2.0).solve()

    def test_deadline_is_checked_after_block_transfer(self):
        cfg = build_cfg("def f():\n    value = source()\n")
        with patch(
            "canop.taint.solver.time.monotonic",
            side_effect=[0.0, 0.0, 3.0],
        ):
            with self.assertRaises(AnalysisBudgetExceeded):
                Solver(cfg, transfer, deadline_s=2.0).solve()

    def test_iteration_budget_is_enforced(self):
        cfg = build_cfg("def f(flag):\n    while flag:\n        pass\n")
        calls = 0

        def non_converging_transfer(_node, env):
            nonlocal calls
            _ = _node
            calls += 1
            env["value"] = env.get("value", CLEAN) | frozenset(
                {Item("source", Origin(str(calls), "http", calls, 0), frozenset())}
            )
            return env

        with self.assertRaises(AnalysisBudgetExceeded):
            Solver(cfg, non_converging_transfer).solve()

    def test_results_are_deterministic_across_runs(self):
        cfg = build_cfg(
            "def f(flag):\n"
            "    if flag:\n"
            "        first = source()\n"
            "    else:\n"
            "        second = source()\n"
        )

        first = Solver(cfg, transfer).solve()
        second = Solver(cfg, transfer).solve()

        self.assertEqual(list(first), list(second))
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
