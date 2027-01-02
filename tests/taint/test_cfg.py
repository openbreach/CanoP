import ast
import unittest
from unittest.mock import patch

from canop.taint.cfg import (
    CFG,
    Block,
    CFGBuilder,
    CFGBuildLimitError,
    Edge,
)


def verify_cfg(cfg: CFG) -> list[str]:
    """Return structural CFG errors; an empty list means the graph is valid."""
    errors: list[str] = []
    if cfg.entry not in cfg.blocks:
        return ["entry block is missing"]
    if cfg.exit not in cfg.blocks:
        return ["exit block is missing"]

    if cfg.blocks[cfg.entry].pred:
        errors.append("entry block has predecessors")
    if cfg.blocks[cfg.exit].succ:
        errors.append("exit block has successors")

    expected_preds: dict[int, list[int]] = {block_id: [] for block_id in cfg.blocks}
    for block_id, block in cfg.blocks.items():
        if block.id != block_id:
            errors.append(f"block key {block_id} does not match its id {block.id}")
        if block_id != cfg.exit and not block.succ:
            errors.append(f"non-exit block {block_id} has no successors")
        edge_keys = [
            (
                edge.dst,
                edge.kind,
                id(edge.cond[0]) if edge.cond is not None else None,
                edge.cond[1] if edge.cond is not None else None,
            )
            for edge in block.succ
        ]
        if len(edge_keys) != len(set(edge_keys)):
            errors.append(f"block {block_id} has duplicate edges")
        for edge in block.succ:
            if edge.dst not in cfg.blocks:
                errors.append(f"block {block_id} targets missing block {edge.dst}")
                continue
            if block_id not in expected_preds[edge.dst]:
                expected_preds[edge.dst].append(block_id)

    for block_id, block in cfg.blocks.items():
        if set(block.pred) != set(expected_preds[block_id]):
            errors.append(f"block {block_id} has inconsistent predecessors")

    reachable = {cfg.entry}
    pending = [cfg.entry]
    while pending:
        block_id = pending.pop()
        for edge in cfg.blocks[block_id].succ:
            if edge.dst in cfg.blocks and edge.dst not in reachable:
                reachable.add(edge.dst)
                pending.append(edge.dst)
    unreachable = sorted(set(cfg.blocks) - reachable)
    for block_id in unreachable:
        errors.append(f"block {block_id} is unreachable from entry")
    return errors


class CFGBuilderTests(unittest.TestCase):
    def build(self, source):
        tree = ast.parse(source)
        function = next(
            node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
        cfg = CFGBuilder().build(function)
        self.assertEqual(verify_cfg(cfg), [])
        return cfg

    def blocks_with(self, cfg, node_type):
        return [
            block
            for block in cfg.blocks.values()
            if any(isinstance(node.ast, node_type) for node in block.nodes)
        ]

    def test_straight_line_function(self):
        cfg = self.build("def f():\n    first = 1\n    second = first\n")

        self.assertEqual(len(cfg.blocks[cfg.entry].nodes), 2)
        self.assertEqual([edge.dst for edge in cfg.blocks[cfg.entry].succ], [cfg.exit])

    def test_empty_function(self):
        cfg = self.build("def f():\n    pass\n")

        self.assertEqual(verify_cfg(cfg), [])
        self.assertTrue(any(isinstance(node.ast, ast.Pass) for node in cfg.blocks[cfg.entry].nodes))

    def test_if_has_typed_true_and_false_edges(self):
        cfg = self.build("def f(flag):\n    if flag:\n        value = 1\n")
        branch = next(
            block
            for block in cfg.blocks.values()
            if any(node.kind == "branch" for node in block.nodes)
        )

        self.assertEqual({edge.kind for edge in branch.succ}, {"true", "false"})
        self.assertTrue(all(edge.cond[0] is branch.nodes[-1].ast for edge in branch.succ))
        self.assertEqual({edge.cond[1] for edge in branch.succ}, {True, False})

    def test_verifier_reports_duplicate_edges_and_unreachable_blocks(self):
        cfg = CFG(
            blocks={
                0: Block(0, succ=[Edge(1, "fall"), Edge(1, "fall")]),
                1: Block(1, pred=[0]),
                2: Block(2, succ=[Edge(1, "jump")]),
            },
            entry=0,
            exit=1,
            func=ast.Module(body=[], type_ignores=[]),
        )

        errors = verify_cfg(cfg)

        self.assertIn("block 0 has duplicate edges", errors)
        self.assertIn("block 2 is unreachable from entry", errors)

    def test_if_else_branches_rejoin(self):
        cfg = self.build(
            "def f(flag):\n"
            "    if flag:\n"
            "        left = 1\n"
            "    else:\n"
            "        right = 2\n"
            "    after = 3\n"
        )

        after = next(
            block
            for block in cfg.blocks.values()
            if any(
                isinstance(node.ast, ast.Assign) and node.ast.targets[0].id == "after"
                for node in block.nodes
            )
        )
        self.assertEqual(len(after.pred), 2)

    def test_elif_chain_builds_nested_branches(self):
        cfg = self.build(
            "def f(a, b):\n"
            "    if a:\n"
            "        first = 1\n"
            "    elif b:\n"
            "        second = 2\n"
            "    else:\n"
            "        third = 3\n"
        )

        self.assertEqual(
            sum(node.kind == "branch" for block in cfg.blocks.values() for node in block.nodes),
            2,
        )

    def test_nested_if_is_reachable(self):
        cfg = self.build("def f(a, b):\n    if a:\n        if b:\n            value = 1\n")

        self.assertEqual(
            sum(node.kind == "branch" for block in cfg.blocks.values() for node in block.nodes),
            2,
        )

    def test_while_back_edge_targets_dedicated_header(self):
        cfg = self.build(
            "def f():\n    before = 1\n    while ready():\n        work()\n    after = 2\n"
        )
        branch = next(
            block
            for block in cfg.blocks.values()
            if any(node.kind == "branch" for node in block.nodes)
        )
        before = next(
            block
            for block in cfg.blocks.values()
            if any(
                isinstance(node.ast, ast.Assign) and node.ast.targets[0].id == "before"
                for node in block.nodes
            )
        )
        self.assertNotEqual(branch.id, before.id)
        self.assertIn(before.id, branch.pred)
        self.assertTrue(
            any(
                edge.dst == branch.id and edge.kind == "jump"
                for block in cfg.blocks.values()
                for edge in block.succ
            )
        )

    def test_while_else_runs_on_condition_false_path(self):
        cfg = self.build(
            "def f():\n    while ready():\n        work()\n    else:\n        normal_end = True\n"
        )
        branch = next(
            block
            for block in cfg.blocks.values()
            if any(node.kind == "branch" for node in block.nodes)
        )
        normal_end = next(
            block
            for block in cfg.blocks.values()
            if any(
                isinstance(node.ast, ast.Assign) and node.ast.targets[0].id == "normal_end"
                for node in block.nodes
            )
        )

        self.assertTrue(
            any(edge.kind == "false" and edge.dst == normal_end.id for edge in branch.succ)
        )

    def test_while_break_skips_else(self):
        cfg = self.build(
            "def f():\n"
            "    while ready():\n"
            "        break\n"
            "    else:\n"
            "        normal_end = True\n"
            "    after = 1\n"
        )
        break_block = self.blocks_with(cfg, ast.Break)[0]
        normal_end = self.blocks_with(cfg, ast.Assign)
        normal_end = next(
            block for block in normal_end if block.nodes[0].ast.targets[0].id == "normal_end"
        )

        self.assertEqual(len(break_block.succ), 1)
        self.assertNotEqual(break_block.succ[0].dst, normal_end.id)
        self.assertIn(break_block.id, cfg.blocks[break_block.succ[0].dst].pred)

    def test_while_continue_targets_header(self):
        cfg = self.build("def f():\n    while ready():\n        continue\n")
        header = next(
            block
            for block in cfg.blocks.values()
            if any(node.kind == "branch" for node in block.nodes)
        )
        continue_block = self.blocks_with(cfg, ast.Continue)[0]

        self.assertEqual(continue_block.succ[0].dst, header.id)
        self.assertEqual(continue_block.succ[0].kind, "jump")

    def test_for_else_has_done_edge(self):
        cfg = self.build(
            "def f(items):\n"
            "    for item in items:\n"
            "        work(item)\n"
            "    else:\n"
            "        normal_end = True\n"
        )
        loop = self.blocks_with(cfg, ast.For)[0]
        normal_end = next(
            block
            for block in self.blocks_with(cfg, ast.Assign)
            if block.nodes[0].ast.targets[0].id == "normal_end"
        )

        self.assertTrue(
            any(edge.kind == "done" and edge.dst == normal_end.id for edge in loop.succ)
        )

    def test_for_back_edge_does_not_repeat_pre_loop_statements(self):
        cfg = self.build(
            "def f(items):\n    before = 1\n    for item in items:\n        work(item)\n"
        )
        loop = self.blocks_with(cfg, ast.For)[0]
        before = next(
            block
            for block in self.blocks_with(cfg, ast.Assign)
            if any(
                isinstance(node.ast, ast.Assign) and node.ast.targets[0].id == "before"
                for node in block.nodes
            )
        )

        self.assertNotEqual(loop.id, before.id)
        self.assertIn(before.id, loop.pred)
        self.assertTrue(
            any(
                edge.dst == loop.id and edge.kind == "jump"
                for block in cfg.blocks.values()
                for edge in block.succ
            )
        )

    def test_for_break_skips_else(self):
        cfg = self.build(
            "def f(items):\n"
            "    for item in items:\n"
            "        break\n"
            "    else:\n"
            "        normal_end = True\n"
        )
        break_block = self.blocks_with(cfg, ast.Break)[0]
        normal_end = next(
            block
            for block in self.blocks_with(cfg, ast.Assign)
            if block.nodes[0].ast.targets[0].id == "normal_end"
        )

        self.assertNotEqual(break_block.succ[0].dst, normal_end.id)

    def test_try_handlers_have_exception_edges_from_body_boundaries(self):
        cfg = self.build(
            "def f():\n"
            "    try:\n"
            "        value = work()\n"
            "    except Exception as error:\n"
            "        recover()\n"
        )
        handler = self.blocks_with(cfg, ast.ExceptHandler)[0]
        exception_sources = [
            block
            for block in cfg.blocks.values()
            if any(edge.kind == "except" and edge.dst == handler.id for edge in block.succ)
        ]

        self.assertGreaterEqual(len(exception_sources), 2)
        self.assertEqual(handler.nodes[0].kind, "exceptbind")

    def test_nested_try_routes_through_inner_finally_to_outer_handler(self):
        cfg = self.build(
            "def f():\n"
            "    try:\n"
            "        try:\n"
            "            raise ValueError()\n"
            "        finally:\n"
            "            inner_cleanup()\n"
            "    except Exception:\n"
            "        recover()\n"
            "    finally:\n"
            "        outer_cleanup()\n"
        )
        handler = self.blocks_with(cfg, ast.ExceptHandler)[0]
        inner_cleanup_blocks = [
            block
            for block in self.blocks_with(cfg, ast.Expr)
            if any(
                isinstance(node.ast, ast.Expr)
                and isinstance(node.ast.value, ast.Call)
                and isinstance(node.ast.value.func, ast.Name)
                and node.ast.value.func.id == "inner_cleanup"
                for node in block.nodes
            )
        ]

        self.assertTrue(inner_cleanup_blocks)
        self.assertTrue(
            any(edge.dst == handler.id for block in inner_cleanup_blocks for edge in block.succ)
        )

    def test_raise_in_finally_overrides_pending_exception_path(self):
        cfg = self.build(
            "def f():\n"
            "    try:\n"
            "        try:\n"
            "            raise ValueError()\n"
            "        finally:\n"
            "            raise RuntimeError()\n"
            "    except Exception:\n"
            "        recover()\n"
            "    finally:\n"
            "        cleanup()\n"
        )

        self.assertEqual(verify_cfg(cfg), [])
        self.assertGreaterEqual(len(self.blocks_with(cfg, ast.Raise)), 2)

    def test_try_else_and_finally_keep_normal_path_order(self):
        cfg = self.build(
            "def f():\n"
            "    try:\n"
            "        in_try = 1\n"
            "    except Exception:\n"
            "        in_handler = 2\n"
            "    else:\n"
            "        in_else = 3\n"
            "    finally:\n"
            "        in_finally = 4\n"
            "    after = 5\n"
        )
        blocks_by_name = {
            node.ast.targets[0].id: block
            for block in cfg.blocks.values()
            for node in block.nodes
            if isinstance(node.ast, ast.Assign)
        }
        finally_blocks = [
            block
            for block in self.blocks_with(cfg, ast.Assign)
            if any(
                isinstance(node.ast, ast.Assign) and node.ast.targets[0].id == "in_finally"
                for node in block.nodes
            )
        ]

        self.assertTrue(
            any(
                edge.dst in {block.id for block in finally_blocks}
                for edge in blocks_by_name["in_else"].succ
            )
        )
        self.assertTrue(finally_blocks)
        self.assertTrue(
            all(
                any(edge.dst == blocks_by_name["after"].id for edge in block.succ)
                for block in finally_blocks
            )
        )

    def test_return_through_finally_reaches_exit(self):
        cfg = self.build("def f():\n    try:\n        return 1\n    finally:\n        cleanup()\n")
        return_block = self.blocks_with(cfg, ast.Return)[0]
        cleanup_block = self.blocks_with(cfg, ast.Expr)[-1]

        self.assertEqual(return_block.succ[0].dst, cleanup_block.id)
        self.assertTrue(any(edge.dst == cfg.exit for edge in cleanup_block.succ))

    def test_raise_through_finally_reaches_exit(self):
        cfg = self.build(
            "def f():\n    try:\n        raise ValueError()\n    finally:\n        cleanup()\n"
        )
        raise_block = self.blocks_with(cfg, ast.Raise)[0]
        cleanup_block = self.blocks_with(cfg, ast.Expr)[-1]

        self.assertTrue(any(edge.dst == cleanup_block.id for edge in raise_block.succ))
        self.assertTrue(any(edge.dst == cfg.exit for edge in cleanup_block.succ))

    def test_break_through_finally_reaches_loop_after(self):
        cfg = self.build(
            "def f():\n"
            "    while ready():\n"
            "        try:\n"
            "            break\n"
            "        finally:\n"
            "            cleanup()\n"
            "    after = 1\n"
        )
        break_block = self.blocks_with(cfg, ast.Break)[0]
        cleanup_block = self.blocks_with(cfg, ast.Expr)[0]
        after_block = next(
            block
            for block in self.blocks_with(cfg, ast.Assign)
            if block.nodes[0].ast.targets[0].id == "after"
        )

        self.assertEqual(break_block.succ[0].dst, cleanup_block.id)
        self.assertTrue(any(edge.dst == after_block.id for edge in cleanup_block.succ))

    def test_continue_through_finally_reaches_loop_header(self):
        cfg = self.build(
            "def f():\n"
            "    while ready():\n"
            "        try:\n"
            "            continue\n"
            "        finally:\n"
            "            cleanup()\n"
        )
        continue_block = self.blocks_with(cfg, ast.Continue)[0]
        cleanup_block = self.blocks_with(cfg, ast.Expr)[0]
        header = next(
            block
            for block in cfg.blocks.values()
            if any(node.kind == "branch" for node in block.nodes)
        )

        self.assertEqual(continue_block.succ[0].dst, cleanup_block.id)
        self.assertTrue(any(edge.dst == header.id for edge in cleanup_block.succ))

    def test_return_in_finally_overrides_pending_break(self):
        cfg = self.build(
            "def f():\n"
            "    while ready():\n"
            "        try:\n"
            "            break\n"
            "        finally:\n"
            "            return 2\n"
            "    after = 1\n"
        )
        final_return = self.blocks_with(cfg, ast.Return)[0]
        after_block = next(
            block
            for block in self.blocks_with(cfg, ast.Assign)
            if block.nodes[0].ast.targets[0].id == "after"
        )

        self.assertTrue(any(edge.dst == cfg.exit for edge in final_return.succ))
        self.assertFalse(any(edge.dst == after_block.id for edge in final_return.succ))

    def test_with_items_are_represented_at_their_source_lines(self):
        cfg = self.build(
            "def f(path):\n    with open(path) as stream, lock:\n        read(stream)\n"
        )
        entries = [
            node
            for block in cfg.blocks.values()
            for node in block.nodes
            if node.kind == "withenter"
        ]

        self.assertEqual(len(entries), 2)
        self.assertTrue(all(node.line == 2 for node in entries))

    def test_assert_false_edge_reaches_exit(self):
        cfg = self.build("def f(value):\n    assert value\n")
        branch = next(
            block
            for block in cfg.blocks.values()
            if any(node.kind == "branch" for node in block.nodes)
        )

        self.assertTrue(any(edge.kind == "false" and edge.dst == cfg.exit for edge in branch.succ))

    def test_match_cases_rejoin(self):
        cfg = self.build(
            "def f(value):\n"
            "    match value:\n"
            "        case 1:\n"
            "            first = True\n"
            "        case _:\n"
            "            second = True\n"
            "    after = True\n"
        )

        after_block = next(
            block
            for block in self.blocks_with(cfg, ast.Assign)
            if block.nodes[0].ast.targets[0].id == "after"
        )
        self.assertEqual(
            sum(node.kind == "branch" for block in cfg.blocks.values() for node in block.nodes),
            2,
        )
        self.assertEqual(len(after_block.pred), 3)

    def test_async_for_and_async_with_are_supported(self):
        cfg = self.build(
            "async def f(items):\n"
            "    async with manager() as resource:\n"
            "        async for item in items:\n"
            "            await use(item, resource)\n"
        )
        self.assertEqual(len(self.blocks_with(cfg, ast.AsyncFor)), 1)
        self.assertEqual(
            sum(node.kind == "withenter" for block in cfg.blocks.values() for node in block.nodes),
            1,
        )

    def test_dead_code_after_return_is_omitted(self):
        cfg = self.build("def f():\n    return 1\n    never_reached = True\n")

        self.assertFalse(
            any(
                isinstance(node.ast, ast.Assign)
                for block in cfg.blocks.values()
                for node in block.nodes
            )
        )

    def test_module_scope_body_is_accepted(self):
        cfg = CFGBuilder().build(ast.parse("first = 1\nsecond = first\n"))

        self.assertEqual(verify_cfg(cfg), [])
        self.assertIsInstance(cfg.func, ast.Module)

    def test_deep_nesting_of_fifty_ifs_builds(self):
        lines = ["def f(value):"]
        lines.extend("    " * depth + "if value:" for depth in range(1, 51))
        lines.append("    " * 51 + "result = 1")
        source = "\n".join(lines)
        cfg = self.build(source)

        self.assertEqual(
            sum(node.kind == "branch" for block in cfg.blocks.values() for node in block.nodes),
            50,
        )

    def test_block_limit_fails_explicitly(self):
        source = "def f(value):\n" + "    if value:\n        pass\n" * 700
        function = ast.parse(source).body[0]

        with self.assertRaises(CFGBuildLimitError):
            CFGBuilder().build(function)

    def test_build_time_limit_fails_explicitly(self):
        function = ast.parse("def f():\n    pass\n").body[0]

        with patch(
            "canop.taint.cfg.time.process_time",
            side_effect=[0.0, 0.0, 0.0, 3.0],
        ):
            with self.assertRaises(CFGBuildLimitError):
                CFGBuilder().build(function)


if __name__ == "__main__":
    unittest.main()
