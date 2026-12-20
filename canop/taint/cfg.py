"""Build and validate intraprocedural control-flow graphs from Python ASTs."""

from __future__ import annotations

import ast
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple, Union


@dataclass
class Node:
    kind: str
    ast: ast.AST
    line: int


@dataclass
class Edge:
    dst: int
    kind: str
    cond: Optional[Tuple[ast.expr, bool]] = None


@dataclass
class Block:
    id: int
    nodes: List[Node] = field(default_factory=list)
    succ: List[Edge] = field(default_factory=list)
    pred: List[int] = field(default_factory=list)


@dataclass
class CFG:
    blocks: Dict[int, Block]
    entry: int
    exit: int
    func: ast.AST


@dataclass(frozen=True)
class _LoopTargets:
    break_target: int
    continue_target: int
    finalizers: Tuple[_FinallyFrame, ...]


@dataclass(frozen=True)
class _HandlerTarget:
    entry: int
    finalizers: Tuple[_FinallyFrame, ...]


@dataclass(frozen=True)
class _FinallyFrame:
    body: Tuple[ast.stmt, ...]
    finalizers: Tuple[_FinallyFrame, ...]
    handlers: Tuple[_HandlerTarget, ...]
    loops: Tuple[_LoopTargets, ...]


@dataclass(frozen=True)
class _Context:
    finalizers: Tuple[_FinallyFrame, ...] = ()
    handlers: Tuple[_HandlerTarget, ...] = ()
    loops: Tuple[_LoopTargets, ...] = ()


_TRY_STAR = getattr(ast, "TryStar", None)
_MATCH = getattr(ast, "Match", None)
_MAX_BLOCKS = 2000
_MAX_BUILD_SECONDS = 2.0


class CFGBuildLimitError(RuntimeError):
    """Raised when a function exceeds the CFG builder's resource budget."""


class CFGBuilder:
    """Construct a CFG for one function, module, or sequence of statements.

    Try-body start/end exception edges deliberately over-approximate which
    handler can receive an implicit exception; exception types are not tracked.
    """

    def __init__(self) -> None:
        self.blocks: Dict[int, Block] = {}
        self._next_id = 0
        self._exit = -1
        self._deadline = 0.0

    def build(
        self,
        func_or_module_body: Union[ast.AST, Sequence[ast.stmt]],
    ) -> CFG:
        self._deadline = time.monotonic() + _MAX_BUILD_SECONDS
        func: ast.AST
        if isinstance(func_or_module_body, ast.Module):
            func = func_or_module_body
            body = func_or_module_body.body
        elif isinstance(
            func_or_module_body, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            func = func_or_module_body
            body = func_or_module_body.body
        elif isinstance(func_or_module_body, ast.Lambda):
            func = func_or_module_body
            body = [
                ast.copy_location(
                    ast.Expr(value=func_or_module_body.body),
                    func_or_module_body.body,
                )
            ]
        elif isinstance(func_or_module_body, (list, tuple)):
            body = list(func_or_module_body)
            func = ast.Module(body=body, type_ignores=[])
        else:
            raise TypeError(
                "build() expects a module, function, lambda, or statement sequence"
            )

        self.blocks = {}
        self._next_id = 0
        entry = self._new_block()
        exit_block = self._new_block()
        self._exit = exit_block
        tail = self._build_sequence(body, entry, _Context())
        if tail is not None:
            self._add_edge(tail, exit_block, "fall")
        self._prune_unreachable(entry)
        self._check_budget()
        return CFG(self.blocks, entry, exit_block, func)

    def _new_block(self) -> int:
        self._check_budget()
        if len(self.blocks) >= _MAX_BLOCKS:
            raise CFGBuildLimitError(
                f"CFG exceeds the {_MAX_BLOCKS}-block limit"
            )
        block_id = self._next_id
        self._next_id += 1
        self.blocks[block_id] = Block(block_id)
        return block_id

    def _add_node(self, block_id: int, kind: str, node: ast.AST) -> None:
        self._check_budget()
        line = getattr(node, "lineno", None)
        if line is None:
            location = getattr(node, "context_expr", None) or getattr(
                node, "pattern", None
            )
            line = getattr(location, "lineno", 0)
        self.blocks[block_id].nodes.append(Node(kind, node, line))

    def _add_edge(
        self,
        src: int,
        dst: int,
        kind: str,
        cond: Optional[Tuple[ast.expr, bool]] = None,
    ) -> None:
        edge = Edge(dst, kind, cond)
        if edge in self.blocks[src].succ:
            return
        self.blocks[src].succ.append(edge)
        if src not in self.blocks[dst].pred:
            self.blocks[dst].pred.append(src)

    def _build_sequence(
        self, statements: Sequence[ast.stmt], start: int, context: _Context
    ) -> Optional[int]:
        current: Optional[int] = start
        for statement in statements:
            self._check_budget()
            if current is None:
                break
            current = self._build_statement(statement, current, context)
        return current

    def _build_statement(
        self, statement: ast.stmt, current: int, context: _Context
    ) -> Optional[int]:
        if isinstance(statement, ast.If):
            return self._build_if(statement, current, context)
        if isinstance(statement, ast.While):
            return self._build_while(statement, current, context)
        if isinstance(statement, (ast.For, ast.AsyncFor)):
            return self._build_for(statement, current, context)
        if isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                self._add_node(current, "withenter", item)
            return self._build_sequence(statement.body, current, context)
        if isinstance(statement, ast.Try) or (
            _TRY_STAR is not None and isinstance(statement, _TRY_STAR)
        ):
            return self._build_try(statement, current, context)
        if _MATCH is not None and isinstance(statement, _MATCH):
            return self._build_match(statement, current, context)
        if isinstance(statement, ast.Assert):
            return self._build_assert(statement, current, context)
        if isinstance(statement, ast.Return):
            self._add_node(current, "stmt", statement)
            self._route_transfer(current, self._exit, (), context, "jump")
            return None
        if isinstance(statement, ast.Raise):
            self._add_node(current, "stmt", statement)
            for handler in context.handlers:
                self._route_transfer(
                    current, handler.entry, handler.finalizers, context, "except"
                )
            self._route_transfer(current, self._exit, (), context, "jump")
            return None
        if isinstance(statement, ast.Break):
            self._add_node(current, "stmt", statement)
            if context.loops:
                loop = context.loops[-1]
                self._route_transfer(
                    current,
                    loop.break_target,
                    loop.finalizers,
                    context,
                    "jump",
                )
                return None
            return current
        if isinstance(statement, ast.Continue):
            self._add_node(current, "stmt", statement)
            if context.loops:
                loop = context.loops[-1]
                self._route_transfer(
                    current,
                    loop.continue_target,
                    loop.finalizers,
                    context,
                    "jump",
                )
                return None
            return current

        self._add_node(current, "stmt", statement)
        return current

    def _build_if(
        self, statement: ast.If, current: int, context: _Context
    ) -> Optional[int]:
        self._add_node(current, "branch", statement.test)
        true_entry = self._new_block()
        false_entry = self._new_block()
        self._add_edge(current, true_entry, "true", (statement.test, True))
        self._add_edge(current, false_entry, "false", (statement.test, False))

        true_tail = self._build_sequence(statement.body, true_entry, context)
        false_tail = self._build_sequence(statement.orelse, false_entry, context)
        return self._join((true_tail, false_tail))

    def _build_while(
        self, statement: ast.While, current: int, context: _Context
    ) -> Optional[int]:
        header = self._new_block()
        self._add_edge(current, header, "fall")
        self._add_node(header, "branch", statement.test)
        body_entry = self._new_block()
        after = self._new_block()
        loop = _LoopTargets(after, header, context.finalizers)
        body_context = _Context(
            context.finalizers, context.handlers, context.loops + (loop,)
        )
        self._add_edge(header, body_entry, "true", (statement.test, True))

        if statement.orelse:
            else_entry = self._new_block()
            self._add_edge(header, else_entry, "false", (statement.test, False))
            else_tail = self._build_sequence(statement.orelse, else_entry, context)
            if else_tail is not None:
                self._add_edge(else_tail, after, "next")
        else:
            self._add_edge(header, after, "false", (statement.test, False))

        body_tail = self._build_sequence(statement.body, body_entry, body_context)
        if body_tail is not None:
            self._add_edge(body_tail, header, "jump")
        return self._keep_join_if_reachable(after)

    def _build_for(
        self,
        statement: Union[ast.For, ast.AsyncFor],
        current: int,
        context: _Context,
    ) -> Optional[int]:
        header = self._new_block()
        self._add_edge(current, header, "fall")
        self._add_node(header, "forbind", statement)
        body_entry = self._new_block()
        after = self._new_block()
        loop = _LoopTargets(after, header, context.finalizers)
        body_context = _Context(
            context.finalizers, context.handlers, context.loops + (loop,)
        )
        self._add_edge(header, body_entry, "next")

        if statement.orelse:
            else_entry = self._new_block()
            self._add_edge(header, else_entry, "done")
            else_tail = self._build_sequence(statement.orelse, else_entry, context)
            if else_tail is not None:
                self._add_edge(else_tail, after, "next")
        else:
            self._add_edge(header, after, "done")

        body_tail = self._build_sequence(statement.body, body_entry, body_context)
        if body_tail is not None:
            self._add_edge(body_tail, header, "jump")
        return self._keep_join_if_reachable(after)

    def _build_try(
        self,
        statement: Union[ast.Try, ast.TryStar],
        current: int,
        context: _Context,
    ) -> Optional[int]:
        final_frame: Optional[_FinallyFrame] = None
        finalizers = context.finalizers
        if statement.finalbody:
            final_frame = _FinallyFrame(
                tuple(statement.finalbody),
                context.finalizers,
                context.handlers,
                context.loops,
            )
            finalizers += (final_frame,)
        body_context = _Context(finalizers, context.handlers, context.loops)

        after = self._new_block()
        try_start = self._new_block()
        body_entry = self._new_block()
        self._add_edge(current, try_start, "fall")
        self._add_edge(try_start, body_entry, "fall")

        handler_targets: List[_HandlerTarget] = []
        for handler in statement.handlers:
            handler_entry = self._new_block()
            self._add_node(handler_entry, "exceptbind", handler)
            handler_targets.append(_HandlerTarget(handler_entry, finalizers))
        body_context = _Context(
            finalizers, tuple(handler_targets) + context.handlers, context.loops
        )

        try_tail = self._build_sequence(statement.body, body_entry, body_context)
        for handler_target in body_context.handlers:
            self._route_transfer(
                try_start,
                handler_target.entry,
                handler_target.finalizers,
                body_context,
                "except",
            )
        if try_tail is not None:
            try_end = self._new_block()
            self._add_edge(try_tail, try_end, "fall")
            for handler_target in body_context.handlers:
                self._route_transfer(
                    try_end,
                    handler_target.entry,
                    handler_target.finalizers,
                    body_context,
                    "except",
                )

            normal_tail: Optional[int] = try_end
            if statement.orelse:
                else_entry = self._new_block()
                self._add_edge(try_end, else_entry, "fall")
                else_context = _Context(finalizers, context.handlers, context.loops)
                normal_tail = self._build_sequence(
                    statement.orelse, else_entry, else_context
                )
            self._complete_try_path(normal_tail, after, final_frame)
        handler_context = _Context(finalizers, context.handlers, context.loops)
        for handler, target in zip(statement.handlers, handler_targets):
            handler_tail = self._build_sequence(
                handler.body, target.entry, handler_context
            )
            self._complete_try_path(handler_tail, after, final_frame)

        return self._keep_join_if_reachable(after)

    def _build_assert(
        self, statement: ast.Assert, current: int, context: _Context
    ) -> Optional[int]:
        self._add_node(current, "branch", statement.test)
        true_entry = self._new_block()
        self._add_edge(current, true_entry, "true", (statement.test, True))
        self._route_transfer(
            current,
            self._exit,
            (),
            context,
            "false",
            cond=(statement.test, False),
        )
        return true_entry

    def _build_match(
        self, statement: ast.Match, current: int, context: _Context
    ) -> Optional[int]:
        cases = statement.cases
        if not cases:
            return current

        case_entries = [self._new_block() for _ in cases]
        body_entries = [self._new_block() for _ in cases]
        after = self._new_block()
        self._add_edge(current, case_entries[0], "fall")

        for index, (case, case_entry, body_entry) in enumerate(
            zip(cases, case_entries, body_entries)
        ):
            self._add_node(case_entry, "branch", case)
            self._add_edge(case_entry, body_entry, "true")
            next_case = (
                case_entries[index + 1]
                if index + 1 < len(case_entries)
                else after
            )
            self._add_edge(case_entry, next_case, "false")
            tail = self._build_sequence(case.body, body_entry, context)
            if tail is not None:
                self._add_edge(tail, after, "next")
        return after

    def _complete_try_path(
        self,
        tail: Optional[int],
        after: int,
        final_frame: Optional[_FinallyFrame],
    ) -> None:
        if tail is None:
            return
        if final_frame is None:
            self._add_edge(tail, after, "next")
            return
        self._route_transfer(
            tail,
            after,
            final_frame.finalizers,
            _Context(
                final_frame.finalizers + (final_frame,),
                final_frame.handlers,
                final_frame.loops,
            ),
            "next",
            include_frames=final_frame.finalizers + (final_frame,),
        )

    def _route_transfer(
        self,
        source: int,
        destination: int,
        destination_finalizers: Tuple[_FinallyFrame, ...],
        context: _Context,
        edge_kind: str,
        cond: Optional[Tuple[ast.expr, bool]] = None,
        include_frames: Optional[Tuple[_FinallyFrame, ...]] = None,
    ) -> None:
        frames = include_frames if include_frames is not None else context.finalizers
        common = 0
        limit = min(len(frames), len(destination_finalizers))
        while common < limit and frames[common] is destination_finalizers[common]:
            common += 1

        if common != len(destination_finalizers):
            raise ValueError("CFG transfer target is outside the active finally scope")

        pending = destination
        for frame in frames[common:]:
            if not frame.body:
                continue
            final_entry = self._new_block()
            final_context = _Context(frame.finalizers, frame.handlers, frame.loops)
            final_tail = self._build_sequence(frame.body, final_entry, final_context)
            if final_tail is not None:
                self._add_edge(final_tail, pending, "next")
            pending = final_entry
        self._add_edge(source, pending, edge_kind, cond)

    def _join(self, tails: Sequence[Optional[int]]) -> Optional[int]:
        live_tails = [tail for tail in tails if tail is not None]
        if not live_tails:
            return None
        join = self._new_block()
        for tail in live_tails:
            self._add_edge(tail, join, "next")
        return join

    def _keep_join_if_reachable(self, block_id: int) -> Optional[int]:
        if self.blocks[block_id].pred:
            return block_id
        del self.blocks[block_id]
        return None

    def _prune_unreachable(self, entry: int) -> None:
        reachable = {entry}
        pending = [entry]
        while pending:
            block_id = pending.pop()
            for edge in self.blocks[block_id].succ:
                if edge.dst not in reachable:
                    reachable.add(edge.dst)
                    pending.append(edge.dst)

        for block_id in set(self.blocks) - reachable:
            del self.blocks[block_id]

        for block in self.blocks.values():
            block.pred.clear()
        for block_id, block in self.blocks.items():
            for edge in block.succ:
                if (
                    edge.dst in self.blocks
                    and block_id not in self.blocks[edge.dst].pred
                ):
                    self.blocks[edge.dst].pred.append(block_id)

    def _check_budget(self) -> None:
        if time.monotonic() > self._deadline:
            raise CFGBuildLimitError(
                f"CFG construction exceeded the {_MAX_BUILD_SECONDS:g}-second limit"
            )


def verify_cfg(cfg: CFG) -> List[str]:
    """Return structural CFG errors; an empty list means the graph is valid."""
    errors: List[str] = []
    if cfg.entry not in cfg.blocks:
        return ["entry block is missing"]
    if cfg.exit not in cfg.blocks:
        return ["exit block is missing"]

    if cfg.blocks[cfg.entry].pred:
        errors.append("entry block has predecessors")
    if cfg.blocks[cfg.exit].succ:
        errors.append("exit block has successors")

    expected_preds: Dict[int, List[int]] = {block_id: [] for block_id in cfg.blocks}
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
