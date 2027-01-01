"""Language-independent worklist solver for control-flow graphs."""

import time
from collections import deque
from typing import (
    Callable,
    Dict,
    Iterator,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
)

from .lattice import Env, env_equal, join_env


class NodeLike(Protocol):
    @property
    def ast(self) -> object: ...

    @property
    def kind(self) -> str: ...

    @property
    def line(self) -> int: ...


class EdgeLike(Protocol):
    @property
    def dst(self) -> int: ...

    @property
    def kind(self) -> str: ...


class BlockLike(Protocol):
    @property
    def nodes(self) -> Sequence[NodeLike]: ...

    @property
    def succ(self) -> Sequence[EdgeLike]: ...

    @property
    def pred(self) -> Sequence[int]: ...


class CFGLike(Protocol):
    @property
    def blocks(self) -> Mapping[int, BlockLike]: ...

    @property
    def entry(self) -> int: ...

    @property
    def exit(self) -> int: ...


TransferNode = Callable[[NodeLike, Env], Optional[Env]]
RefineEdge = Callable[[EdgeLike, Env], Optional[Env]]


class AnalysisBudgetExceeded(RuntimeError):
    """Raised when analysis exceeds its per-function resource budget."""


def _identity_refine(edge: EdgeLike, env: Env) -> Env:
    _ = edge
    return env


def run_nodes(
    block: BlockLike,
    env: Env,
    transfer_node: TransferNode,
) -> Env:
    """Apply a node transfer sequence in-place, accepting returned environments."""
    current = env
    for node in block.nodes:
        updated = transfer_node(node, current)
        if updated is not None:
            current = updated
    return current


class Solver:
    def __init__(
        self,
        cfg: CFGLike,
        transfer_node: TransferNode,
        refine_edge: Optional[RefineEdge] = None,
        init_env: Optional[Env] = None,
        max_blocks: int = 2000,
        deadline_s: float = 2.0,
    ) -> None:
        self.cfg = cfg
        self.transfer_node = transfer_node
        self.refine_edge = _identity_refine if refine_edge is None else refine_edge
        self.init_env = {} if init_env is None else dict(init_env)
        self.max_blocks = max_blocks
        self.deadline_s = deadline_s

    def solve(self) -> Dict[int, Env]:
        blocks = self.cfg.blocks
        if len(blocks) > self.max_blocks:
            raise AnalysisBudgetExceeded(
                f"CFG has {len(blocks)} blocks; limit is {self.max_blocks}"
            )
        if self.cfg.entry not in blocks:
            raise ValueError(f"CFG entry block {self.cfg.entry} is missing")

        deadline = time.process_time() + self.deadline_s
        max_iterations = len(blocks) * 20
        order = self._reverse_postorder()
        entry_env: Dict[int, Env] = {block_id: {} for block_id in sorted(blocks)}
        out_env: Dict[int, Env] = {block_id: {} for block_id in sorted(blocks)}
        worklist = deque(order)
        queued = set(order)
        iterations = 0
        visited: Set[int] = set()

        while worklist:
            if time.process_time() > deadline:
                raise AnalysisBudgetExceeded(
                    f"analysis exceeded the {self.deadline_s:g}-second limit"
                )
            if iterations >= max_iterations:
                raise AnalysisBudgetExceeded(
                    f"analysis exceeded the {max_iterations}-iteration limit"
                )

            block_id = worklist.popleft()
            queued.remove(block_id)
            iterations += 1

            incoming = dict(self.init_env) if block_id == self.cfg.entry else {}
            for predecessor_id in sorted(blocks[block_id].pred):
                predecessor = blocks.get(predecessor_id)
                if predecessor is None:
                    continue
                for edge in predecessor.succ:
                    if edge.dst != block_id:
                        continue
                    edge_env = dict(out_env[predecessor_id])
                    refined = self.refine_edge(edge, edge_env)
                    if refined is not None:
                        edge_env = refined
                    incoming = join_env(incoming, edge_env)

            entry_changed = not env_equal(entry_env[block_id], incoming)
            if entry_changed:
                entry_env[block_id] = incoming
            elif block_id in visited:
                continue
            visited.add(block_id)

            new_out = run_nodes(blocks[block_id], dict(incoming), self.transfer_node)
            if not env_equal(out_env[block_id], new_out):
                out_env[block_id] = new_out
                for edge in sorted(blocks[block_id].succ, key=lambda item: (item.dst, item.kind)):
                    if edge.dst in blocks and edge.dst not in queued:
                        worklist.append(edge.dst)
                        queued.add(edge.dst)
            if time.process_time() > deadline:
                raise AnalysisBudgetExceeded(
                    f"analysis exceeded the {self.deadline_s:g}-second limit"
                )

        return entry_env

    def _reverse_postorder(self) -> List[int]:
        entry = self.cfg.entry
        visited = {entry}
        postorder: List[int] = []
        stack: List[Tuple[int, Iterator[int]]] = [(entry, iter(self._successors(entry)))]

        while stack:
            block_id, children = stack[-1]
            try:
                child = next(children)
            except StopIteration:
                postorder.append(block_id)
                stack.pop()
                continue
            if child not in self.cfg.blocks or child in visited:
                continue
            visited.add(child)
            stack.append((child, iter(self._successors(child))))

        return list(reversed(postorder))

    def _successors(self, block_id: int) -> List[int]:
        return sorted(
            {edge.dst for edge in self.cfg.blocks[block_id].succ if edge.dst in self.cfg.blocks}
        )
