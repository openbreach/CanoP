import random
import unittest

from canop.taint.lattice import (
    CLEAN,
    Hop,
    Item,
    Origin,
    env_equal,
    extend_trace,
    is_hit,
    join,
    join_env,
    neutralize,
)


def make_item(index, neutralized=frozenset(), trace=()):
    origin = Origin(f"source-{index}", "http", index, 0)
    return Item(f"label-{index}", origin, frozenset(neutralized), tuple(trace))


class LatticeTests(unittest.TestCase):
    def test_join_laws_for_deterministic_random_taints(self):
        rng = random.Random(0)
        items = [
            make_item(index, rng.sample(["sql", "xss", "cmd"], rng.randrange(4)))
            for index in range(20)
        ]
        taints = [
            frozenset(rng.sample(items, rng.randrange(len(items) + 1)))
            for _ in range(200)
        ]

        for left, right, third in zip(taints, taints[1:], taints[2:]):
            self.assertEqual(join(left, right), join(right, left))
            self.assertEqual(join(join(left, right), third), join(left, join(right, third)))
            self.assertEqual(join(left, left), left)
            self.assertEqual(join(CLEAN, left), left)
            self.assertLessEqual(left, join(left, right))

    def test_neutralize_accumulates_sink_kinds(self):
        taint = frozenset({make_item(1)})

        result = neutralize(neutralize(taint, "sql"), frozenset({"xss"}))

        self.assertEqual(next(iter(result)).neutralized, frozenset({"sql", "xss"}))

    def test_neutralize_all_uses_wildcard_sentinel(self):
        result = neutralize(frozenset({make_item(1)}), "all")

        self.assertEqual(next(iter(result)).neutralized, frozenset({"*"}))
        self.assertEqual(is_hit(result, "sql"), [])
        self.assertEqual(is_hit(result, "xss"), [])

    def test_neutralize_only_affects_matching_items(self):
        sql_item = make_item(1)
        other_item = make_item(2, {"xss"})

        result = neutralize(frozenset({sql_item, other_item}), {"sql"})

        self.assertEqual(
            next(item for item in result if item.label == sql_item.label).neutralized,
            frozenset({"sql"}),
        )
        self.assertEqual(
            next(item for item in result if item.label == other_item.label).neutralized,
            frozenset({"sql", "xss"}),
        )

    def test_is_hit_keeps_unsanitized_item_from_another_path(self):
        sanitized = make_item(1, {"sql"})
        unsanitized = make_item(1)

        self.assertEqual(is_hit(frozenset({sanitized, unsanitized}), "sql"), [unsanitized])

    def test_is_hit_returns_deterministic_order(self):
        taint = frozenset({make_item(2), make_item(1)})

        self.assertEqual([item.label for item in is_hit(taint, "sql")], ["label-1", "label-2"])

    def test_extend_trace_appends_hops(self):
        item = make_item(1)
        hop = Hop(4, "value", "assignment")

        result = extend_trace(frozenset({item}), hop)

        self.assertEqual(next(iter(result)).trace, (hop,))

    def test_extend_trace_keeps_first_three_and_last_twelve_hops(self):
        item = make_item(1)
        hops = tuple(Hop(index, "value", str(index)) for index in range(30))
        taint = frozenset({Item(item.label, item.origin, item.neutralized, hops)})

        result = extend_trace(taint, Hop(30, "value", "30"))

        trace = next(iter(result)).trace
        self.assertEqual(trace[:3], hops[:3])
        self.assertEqual(
            trace[3:],
            tuple(Hop(index, "value", str(index)) for index in range(19, 31)),
        )
        self.assertLessEqual(len(trace), 16)

    def test_trace_does_not_affect_item_equality_or_hash(self):
        first = make_item(1, trace=(Hop(1, "a", "first"),))
        second = make_item(1, trace=(Hop(2, "b", "second"),))

        self.assertEqual(first, second)
        self.assertEqual(hash(first), hash(second))
        self.assertEqual(len(frozenset({first, second})), 1)

    def test_join_env_is_pointwise_and_preserves_independent_keys(self):
        first = make_item(1)
        second = make_item(2)

        result = join_env({"left": frozenset({first})}, {"right": frozenset({second})})

        self.assertEqual(result, {"left": frozenset({first}), "right": frozenset({second})})

    def test_env_equal_treats_missing_keys_as_clean(self):
        self.assertTrue(env_equal({}, {"value": CLEAN}))
        self.assertFalse(env_equal({}, {"value": frozenset({make_item(1)})}))


if __name__ == "__main__":
    unittest.main()
