import unittest

from canop.taint.lattice import Hop, Item, Origin
from canop.taint.trace import build_trace


class TraceTests(unittest.TestCase):
    def build(self, hops, neutralized=frozenset(), sink_kind="sql"):
        item = Item(
            "HTTP_REQUEST",
            Origin("HTTP_REQUEST", "http", 1, 3),
            frozenset(neutralized),
            tuple(hops),
        )
        return build_trace(
            item,
            {
                "kind": sink_kind,
                "name": "cursor.execute",
                "line": 8,
                "col": 5,
            },
            [
                "request.args.get('q')",
                "first = value",
                "second = first",
                "third = second",
                "fourth = third",
                "fifth = fourth",
                "sixth = fifth",
                "cursor.execute(value)",
            ],
        )

    def test_builds_source_propagation_and_sink_steps(self):
        trace = self.build(
            [
                Hop(2, "first", "assignment", 1),
                Hop(3, "second", "assignment", 1),
                Hop(4, "query", "propagation", 1),
            ]
        )

        self.assertEqual(
            [step.kind for step in trace.steps],
            ["source", "propagation", "propagation", "propagation", "sink"],
        )
        self.assertEqual(trace.steps[0].line, 1)
        self.assertEqual(trace.steps[0].col, 4)
        self.assertEqual(trace.steps[-1].line, 8)
        self.assertEqual(trace.steps[-1].col, 5)

    def test_direct_source_to_sink_trace_has_both_endpoints(self):
        trace = self.build([])

        self.assertEqual(
            [step.kind for step in trace.steps],
            ["source", "sink"],
        )
        self.assertEqual(trace.missing, "")

    def test_missing_source_and_sink_lines_are_reported_without_empty_trace(self):
        item = Item(
            "HTTP_REQUEST",
            Origin("HTTP_REQUEST", "http", 0, 0),
            frozenset(),
        )

        trace = build_trace(
            item,
            {"kind": "sql", "name": "cursor.execute", "line": 0, "col": 0},
            [],
        )

        self.assertEqual([step.kind for step in trace.steps], ["source", "sink"])
        self.assertEqual(trace.missing, "source, sink")

    def test_preserves_loop_and_unpack_propagation_notes(self):
        trace = self.build(
            [
                Hop(2, "first", "assignment", 1),
                Hop(3, "part", "unpack", 1),
                Hop(4, "value", "for iteration", 1),
            ]
        )

        self.assertEqual(
            [step.note for step in trace.steps[1:-1]],
            ["assignment", "unpack", "for iteration"],
        )

    def test_sanitizer_hop_explains_wrong_sink_kind(self):
        trace = self.build(
            [Hop(2, "escaped", "sanitizer", 1)],
            neutralized={"xss"},
            sink_kind="sql",
        )

        self.assertEqual(trace.neutralized_but_insufficient, ["xss"])
        sanitizer = next(step for step in trace.steps if step.kind == "sanitizer")
        self.assertIn("xss", sanitizer.note)
        self.assertIn("sql", sanitizer.note)

    def test_sanitizer_matching_sink_kind_is_not_insufficient(self):
        trace = self.build(
            [Hop(2, "escaped", "sanitizer", 1)],
            neutralized={"sql"},
            sink_kind="sql",
        )

        self.assertEqual(trace.neutralized_but_insufficient, [])
        self.assertEqual(
            next(step for step in trace.steps if step.kind == "sanitizer").note,
            "sanitizer",
        )

    def test_multiple_insufficient_sanitizer_kinds_are_sorted(self):
        trace = self.build(
            [Hop(2, "escaped", "sanitizer", 1)],
            neutralized={"xss", "cmd"},
        )

        self.assertEqual(trace.neutralized_but_insufficient, ["cmd", "xss"])
        self.assertIn("cmd, xss", trace.steps[1].note)

    def test_summary_hop_is_classified_separately(self):
        trace = self.build([Hop(5, "result", "summary: via helper()", 2)])

        self.assertEqual(trace.steps[1].kind, "summary")
        self.assertIn("via helper()", trace.steps[1].note)

    def test_summary_hop_without_separator_is_still_classified(self):
        trace = self.build([Hop(5, "result", "summary", 2)])

        self.assertEqual(trace.steps[1].kind, "summary")
        self.assertEqual(trace.steps[1].note, "summary")

    def test_hop_cap_boundary_is_stable_at_nine_and_ten_steps(self):
        nine_steps = self.build(
            [Hop(line, f"value_{line}", "propagation", 1) for line in range(2, 11)]
        )
        ten_steps = self.build(
            [Hop(line, f"value_{line}", "propagation", 1) for line in range(2, 12)]
        )

        self.assertEqual(len(nine_steps.steps), 11)
        self.assertFalse(any("more steps" in step.note for step in nine_steps.steps))
        self.assertEqual(len(ten_steps.steps), 12)
        self.assertIn("more steps", ten_steps.steps[4].note)

    def test_caps_long_trace_and_keeps_source_sink_and_order(self):
        hops = [Hop(line, f"value_{line}", "propagation", 1) for line in range(2, 22)]
        trace = self.build(hops)

        self.assertEqual(trace.steps[0].kind, "source")
        self.assertEqual(trace.steps[-1].kind, "sink")
        self.assertEqual(len(trace.steps), 12)
        self.assertEqual(
            [step.var for step in trace.steps[1:4]],
            ["value_2", "value_3", "value_4"],
        )
        self.assertTrue(trace.steps[4].note.startswith("… "))
        self.assertIn("more steps", trace.steps[4].note)
        self.assertEqual(
            [step.var for step in trace.steps[-7:-1]],
            ["value_16", "value_17", "value_18", "value_19", "value_20", "value_21"],
        )

    def test_keeps_sanitizer_information_when_middle_hops_are_capped(self):
        hops = [Hop(line, f"value_{line}", "propagation", 1) for line in range(2, 22)]
        hops[8] = Hop(10, "escaped", "sanitizer", 4)

        trace = self.build(hops, neutralized={"xss"})

        self.assertEqual(len(trace.steps), 12)
        marker = trace.steps[4]
        self.assertEqual(marker.kind, "sanitizer")
        self.assertIn("more steps", marker.note)
        self.assertIn("escaped for xss", marker.note)

    def test_hop_order_is_deterministic(self):
        hops = [Hop(3, "second", "assignment", 2), Hop(2, "first", "assignment", 1)]

        first = self.build(hops)
        second = self.build(hops)

        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
