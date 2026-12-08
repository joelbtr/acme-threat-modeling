import os
import unittest

import _path  # noqa: F401
import ag
import loader
import mitigate
from common import CONFIG, INTERNET, out_path, read_json


def setup(cls):
    cls.net = loader.load(_path.NET)
    cls.cat = read_json(out_path("cve_catalog.json"))
    cls.params = read_json(os.path.join(CONFIG, "model_params.json"))
    cls.g = ag.build_attack_graph(cls.net, cls.cat, cls.params)


class AttackGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup(cls)
        cls.res = ag.analyse(cls.net, cls.g, cls.params)

    def test_paths_start_and_end_correctly_and_are_simple(self):
        goals = {gl["id"]: ag.goal_states(gl) for gl in self.net.goals}
        self.assertTrue(self.res["paths"])
        for r in self.res["paths"]:
            self.assertEqual(r["path"][0]["src"], r["start"])
            self.assertIn(r["path"][-1]["dst"], goals[r["goal"]])
            nodes = [r["start"]] + [e["dst"] for e in r["path"]]
            self.assertEqual(len(nodes), len(set(nodes)))

    def test_risk_in_range(self):
        for r in self.res["paths"]:
            self.assertTrue(0 <= r["risk"] <= 10)
            self.assertTrue(0 < r["likelihood"] <= 1)

    def test_zerologon_is_the_only_route_to_g2(self):
        g2 = [r for r in self.res["paths"] if r["goal"] == "G2"]
        self.assertTrue(g2)
        for r in g2:
            self.assertEqual(r["path"][-1]["cve"], "CVE-2020-1472")

    def test_dormant_and_isolated_assets_not_reachable(self):
        import stride
        starts = {(INTERNET, "none"), ("H10", "user")}
        reached = {h for h, _ in stride.reachable(self.g, starts)}
        for h in ("H11", "H23", "H24", "H25"):
            self.assertNotIn(h, reached)
        self.assertFalse(any(e.get("trust") == "T8" for e in self.g.edges))

    def test_chordless_reduction(self):
        simple, _, _ = ag.count_all_simple(self.g, (INTERNET, "none"), ag.goal_states(self.net.goals[1]), 8, 30)
        chordless = [r for r in self.res["paths"] if r["scenario"] == "S1" and r["goal"] == "G2"]
        self.assertGreater(simple, len(chordless))


class MitigateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup(cls)
        cls.fe = mitigate.FastEval(cls.net, cls.g, cls.params)

    def test_patch_zerologon_removes_g2(self):
        r = mitigate.evaluate_model(self.net.raw, self.cat, self.params, ["M07"])
        self.assertEqual(r["goal_risk"]["G2"], 0.0)
        self.assertGreater(r["goal_risk"]["G1"], 0.0)

    def test_fast_evaluator_matches_rebuilt_model(self):
        for sel in (["M17"], ["M09", "M12"], ["M07", "M10", "M13"], ["M14"], ["M06", "M11"]):
            sm, edr = self.fe.mask_of(sel)
            fast, _ = self.fe.score(sm, edr)
            slow = mitigate.evaluate_model(self.net.raw, self.cat, self.params, sel)
            for k in fast:
                self.assertAlmostEqual(fast[k], slow["goal_risk"][k], places=3, msg=f"{sel} {k}")
            self.assertEqual(self.fe.exposure(sm)[0], slow["exposure"], sel)

    def test_detect_only_changes_nothing(self):
        a, _ = self.fe.score(*self.fe.mask_of([]))
        b, _ = self.fe.score(*self.fe.mask_of(["M18"]))
        self.assertEqual(a, b)

    def test_edr_lowers_risk_without_removing_paths(self):
        base, n0 = self.fe.score(0, False, count=True)
        sm, edr = self.fe.mask_of(["M14"])
        after, n1 = self.fe.score(sm, edr, count=True)
        self.assertEqual(n0, n1)
        self.assertLess(sum(after.values()), sum(base.values()))

    def test_exact_never_worse_than_greedy_and_respects_budget(self):
        scored, _, _ = mitigate.exhaustive(self.fe, self.net)
        total = sum(m["cost"] for m in self.net.mitigations.values())
        for pct in (30, 60):
            B = int(total * pct / 100)
            g, spent = mitigate.greedy(self.fe, self.net, B)
            self.assertLessEqual(spent, B)
            best = mitigate.best_under(scored, B)
            self.assertLessEqual(best[0], B)
            gs, _ = self.fe.score(*self.fe.mask_of(g))
            key_g = (round(mitigate.total(gs), 9), self.fe.exposure(self.fe.mask_of(g)[0])[0])
            key_e = (round(mitigate.total(best[2]), 9), best[3])
            self.assertLessEqual(key_e, key_g)


if __name__ == "__main__":
    unittest.main()
