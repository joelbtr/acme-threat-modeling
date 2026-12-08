import copy
import unittest

import _path  # noqa: F401
import loader
from common import read_json


class LoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = read_json(_path.RAW)
        cls.net = loader.load(_path.NET)

    def problems(self, mutate):
        raw = copy.deepcopy(self.raw)
        mutate(raw)
        return loader.validate(raw)[0]

    def test_valid_file_loads(self):
        n = loader.load(_path.RAW)
        self.assertEqual(len(n.hosts), 27)
        self.assertEqual(len(n.zones), 7)
        self.assertEqual(len(n.mitigations), 18)

    def test_rejects_missing_top_level_key(self):
        p = self.problems(lambda r: r.pop("goals"))
        self.assertTrue(any("missing top-level key 'goals'" in x for x in p))

    def test_rejects_duplicate_host_and_unknown_zone(self):
        def m(r):
            r["network"]["hosts"][1]["id"] = "H01"
            r["network"]["hosts"][2]["zone"] = "moon"
        p = self.problems(m)
        self.assertTrue(any("duplicate host id 'H01'" in x for x in p))
        self.assertTrue(any("unknown zone 'moon'" in x for x in p))

    def test_rejects_bad_cve_and_service_reference(self):
        def m(r):
            r["network"]["hosts"][0]["vulnerabilities"][0]["cve"] = "CVE-12-3"
            r["network"]["hosts"][3]["vulnerabilities"][0]["service"] = "nope"
        p = self.problems(m)
        self.assertTrue(any("malformed CVE" in x for x in p))
        self.assertTrue(any("not declared on the host" in x for x in p))

    def test_rejects_bad_cost_total_and_port(self):
        def m(r):
            r["total_mitigation_cost"] += 1
            r["network"]["firewall_rules"][0]["ports"] = [70000]
        p = self.problems(m)
        self.assertTrue(any("total_mitigation_cost" in x for x in p))
        self.assertTrue(any("ports must be" in x for x in p))

    def test_missing_file_raises_clear_error(self):
        with self.assertRaises(loader.NetworkModelError) as cm:
            loader.load("/nonexistent/network.json")
        self.assertIn("file not found", str(cm.exception))

    def test_reachability_follows_rules(self):
        n = self.net
        self.assertTrue(n.reach("H01", "H20", 3306))
        self.assertFalse(n.reach(loader.INTERNET, "H20", 3306))
        self.assertTrue(n.reach("H10", "H13", 445))
        self.assertFalse(n.reach("H13", "H26", 22))
        self.assertTrue(n.chains(loader.INTERNET, "H15", 8090))

    def test_blocked_flow_overrides_allow(self):
        n = loader.Network(self.net.raw, blocked=[("H01", "H20", 3306)])
        self.assertFalse(n.reach("H01", "H20", 3306))
        self.assertTrue(n.reach("H17", "H20", 3306))

    def test_dormant_trust_is_reported(self):
        ids = [f["id"] for f in loader.findings(self.net)]
        self.assertIn("W-TRUST-T8", ids)


if __name__ == "__main__":
    unittest.main()
