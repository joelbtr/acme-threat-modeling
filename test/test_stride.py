import unittest

import _path  # noqa: F401
import stride

REQ = ("id", "element", "stride", "violated_property", "description", "trust_boundary_crossed")


class StrideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.th, cls.ex, cls.cnt = stride.run(_path.NET)

    def test_required_columns_filled(self):
        for t in self.th:
            for k in REQ:
                self.assertTrue(t[k], (t["id"], k))

    def test_unique_ids_and_valid_categories(self):
        ids = [t["id"] for t in self.th]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue({t["stride"] for t in self.th} <= set("STRIDE"))

    def test_infeasible_threats_are_excluded_not_listed(self):
        for t in self.th:
            if t["stride"] in "SETI":
                for h in ("H23", "H24", "H25", "H11"):
                    self.assertFalse(t["element"].startswith(h + " ") or t["element"].startswith("DS-" + h), t["id"])
        excl = " ".join(e["element"] for e in self.ex)
        self.assertIn("T8", excl)
        self.assertIn("H23", excl)

    def test_cleartext_flows_flagged(self):
        els = [t["element"] for t in self.th if t["stride"] in "TI" and t["element_type"] == "data flow"]
        self.assertTrue(any(e.startswith("F8") for e in els))


if __name__ == "__main__":
    unittest.main()
