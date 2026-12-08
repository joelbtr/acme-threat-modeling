import unittest

import _path  # noqa: F401
import mapper
from common import out_path, read_json


class MapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        mapper.run(_path.NET)
        cls.s = read_json(out_path("mapping_summary.json"))
        cls.cat = read_json(out_path("cve_catalog.json"))

    def test_all_22_cves_present_none_dropped(self):
        self.assertEqual(self.s["cves"], 22)
        self.assertEqual(len(self.cat["cves"]), 22)

    def test_unmapped_entries_have_reason(self):
        for cve, reason in self.s["unmapped_strict"].items():
            self.assertTrue(len(reason) > 10, cve)
        self.assertEqual(len(self.s["unmapped_strict"]) + self.s["strict_mapped"], 22)

    def test_alternative_chain_covers_everything(self):
        self.assertEqual(self.s["any_mapped"], 22)

    def test_versions_are_pinned(self):
        self.assertEqual(self.s["versions"]["attack"], "20.1")
        self.assertEqual(self.s["versions"]["capec"], "3.9")

    def test_every_technique_has_tactic_and_stride(self):
        for e in self.cat["cves"].values():
            for t in e["alt"] + [x["technique"] for x in e["strict"]]:
                self.assertTrue(t["tactics"], t["id"])
                self.assertTrue(t["stride"], t["id"])


if __name__ == "__main__":
    unittest.main()
