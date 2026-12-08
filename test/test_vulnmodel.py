import unittest

import _path  # noqa: F401
import vulnmodel as vm


class VulnModelTests(unittest.TestCase):
    def test_vector_parsing_and_probability(self):
        v = vm.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(v["AC"], "L")
        cl = vm.classify(vm.load_record("CVE-2021-44228"), vm.load_kev().get("CVE-2021-44228"), 5044)
        self.assertEqual(cl["p"], 1.0)
        self.assertEqual(cl["consequence"], "rce")

    def test_zerologon_override_is_logged(self):
        cl = vm.classify(vm.load_record("CVE-2020-1472"), vm.load_kev().get("CVE-2020-1472"), 445)
        self.assertEqual(cl["av_eff"], "network")
        self.assertEqual(cl["consequence"], "remote_privesc")
        self.assertTrue(any("AV:L" in e for e in cl["evidence"]))

    def test_apache_path_traversal_is_code_execution_via_kev_text(self):
        cl = vm.classify(vm.load_record("CVE-2021-41773"), vm.load_kev().get("CVE-2021-41773"), 443)
        self.assertEqual(cl["consequence"], "rce")

    def test_missing_cvss_is_imputed_and_flagged(self):
        cl = vm.classify(vm.load_record("CVE-2011-2523"), None, 21)
        self.assertEqual(cl["vector_source"], "imputed-from-description")

    def test_local_component_is_lpe(self):
        cl = vm.classify(vm.load_record("CVE-2016-5195"), vm.load_kev().get("CVE-2016-5195"), 0)
        self.assertEqual(cl["consequence"], "lpe")
        self.assertEqual(vm.pr_needed(cl["pr_eff"]), "user")


if __name__ == "__main__":
    unittest.main()
