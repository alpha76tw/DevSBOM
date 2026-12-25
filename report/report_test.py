import io
import json
import tempfile
import unittest
from pathlib import Path

import osv_sbom
import report


def trivy_vuln(vid, pkg, sev, fix="9"):
    return {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": "1", "Severity": sev, "FixedVersion": fix}


class BuildFindingsTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        host = self.root / "web01"
        host.mkdir()
        (host / "web01.services.tsv").write_text(
            "proto\tlisten\tprocess\texe\tpackage\ntcp\t0.0.0.0:443\tnginx\t/usr/sbin/nginx\tnginx-core\n")
        (host / "web01.host.trivy.json").write_text(json.dumps({"Results": [
            {"Vulnerabilities": [trivy_vuln("CVE-1", "zlib", "CRITICAL"), trivy_vuln("CVE-2", "nginx-core", "MEDIUM")]},
            {"Vulnerabilities": [trivy_vuln("CVE-3", "log4j", "LOW"), trivy_vuln("CVE-3", "log4j", "LOW")]},
            {"Vulnerabilities": None},
        ]}))

    def test_orders_kev_then_exposed_then_severity(self):
        ids = [f["vuln"] for f in report.build_findings(self.root, {"CVE-3"})]
        self.assertEqual(ids, ["CVE-3", "CVE-2", "CVE-1"])

    def test_marks_listening_service(self):
        exposed = {f["vuln"]: f["exposed"] for f in report.build_findings(self.root, set())}
        self.assertEqual(exposed["CVE-2"], "0.0.0.0:443")
        self.assertEqual(exposed["CVE-1"], "")

    def test_deduplicates_same_host_package_vuln(self):
        self.assertEqual(len(report.build_findings(self.root, set())), 3)

    def test_csv_has_header_and_rows(self):
        out = io.StringIO()
        report.write_csv(report.build_findings(self.root, set()), out)
        lines = out.getvalue().strip().splitlines()
        self.assertEqual(lines[0], ",".join(report.CSV_COLUMNS))
        self.assertEqual(len(lines), 4)

    def test_trivy_only_when_no_osv_result(self):
        sources = {f["source"] for f in report.build_findings(self.root, set())}
        self.assertEqual(sources, {"trivy"})

    def test_missing_kev_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            report.load_kev_ids(self.root / "nope.json")


def osv_vuln(vid, aliases=(), severity=None):
    vuln = {"id": vid, "aliases": list(aliases)}
    if severity:
        vuln["database_specific"] = {"severity": severity}
    return vuln


class CrossCheckTest(unittest.TestCase):
    """Trivy 與 OSV-Scanner 交叉比對：同主機上 ID 或別名相同，就算兩者都找到。"""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        host = self.root / "web01"
        host.mkdir()
        (host / "web01.host.trivy.json").write_text(json.dumps({"Results": [
            {"Vulnerabilities": [trivy_vuln("CVE-1", "zlib", "CRITICAL"), trivy_vuln("CVE-2", "openssl", "HIGH")]}]}))
        # osv-scanner 2.3.3 --format json 的實際結構（results → packages → vulnerabilities）
        (host / "web01.host.osv.json").write_text(json.dumps({"results": [{"packages": [
            {"package": {"name": "zlib1g", "version": "1", "ecosystem": "Debian"},
             "vulnerabilities": [osv_vuln("DSA-1", ["CVE-1"])]},
            {"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
             "vulnerabilities": [osv_vuln("GHSA-x", ["CVE-9"], "HIGH")]},
        ]}]}))
        self.findings = {f["vuln"]: f for f in report.build_findings(self.root, {"CVE-9"})}

    def test_alias_match_is_both(self):
        self.assertEqual(self.findings["CVE-1"]["source"], "both")

    def test_trivy_only(self):
        self.assertEqual(self.findings["CVE-2"]["source"], "trivy")

    def test_osv_only_row_added(self):
        row = self.findings["GHSA-x"]
        self.assertEqual((row["source"], row["package"], row["severity"]), ("osv", "lodash", "HIGH"))

    def test_osv_only_kev_matched_by_alias_and_sorted_first(self):
        self.assertEqual(self.findings["GHSA-x"]["kev"], "Y")
        ordered = [f["vuln"] for f in report.build_findings(self.root, {"CVE-9"})]
        self.assertEqual(ordered[0], "GHSA-x")

    def test_osv_without_severity_is_unknown(self):
        host = self.root / "web01"
        (host / "web01.host.osv.json").write_text(json.dumps({"results": [{"packages": [
            {"package": {"name": "a", "version": "1"}, "vulnerabilities": [osv_vuln("OSV-1")]}]}]}))
        row = {f["vuln"]: f for f in report.build_findings(self.root, set())}["OSV-1"]
        self.assertEqual(row["severity"], "UNKNOWN")

    def test_upstream_cve_is_both(self):
        host = self.root / "web01"
        vuln = {"id": "UBUNTU-CVE-1", "aliases": None, "upstream": ["CVE-1"]}
        (host / "web01.host.osv.json").write_text(json.dumps({"results": [{"packages": [
            {"package": {"name": "zlib", "version": "1"}, "vulnerabilities": [vuln]}]}]}))
        rows = {f["vuln"]: f for f in report.build_findings(self.root, set())}
        self.assertEqual(rows["CVE-1"]["source"], "both")
        self.assertNotIn("UBUNTU-CVE-1", rows)

    def test_osv_source_package_exposed_via_binary_package(self):
        host = self.root / "web01"
        (host / "web01.services.tsv").write_text(
            "proto\tlisten\tprocess\texe\tpackage\ntcp\t0.0.0.0:22\tsshd\t/usr/sbin/sshd\topenssh-server\n")
        (host / "web01.host.cdx.json").write_text(json.dumps({"components": [
            {"name": "openssh-server", "purl": "pkg:deb/debian/openssh-server@1?upstream=openssh"}]}))
        (host / "web01.host.osv.json").write_text(json.dumps({"results": [{"packages": [
            {"package": {"name": "openssh", "version": "1"}, "vulnerabilities": [osv_vuln("DSA-9")]}]}]}))
        rows = {f["vuln"]: f for f in report.build_findings(self.root, set())}
        self.assertEqual(rows["DSA-9"]["exposed"], "0.0.0.0:22")


class SourcePurlTest(unittest.TestCase):
    def test_deb_uses_upstream_name(self):
        self.assertEqual(osv_sbom.source_purl("pkg:deb/debian/zlib1g@1%3A1.2?upstream=zlib&distro=debian-12"),
                         ("zlib", "pkg:deb/debian/zlib@1%3A1.2?upstream=zlib&distro=debian-12"))

    def test_upstream_version_wins(self):
        self.assertEqual(osv_sbom.source_purl("pkg:deb/debian/gcc-12-base@12.2-14?upstream=gcc%4012.1")[1],
                         "pkg:deb/debian/gcc@12.1?upstream=gcc%4012.1")

    def test_other_ecosystems_unchanged(self):
        for purl in ("pkg:npm/%40a/b@1", "pkg:rpm/rhel/zlib@1?upstream=zlib-1.src.rpm", "pkg:deb/debian/zlib@1", ""):
            self.assertEqual(osv_sbom.source_purl(purl), (None, purl))

    def test_convert_drops_unsupported(self):
        bom = {"components": [{"purl": "pkg:github/actions/checkout@v4"},
                              {"purl": "pkg:deb/ubuntu/linux-libc-dev@6.8?upstream=linux"},
                              {"purl": "pkg:npm/a@1"}, {"name": "x"}]}
        self.assertEqual(osv_sbom.convert(bom), 2)
        self.assertEqual(bom["components"], [{"purl": "pkg:npm/a@1"}])

    def test_convert_merges_binaries_of_same_source(self):
        bom = {"components": [{"purl": "pkg:deb/debian/libssl3@3?arch=amd64&upstream=openssl"},
                              {"purl": "pkg:deb/debian/openssl@3?arch=amd64"}]}
        osv_sbom.convert(bom)
        self.assertEqual(len(bom["components"]), 1)


if __name__ == "__main__":
    unittest.main()
