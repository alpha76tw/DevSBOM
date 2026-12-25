#!/usr/bin/env python3
"""把 Trivy 與 OSV-Scanner 的比對結果整理成排查清單（CSV）。
source 欄：both = 兩者都找到；trivy / osv = 只有一方找到，要人工確認。
同一台主機上，漏洞 ID 或別名（如 CVE）相同就算同一筆；套件名稱不比對，
因為兩者對 OS 套件的命名不同（例：Debian 的二進位套件名 vs 原始碼套件名）。
排序：KEV 已被利用 → 元件正在提供網路服務 → 嚴重度 → 主機。
用法：report.py <收集結果目錄> <kev.json>
測試：python3 -m unittest report_test.py
"""
import csv
import json
import sys
from pathlib import Path

from osv_sbom import source_purl

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
CSV_COLUMNS = ["kev", "exposed", "severity", "source", "host", "package", "version", "vuln", "fix", "sbom", "path"]
NO_VALUE = {"", "-"}


def load_kev_ids(kev_path):
    """KEV 檔不存在是錯誤（情資包未載入），不是「沒有 KEV」。"""
    return {v["cveID"] for v in json.loads(Path(kev_path).read_text(encoding="utf-8"))["vulnerabilities"]}


def load_listening_services(host_dir):
    """回傳 {套件名或程序名: {監聽位址}}，來源為 collect-linux.sh 的 services.tsv。"""
    services = {}
    for tsv in host_dir.glob("*.services.tsv"):
        with tsv.open(encoding="utf-8") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                for key in {row.get("package", ""), row.get("process", "")} - NO_VALUE:
                    services.setdefault(key, set()).add(row["listen"])
    return services


def load_osv_findings(host_dir):
    """回傳 osv-scanner 結果：[(sbom 名, package dict, vuln dict)]。"""
    found = []
    for result_file in sorted(host_dir.glob("*.osv.json")):
        sbom = result_file.name.removesuffix(".osv.json")
        report = json.loads(result_file.read_text(encoding="utf-8"))
        for result in report.get("results") or []:
            for pkg in result.get("packages") or []:
                for vuln in pkg.get("vulnerabilities") or []:
                    found.append((sbom, pkg["package"], vuln))
    return found


def load_source_binaries(host_dir):
    """回傳 {原始碼套件名: {二進位套件名}}。OSV 結果是原始碼套件名，服務對照是二進位套件名。"""
    binaries = {}
    for sbom in host_dir.glob("*.cdx.json"):
        for component in json.loads(sbom.read_text(encoding="utf-8")).get("components") or []:
            source, _ = source_purl(component.get("purl") or "")
            if source:
                binaries.setdefault(source, set()).add(component["name"])
    return binaries


def osv_ids(vuln):
    """Debian / Ubuntu 的記錄把 CVE 放在 upstream，其他生態系放在 aliases。"""
    return {vuln["id"], *(vuln.get("aliases") or []), *(vuln.get("upstream") or [])}


def build_findings(scan_root, kev_ids):
    findings = []
    host_dirs = {p.parent for p in Path(scan_root).rglob("*.trivy.json")} | \
                {p.parent for p in Path(scan_root).rglob("*.osv.json")}
    for host_dir in sorted(host_dirs):
        findings += build_host_findings(host_dir, kev_ids)
    findings.sort(key=lambda r: (not r["kev"], not r["exposed"], SEVERITY_RANK.get(r["severity"], 9), r["host"]))
    return findings


def build_host_findings(host_dir, kev_ids):
    host, services = host_dir.name, load_listening_services(host_dir)
    osv, binaries = load_osv_findings(host_dir), load_source_binaries(host_dir)
    osv_id_sets = [osv_ids(vuln) for _, _, vuln in osv]
    seen, rows = set(), []

    for result_file in sorted(host_dir.glob("*.trivy.json")):
        report = json.loads(result_file.read_text(encoding="utf-8"))
        for result in report.get("Results") or []:
            for vuln in result.get("Vulnerabilities") or []:
                key = (vuln["PkgName"], vuln["InstalledVersion"], vuln["VulnerabilityID"])
                if key in seen:
                    continue
                seen.add(key)
                in_osv = any(vuln["VulnerabilityID"] in ids for ids in osv_id_sets)
                rows.append({
                    "kev": "Y" if vuln["VulnerabilityID"] in kev_ids else "",
                    "exposed": " ".join(sorted(services.get(vuln["PkgName"], ()))),
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "source": "both" if in_osv else "trivy",
                    "host": host,
                    "package": vuln["PkgName"],
                    "version": vuln["InstalledVersion"],
                    "vuln": vuln["VulnerabilityID"],
                    "fix": vuln.get("FixedVersion", ""),
                    "sbom": result_file.name.removesuffix(".trivy.json"),
                    "path": vuln.get("PkgPath", ""),
                })

    trivy_ids = {key[2] for key in seen}
    for sbom, pkg, vuln in osv:
        ids = osv_ids(vuln)
        key = (pkg["name"], pkg.get("version", ""), vuln["id"])
        if ids & trivy_ids or key in seen:
            continue
        seen.add(key)
        listening = set().union(*(services.get(n, ()) for n in {pkg["name"], *binaries.get(pkg["name"], ())}))
        severity = (vuln.get("database_specific") or {}).get("severity", "UNKNOWN").upper()
        rows.append({
            "kev": "Y" if ids & kev_ids else "",
            "exposed": " ".join(sorted(listening)),
            "severity": severity if severity in SEVERITY_RANK else "UNKNOWN",
            "source": "osv",
            "host": host,
            "package": pkg["name"],
            "version": pkg.get("version", ""),
            "vuln": vuln["id"],
            "fix": "",
            "sbom": sbom,
            "path": "",
        })
    return rows


def write_csv(findings, out):
    writer = csv.DictWriter(out, CSV_COLUMNS)
    writer.writeheader()
    writer.writerows(findings)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("用法：report.py <收集結果目錄> <kev.json>")
    write_csv(build_findings(sys.argv[1], load_kev_ids(sys.argv[2])), sys.stdout)
