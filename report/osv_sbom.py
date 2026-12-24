#!/usr/bin/env python3
"""把 SBOM 的 deb / apk 套件改成原始碼套件名，供 OSV-Scanner 比對。
OSV 的 Debian、Ubuntu、Alpine 資料以原始碼套件名建檔（zlib），SBOM 記錄的是二進位套件名（zlib1g），
不轉換就查不到。syft 把原始碼套件寫在 purl 的 upstream 參數：upstream=zlib 或 upstream=zlib%401.2。
另外剔除 osv-scanner 2.3.3 離線模式無法處理的元件，並在 stderr 警告：
  - GitHub Actions：不支援，載入該漏洞庫會 panic
  - Ubuntu 核心套件：記錄太多，單一套件就會讓比對逾時；核心漏洞只看 Trivy 結果
用法：osv_sbom.py <輸入.cdx.json> <輸出.cdx.json>
"""
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote

SOURCE_NAMED_PREFIXES = ("pkg:deb/", "pkg:apk/")


def source_purl(purl):
    """回傳 (原始碼套件名, 改用原始碼套件的 purl)；不需轉換時回傳 (None, 原 purl)。"""
    base, _, query = purl.partition("?")
    upstream = parse_qs(query).get("upstream", [""])[0]
    if not purl.startswith(SOURCE_NAMED_PREFIXES) or not upstream:
        return None, purl
    path, _, version = base.rpartition("@")
    name, _, source_version = upstream.partition("@")
    version = source_version or unquote(version)
    return name, f"{path.rpartition('/')[0]}/{quote(name, safe='')}@{quote(version, safe='')}?{query}"


def is_unsupported(purl):
    return purl.startswith("pkg:github/") or (purl.startswith("pkg:deb/ubuntu/linux-") and "upstream=linux" in purl)


def deduplicate(components):
    """同一原始碼套件會有多個二進位套件，只留一筆，避免 OSV-Scanner 重複比對。"""
    unique = {}
    for component in components:
        purl = component.get("purl") or ""
        key = purl.partition("?")[0] if purl.startswith(SOURCE_NAMED_PREFIXES) else purl
        if purl:
            unique.setdefault(key, component)
    return list(unique.values())


def convert(bom):
    """就地轉換 bom，回傳剔除的元件數。"""
    components = bom.get("components") or []
    kept = [c for c in components if not is_unsupported(c.get("purl") or "")]
    for component in kept:
        if component.get("purl"):
            _, component["purl"] = source_purl(component["purl"])
    bom["components"] = deduplicate(kept)
    return len(components) - len(kept)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("用法：osv_sbom.py <輸入.cdx.json> <輸出.cdx.json>")
    source, target = map(Path, sys.argv[1:])
    bom = json.loads(source.read_text(encoding="utf-8"))
    dropped = convert(bom)
    target.write_text(json.dumps(bom), encoding="utf-8")
    if dropped:
        print(f"WARN {dropped} 個元件不在 OSV 離線比對範圍（GitHub Actions、Ubuntu 核心）：{source.name}", file=sys.stderr)
