"""Зведення звітів сканування «до / після» (запускається з кореня репозиторію).
Виводить таблиці в консоль і зберігає scans/summary.json (використовується у звіті)."""
import json
from collections import Counter
from pathlib import Path

S = Path("scans")
SCOPE = ("vulnerabilities/csrf/", "vulnerabilities/weak_id/", "vulnerabilities/sqli/",
         "vulnerabilities/xss_r/", "vulnerabilities/xss_s/", "dvwa/includes/dvwaPage.inc.php")


def load(p):
    return json.loads((S / p).read_text(encoding="utf-8"))


def rule(r):
    return r["check_id"].split(".")[-1]


out = {}
for t in ("before", "after"):
    res = load(f"{t}/semgrep.json")["results"]
    scope = [r for r in res if r["path"].startswith(SCOPE)]
    out[t] = {
        "semgrep_total": len(res),
        "semgrep_files": len(load(f"{t}/semgrep.json")["paths"]["scanned"]),
        "semgrep_by_rule": dict(Counter(rule(r) for r in res).most_common()),
        "semgrep_by_severity": dict(Counter(r["extra"]["severity"] for r in res)),
        "scope_total": len(scope),
        "scope_findings": sorted(f"{rule(r)}  {r['path']}:{r['start']['line']}" for r in scope),
        "custom_total": sum(rule(r).startswith("rgr16-") for r in res),
        "custom_findings": sorted(f"{rule(r)}  {r['path']}:{r['start']['line']}"
                                  for r in res if rule(r).startswith("rgr16-")),
        "gitleaks": [f"{g['RuleID']}  {g['File'].replace('/repo/', '')}" for g in load(f"{t}/gitleaks.json")],
    }
out["gitleaks_repo"] = [f"{g['RuleID']}  {g['File']}  (коміт {g['Commit'][:7]})"
                        for g in load("after/gitleaks-repo.json")]

img = load("sca/trivy-image.json")
vulns = [v for r in img.get("Results", []) for v in (r.get("Vulnerabilities") or [])]
sev = Counter(v["Severity"] for v in vulns)
pk = Counter()
for v in vulns:
    if v["Severity"] == "CRITICAL":
        pk[v["PkgName"]] += 1
comp = load("sca/trivy-composer.json")
out["sca"] = {
    "os": f"{img['Metadata']['OS']['Family']} {img['Metadata']['OS']['Name']}",
    "total": len(vulns),
    "by_severity": {k: sev.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")},
    "fixable": sum(1 for v in vulns if v.get("FixedVersion")),
    "critical": sorted({(v["VulnerabilityID"], v["PkgName"].split("-")[0] if v["PkgName"].startswith("apache2") else v["PkgName"],
                         v.get("FixedVersion", ""), (v.get("Title") or "")[:90])
                        for v in vulns if v["Severity"] == "CRITICAL"}),
    "composer_targets": [r["Target"] for r in comp.get("Results", [])],
    "composer_vulns": sum(len(r.get("Vulnerabilities") or []) for r in comp.get("Results", [])),
    "sbom_components": len(load("sca/sbom.cdx.json")["components"]),
}
(S / "summary.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

for t in ("before", "after"):
    o = out[t]
    print(f"\n=== {t.upper()} ===")
    print(f"Semgrep: {o['semgrep_total']} знахідок у {o['semgrep_files']} файлах; {o['semgrep_by_severity']}")
    print(f"  у модулях обсягу аудиту: {o['scope_total']}; власні правила rgr16-*: {o['custom_total']}")
    for f in o["scope_findings"]:
        print("   ", f)
    print(f"Gitleaks: {len(o['gitleaks'])}  {o['gitleaks']}")
print(f"\nGitleaks (репозиторій РГР з історією): {out['gitleaks_repo']}")
s = out["sca"]
print(f"\nSCA (Trivy) образ {s['os']}: {s['total']} CVE {s['by_severity']}, з виправленням: {s['fixable']}")
print(f"  composer ({', '.join(s['composer_targets'])}): {s['composer_vulns']} CVE; SBOM компонентів: {s['sbom_components']}")
for c in s["critical"]:
    print("   CRITICAL", *c)
