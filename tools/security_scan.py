#!/usr/bin/env python3
"""Базовий сканер типових вразливостей і секретів у репозиторії (використовується в CI).

    python tools/security_scan.py [--json reports/security_scan.json]
Код виходу 1, якщо є знахідки рівня HIGH. Рядок можна виключити коментарем «# sna: ignore».
"""
import argparse, json, os, re, subprocess, sys

RULES = [
    ("HIGH", "TLS-перевірку вимкнено", r"verify\s*=\s*False|_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False"),
    ("HIGH", "JWT без перевірки підпису / alg=none", r"verify_signature['\"]?\s*:\s*False|algorithms\s*=\s*\[[^\]]*['\"]none['\"]"),
    ("HIGH", "Захардкоджений секрет", r"(?i)(secret|passw(or)?d|api[_-]?key|token)\s*=\s*['\"][^'\"\s]{8,}['\"]"),
    ("HIGH", "Приватний ключ у коді", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    ("HIGH", "Виконання довільного коду", r"\beval\(|\bexec\(|pickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)"),
    ("MEDIUM", "Виклик оболонки з shell=True", r"shell\s*=\s*True"),
    ("MEDIUM", "Слабкий геш для секретів", r"hashlib\.(md5|sha1)\("),
    ("MEDIUM", "Режим налагодження", r"debug\s*=\s*True|reload\s*=\s*True"),
    ("LOW", "Прослуховування всіх інтерфейсів", r"['\"]0\.0\.0\.0['\"]"),
]
SENSITIVE_FILES = re.compile(r"(\.key|\.pem|\.p12|users\.json|\.env|session\.json|mfa\.key)$")
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "venv", ".venv", "reports"}


def tracked_files(root):
    try:
        out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout
        return [f for f in out.splitlines() if f]
    except (OSError, subprocess.CalledProcessError):
        files = []
        for d, ds, fs in os.walk(root):
            ds[:] = [x for x in ds if x not in SKIP_DIRS and not x.startswith("data")]
            files += [os.path.relpath(os.path.join(d, f), root) for f in fs]
        return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--json")
    a = ap.parse_args()
    files = tracked_files(a.root)
    findings = []
    for f in files:
        if SENSITIVE_FILES.search(f) and not f.startswith("tests/"):
            findings.append({"sev": "HIGH", "rule": "Чутливий файл у репозиторії", "file": f, "line": 0, "code": ""})
        if not f.endswith((".py", ".sh", ".yml", ".yaml", ".toml", ".cfg", ".ini")) or f.startswith("tests/") \
                or f == "tools/security_scan.py":
            continue
        try:
            lines = open(os.path.join(a.root, f), encoding="utf-8").read().splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for i, line in enumerate(lines, 1):
            if "sna: ignore" in line:
                continue
            for sev, name, rx in RULES:
                if re.search(rx, line):
                    findings.append({"sev": sev, "rule": name, "file": f, "line": i, "code": line.strip()[:100]})
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda x: (order[x["sev"]], x["file"], x["line"]))
    print(f"security_scan: перевірено {len(files)} файлів, правил {len(RULES) + 1}")
    for x in findings:
        print(f"  [{x['sev']}] {x['rule']}: {x['file']}:{x['line']}  {x['code']}")
    cnt = {s: sum(1 for x in findings if x["sev"] == s) for s in order}
    print(f"Підсумок: HIGH={cnt['HIGH']} MEDIUM={cnt['MEDIUM']} LOW={cnt['LOW']}")
    if a.json:
        os.makedirs(os.path.dirname(a.json) or ".", exist_ok=True)
        json.dump({"files": len(files), "findings": findings, "summary": cnt}, open(a.json, "w"), ensure_ascii=False, indent=1)
    sys.exit(1 if cnt["HIGH"] else 0)


if __name__ == "__main__":
    main()
