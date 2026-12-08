#!/usr/bin/env python3
"""Аналіз журналу server/logs/app.jsonl (+ ротовані *.1…*.5).

    python tools/analyze_logs.py                                   # підсумок і аномалії
    python tools/analyze_logs.py --event login_failed              # фільтр за типом (префікс: --event login_)
    python tools/analyze_logs.py --user alice --since 2026-12-08T21:00 --until 2026-12-08T21:30
    python tools/analyze_logs.py --ip 10.57.0.66 --status 429 --tail 10
    python tools/analyze_logs.py --report reports/log_report.md
Час у журналі – UTC.
"""
import argparse, glob, json, os, statistics
from collections import Counter, defaultdict
from datetime import datetime

R, Y, G, B, D, X = "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[1m", "\x1b[2m", "\x1b[0m"
SUSPICIOUS = {"login_failed", "login_blocked", "account_locked", "rate_limited", "token_invalid", "token_expired",
              "token_revoked", "auth_missing_token", "access_denied", "refresh_reuse_detected",
              "insecure_channel_blocked", "validation_error", "mfa_enable_failed", "error"}


def load(path):
    files = sorted(glob.glob(path + ".[0-9]*"), key=lambda p: -int(p.rsplit(".", 1)[1])) + [path]
    out, bad = [], 0
    for fp in (f for f in files if os.path.exists(f)):
        for line in open(fp, encoding="utf-8"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                bad += 1
    return out, bad, [f for f in files if os.path.exists(f)]


def ts(e):
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))


def match(e, a):
    if a.event and not (e["event"] == a.event or (a.event.endswith("_") and e["event"].startswith(a.event))):
        return False
    if a.user and e.get("user") != a.user:
        return False
    if a.ip and e.get("ip") != a.ip:
        return False
    if a.status and str(e.get("status")) != str(a.status):
        return False
    if a.path and not str(e.get("path", "")).startswith(a.path):
        return False
    if a.level and e.get("level") != a.level.upper():
        return False
    if a.since and e["ts"] < a.since:
        return False
    if a.until and e["ts"] > a.until:
        return False
    return True


def analyze(ev, threshold=5):
    A = {"n": len(ev), "events": Counter(e["event"] for e in ev)}
    req = [e for e in ev if e["event"] == "request"]
    A["status"] = Counter(e.get("status") for e in req)
    A["scheme"] = Counter(e.get("scheme") for e in req)
    A["susp_ip"] = Counter(e.get("ip") for e in ev if e["event"] in SUSPICIOUS)
    A["fail_user"] = Counter(e.get("user") for e in ev if e["event"] == "login_failed")
    A["fail_reason"] = Counter(e.get("reason") for e in ev if e["event"] == "login_failed")
    A["ok_user"] = Counter(e.get("user") for e in ev if e["event"] == "login_success")
    A["tok_reason"] = Counter(f"{e['event']}:{e.get('reason', '-')}" for e in ev
                              if e["event"] in ("token_invalid", "token_expired", "token_revoked", "auth_missing_token"))
    lat = defaultdict(list)
    for e in req:
        lat[e.get("path", "?").split("?")[0]].append(e.get("ms", 0))
    A["lat"] = {p: (statistics.median(v), max(v), len(v)) for p, v in lat.items() if len(v) >= 3}
    ano = []
    for ip, n in A["susp_ip"].most_common():
        if n >= threshold:
            kinds = Counter(e["event"] for e in ev if e.get("ip") == ip and e["event"] in SUSPICIOUS)
            ano.append(("HIGH", f"IP {ip}: {n} підозрілих подій", ", ".join(f"{k}×{v}" for k, v in kinds.most_common(4))))
    by_ip = defaultdict(list)
    for e in ev:
        if e["event"] == "login_failed":
            by_ip[e.get("ip")].append(e)
    for ip, lst in by_ip.items():
        ep = [lst[0]]
        for e in lst[1:] + [None]:
            if e is not None and (ts(e) - ts(ep[-1])).total_seconds() <= 60:
                ep.append(e)
                continue
            if len(ep) >= 3:
                ano.append(("HIGH", f"Перебір паролів з {ip}: {len(ep)} невдалих входів поспіль",
                            f"логіни {','.join(sorted({str(x.get('user')) for x in ep}))}, {ep[0]['ts'][11:19]}–{ep[-1]['ts'][11:19]} UTC"))
            if e is not None:
                ep = [e]
    for e in ev:
        if e["event"] == "account_locked":
            ano.append(("HIGH", f"Блокування {e.get('key')} на {e.get('lock_s')} с", f"{e['ts'][11:19]} UTC"))
        elif e["event"] == "refresh_reuse_detected":
            ano.append(("HIGH", "Повторне використання refresh-токена (можлива крадіжка) – сесію відкликано", f"IP {e.get('ip')}"))
        elif e["event"] == "token_invalid" and str(e.get("reason", "")).startswith(("alg_not_allowed", "bad_signature")):
            ano.append(("HIGH", f"Підроблений JWT ({e.get('reason')})", f"IP {e.get('ip')}, {e.get('path')}"))
        elif e["event"] == "access_denied":
            ano.append(("MEDIUM", f"Відмова в доступі: {e.get('user')} → {e.get('path')} (потрібно {e.get('need')})", f"IP {e.get('ip')}"))
        elif e["event"] == "insecure_channel_blocked":
            ano.append(("MEDIUM", f"Спроба звернення без TLS до {e.get('path')}", f"IP {e.get('ip')}"))
        elif e["event"] == "error":
            ano.append(("HIGH", f"Помилка сервера {e.get('err')} на {e.get('path')}", ""))
    rl = Counter(e.get("ip") for e in ev if e["event"] == "rate_limited")
    for ip, n in rl.items():
        ano.append(("MEDIUM", f"Лімітування: {n} запитів з {ip} відхилено (429)", ""))
    grouped = Counter(ano)                                   # однакові випадки – одним рядком з лічильником
    ano = [(s, t + (f" ×{n}" if n > 1 else ""), d) for (s, t, d), n in grouped.items()]
    ano.sort(key=lambda x: x[0] != "HIGH")
    return A, ano


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log", nargs="?", default="server/logs/app.jsonl")
    for k in ("event", "user", "ip", "status", "path", "level", "since", "until"):
        ap.add_argument(f"--{k}")
    ap.add_argument("--tail", type=int)
    ap.add_argument("--threshold", type=int, default=5)
    ap.add_argument("--report")
    a = ap.parse_args()
    ev, bad, files = load(a.log)
    if any(getattr(a, k) for k in ("event", "user", "ip", "status", "path", "level", "since", "until")) or a.tail:
        sel = [e for e in ev if match(e, a)]
        print(f"{B}Фільтр{X}: " + " ".join(f"{k}={getattr(a, k)}" for k in ("event", "user", "ip", "status", "path",
              "level", "since", "until") if getattr(a, k)) + f" → {len(sel)} з {len(ev)} записів")
        for e in sel[-(a.tail or 12):]:
            c = R if e.get("level") == "ERROR" else Y if e.get("level") == "WARNING" else ""
            rest = {k: v for k, v in e.items() if k not in ("ts", "level", "event")}
            print(f"  {e['ts'][11:23]} {c}{e.get('level', ''):<7}{X} {e['event']:<22} {json.dumps(rest, ensure_ascii=False)[:105]}")
        print(f"  за типом: {dict(Counter(e['event'] for e in sel).most_common(6))}")
        return
    A, ano = analyze(ev, a.threshold)
    print(f"{B}Журнал{X} {', '.join(files)}: {A['n']} записів ({bad} пошкоджених), {ev[0]['ts'][:19]} – {ev[-1]['ts'][11:19]} UTC")
    print(f"{B}Події{X}: " + ", ".join(f"{k}={v}" for k, v in sorted(A["events"].items())))
    print(f"{B}HTTP-статуси{X}: {dict(sorted(A['status'].items()))}; канали: {dict(A['scheme'])}")
    print(f"{B}Входи{X}: успішні {dict(A['ok_user'])}; невдалі {dict(A['fail_user'])} причини {dict(A['fail_reason'])}")
    print(f"{B}Токени{X}: {dict(A['tok_reason'])}")
    print(f"{B}Топ IP за підозрілими подіями{X}: {dict(A['susp_ip'].most_common(4))}")
    print(f"{B}Час обробки (медіана / max, мс){X}: " + ", ".join(
        f"{p} {m:.1f}/{mx:.0f}" for p, (m, mx, n) in sorted(A["lat"].items(), key=lambda x: -x[1][0])[:6]))
    print(f"{B}Аномалії{X}: {len(ano)}")
    for s, t, d in ano:
        print(f"  {R if s == 'HIGH' else Y}{s:<6}{X} {t}" + (f" {D}({d}){X}" if d else ""))
    if a.report:
        os.makedirs(os.path.dirname(a.report) or ".", exist_ok=True)
        with open(a.report, "w", encoding="utf-8") as f:
            f.write(f"# Звіт аналізу журналу\n\nЗаписів: {A['n']}, період {ev[0]['ts']} – {ev[-1]['ts']} (UTC)\n\n")
            f.write("## Події\n\n| Подія | К-сть |\n|---|---|\n" + "".join(f"| {k} | {v} |\n" for k, v in sorted(A["events"].items())))
            f.write(f"\n## HTTP-статуси\n\n{dict(sorted(A['status'].items()))}\n\n## Аномалії\n\n| Рівень | Опис | Деталі |\n|---|---|---|\n")
            f.write("".join(f"| {s} | {t} | {d} |\n" for s, t, d in ano))
        print(f"Звіт збережено: {a.report}")


if __name__ == "__main__":
    main()
