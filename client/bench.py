#!/usr/bin/env python3
"""Порівняння продуктивності HTTP (:8000) і HTTPS (:8443).

Сервер для вимірювань запускається з SNA_BENCH=1 SNA_RL_RPS=0 (інакше спрацює лімітування).

    python client/bench.py --host srv --n 500 --out bench.json
Режими: нове TCP/TLS-з'єднання на кожен запит; одне постійне з'єднання (keep-alive);
16 паралельних клієнтів (keep-alive); завантаження 1 МіБ (пропускна здатність).
"""
import argparse, http.client, json, os, ssl, statistics, threading, time


def conn(host, port, tls, ctx):
    return http.client.HTTPSConnection(host, port, context=ctx, timeout=10) if tls else \
        http.client.HTTPConnection(host, port, timeout=10)


def one(c, path):
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    if r.status != 200:
        raise RuntimeError(f"{path}: {r.status}")
    return len(body)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def run_seq(host, port, tls, ctx, n, keep, path="/health"):
    lat = []
    c = conn(host, port, tls, ctx) if keep else None
    t0 = time.perf_counter()
    for _ in range(n):
        t = time.perf_counter()
        if not keep:
            c = conn(host, port, tls, ctx)
        one(c, path)
        if not keep:
            c.close()
        lat.append((time.perf_counter() - t) * 1000)
    total = time.perf_counter() - t0
    if keep:
        c.close()
    return {"p50": statistics.median(lat), "p95": pct(lat, 95), "p99": pct(lat, 99), "mean": statistics.fmean(lat),
            "rps": n / total}


def run_par(host, port, tls, ctx, n, threads, path="/health"):
    lat, mu = [], threading.Lock()

    def worker(k):
        c = conn(host, port, tls, ctx)
        loc = []
        for _ in range(k):
            t = time.perf_counter()
            one(c, path)
            loc.append((time.perf_counter() - t) * 1000)
        c.close()
        with mu:
            lat.extend(loc)

    ts = [threading.Thread(target=worker, args=(n // threads,)) for _ in range(threads)]
    t0 = time.perf_counter()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    total = time.perf_counter() - t0
    return {"p50": statistics.median(lat), "p95": pct(lat, 95), "p99": pct(lat, 99), "mean": statistics.fmean(lat),
            "rps": len(lat) / total}


def run_bulk(host, port, tls, ctx, n, size):
    c = conn(host, port, tls, ctx)
    one(c, f"/bench/blob?size={size}")            # прогрів
    t0 = time.perf_counter()
    got = sum(one(c, f"/bench/blob?size={size}") for _ in range(n))
    dt = time.perf_counter() - t0
    c.close()
    return {"mib_s": got / dt / 1048576, "ms_per_mib": dt * 1000 / (got / 1048576)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="srv")
    ap.add_argument("--ca", default=os.environ.get("SNA_CA", "server/certs/ca.crt"))
    ap.add_argument("--n", type=int, default=500)
    ap.add_argument("--threads", type=int, default=16)
    ap.add_argument("--bulk", type=int, default=40, help="кількість завантажень по 1 МіБ")
    ap.add_argument("--out")
    a = ap.parse_args()
    ctx = ssl.create_default_context(cafile=a.ca)
    res = {}
    for tls, port, name in ((False, 8000, "HTTP"), (True, 8443, "HTTPS")):
        run_seq(a.host, port, tls, ctx, 20, True)                       # прогрів
        res[name] = {"new": run_seq(a.host, port, tls, ctx, a.n, False),
                     "keep": run_seq(a.host, port, tls, ctx, a.n, True),
                     "par": run_par(a.host, port, tls, ctx, a.n * 4, a.threads),
                     "bulk": run_bulk(a.host, port, tls, ctx, a.bulk, 1048576)}
    print(f"Сервер {a.host}, GET /health, n={a.n} на режим; паралельно {a.threads} клієнтів × {a.n * 4 // a.threads}; "
          f"завантаження {a.bulk} × 1 МіБ")
    print(f"{'Режим':<30}{'Протокол':<9}{'p50, мс':>9}{'p95, мс':>9}{'p99, мс':>9}{'запитів/с':>11}")
    for key, label in (("new", "нове з'єднання на запит"), ("keep", "keep-alive (1 з'єднання)"),
                       ("par", f"{a.threads} паралельних keep-alive")):
        for name in ("HTTP", "HTTPS"):
            r = res[name][key]
            print(f"{label:<30}{name:<9}{r['p50']:>9.2f}{r['p95']:>9.2f}{r['p99']:>9.2f}{r['rps']:>11.0f}")
    for name in ("HTTP", "HTTPS"):
        b = res[name]["bulk"]
        print(f"{'завантаження 1 МіБ':<30}{name:<9}{b['ms_per_mib']:>9.2f} мс/МіБ{b['mib_s']:>13.0f} МіБ/с")
    h, s = res["HTTP"], res["HTTPS"]
    print(f"Накладні витрати TLS: нове з'єднання +{s['new']['p50'] - h['new']['p50']:.2f} мс медіани "
          f"({(s['new']['p50'] / h['new']['p50'] - 1) * 100:+.0f} %), keep-alive "
          f"{(s['keep']['p50'] / h['keep']['p50'] - 1) * 100:+.0f} %, пропускна здатність "
          f"{(s['bulk']['mib_s'] / h['bulk']['mib_s'] - 1) * 100:+.0f} %")
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1)


if __name__ == "__main__":
    main()
