#!/usr/bin/env python3
"""Документування вузла: ім'я, інтерфейси й IP, шлюз, версії інструментів, доступність сервера.

    python tools/netcheck.py --target srv --ports 8000 8443
"""
import argparse, importlib.metadata as md, os, platform, socket, ssl, struct, time


def ifaces():
    out = []
    for name in sorted(os.listdir("/sys/class/net")):
        try:
            mac = open(f"/sys/class/net/{name}/address").read().strip()
            mtu = open(f"/sys/class/net/{name}/mtu").read().strip()
        except OSError:
            mac = mtu = "?"
        out.append((name, mac, mtu))
    return out


def addrs():
    res = set()
    try:
        cur = None
        for line in open("/proc/net/fib_trie"):
            p = line.split()
            if p and p[0] in ("|--", "+--"):
                cur = p[1]
            elif "32 host LOCAL" in line and cur:
                res.add(cur)
    except OSError:
        pass
    return sorted(res)


def gateway():
    for line in open("/proc/net/route").readlines()[1:]:
        f = line.split()
        if f[1] == "00000000":
            return socket.inet_ntoa(struct.pack("<L", int(f[2], 16))), f[0]
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="srv")
    ap.add_argument("--ports", type=int, nargs="*", default=[8000, 8443])
    a = ap.parse_args()
    gw, dev = gateway()
    print(f"Вузол: {socket.gethostname()}   ОС: {platform.system()} {platform.release().split('-')[0]}   "
          f"Python {platform.python_version()}   {ssl.OPENSSL_VERSION.split(' ')[0]} {ssl.OPENSSL_VERSION.split(' ')[1]}")
    for n, mac, mtu in ifaces():
        print(f"  інтерфейс {n:<5} MAC {mac}  MTU {mtu}")
    print(f"  IP-адреси: {', '.join(addrs())};  шлюз {gw} ({dev})")
    pk = []
    for p in ("fastapi", "uvicorn", "requests", "bcrypt", "PyJWT", "pyotp", "cryptography"):
        try:
            pk.append(f"{p} {md.version(p)}")
        except md.PackageNotFoundError:
            pass
    print(f"  інструменти: {', '.join(pk)}")
    if a.target:
        ip = socket.gethostbyname(a.target)
        print(f"Сервер {a.target} → {ip}")
        for port in a.ports:
            ts = []
            for _ in range(4):
                t = time.perf_counter()
                try:
                    socket.create_connection((ip, port), timeout=2).close()
                    ts.append((time.perf_counter() - t) * 1000)
                except OSError as e:
                    print(f"  TCP {ip}:{port}: {type(e).__name__}")
                    break
            if ts:
                print(f"  TCP {ip}:{port}: 4/4 з'єднань, час встановлення мін/сер/макс "
                      f"{min(ts):.2f}/{sum(ts) / len(ts):.2f}/{max(ts):.2f} мс")


if __name__ == "__main__":
    main()
