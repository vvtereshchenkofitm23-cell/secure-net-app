#!/usr/bin/env python3
"""Консольний клієнт Secure Net App.

    python client/client.py tls-info
    python client/client.py echo --http --msg "hi"            # нешифровано, :8000
    python client/client.py echo --https --msg "hi"           # TLS, :8443
    python client/client.py login --user alice                # пароль (і OTP за потреби) запитуються
    python client/client.py me | token-info | refresh | logout
    python client/client.py notes-add "текст" | notes | note 1
    python client/client.py admin-users
    python client/client.py mfa-setup | mfa-enable --otp 123456
    python client/client.py brute --user alice --count 8      # перевірка захисту від перебору
    python client/client.py flood --n 60                      # перевірка лімітування
    python client/client.py jwt-attacks                       # спроби обійти контроль доступу

Сесія (токени) зберігається у ~/.secnet/session.json з правами 600.
"""
import argparse, base64, concurrent.futures as cf, getpass, hashlib, hmac, json, os, socket, ssl, sys, time
import warnings

import requests

warnings.filterwarnings("ignore", category=DeprecationWarning)
G, R, Y, B, D, X = "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[1m", "\x1b[2m", "\x1b[0m"
SESSION = os.path.expanduser("~/.secnet/session.json")   # змінюється параметром --profile


def col(code):
    return G if code < 300 else (Y if code in (401, 403, 404, 409, 429) else R)


def show(r, label=""):
    try:
        body = r.json()
    except ValueError:
        body = r.text[:200]
    extra = f"  Retry-After={r.headers['Retry-After']}" if "Retry-After" in r.headers else ""
    print(f"{label}{col(r.status_code)}{r.status_code}{X} {json.dumps(body, ensure_ascii=False)}{extra}")
    return body


# ---------------------------------------------------------------- сесія
def load_session():
    try:
        with open(SESSION, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_session(d):
    os.makedirs(os.path.dirname(SESSION), mode=0o700, exist_ok=True)
    fd = os.open(SESSION, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f)


def b64url_json(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def b64url(b: bytes):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Api:
    def __init__(self, a):
        self.a = a
        self.base = f"https://{a.host}:{a.port}"
        self.s = requests.Session()
        # перевірку сертифіката НЕ вимкнено: довіряємо лише власному CA (або системним CA з --system-ca)
        self.s.verify = True if a.system_ca else a.ca

    def req(self, method, path, token=None, auth=True, **kw):
        h = kw.pop("headers", {})
        tok = token if token is not None else (load_session().get("access_token") if auth else None)
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        return self.s.request(method, self.base + path, headers=h, timeout=10, **kw)


# ---------------------------------------------------------------- команди
def cmd_tls_info(a):
    ctx = ssl.create_default_context(cafile=None if a.system_ca else a.ca)
    t0 = time.perf_counter()
    with socket.create_connection((a.host, a.port), timeout=5) as raw:
        t1 = time.perf_counter()
        with ctx.wrap_socket(raw, server_hostname=a.host) as s:
            t2 = time.perf_counter()
            c, der = s.getpeercert(), s.getpeercert(binary_form=True)
            name, _, bits = s.cipher()
            print(f"{B}[1]{X} TCP {a.host}:{a.port} → {s.getpeername()[0]} ({(t1 - t0) * 1000:.1f} мс)")
            print(f"{B}[2]{X} TLS-рукостискання ({(t2 - t1) * 1000:.1f} мс): {G}{s.version()}{X}, {G}{name}{X} ({bits} біт)")
            subj = ", ".join(f"{k}={v}" for x in c["subject"] for k, v in x)
            iss = ", ".join(f"{k}={v}" for x in c["issuer"] for k, v in x)
            san = ", ".join(f"{'IP' if t.startswith('IP') else t}:{v}" for t, v in c.get("subjectAltName", ()))
            print(f"{B}[3]{X} Сертифікат сервера")
            for k, v in (("Subject", subj), ("Issuer", iss), ("SAN", san), ("Строк дії", f"{c['notBefore']} – {c['notAfter']}"),
                         ("Серійний номер", c["serialNumber"]), ("SHA-256", hashlib.sha256(der).hexdigest().upper()[:40] + "…")):
                print(f"    {k:<16}{v}")
            try:
                from cryptography import x509
                from cryptography.x509.oid import NameOID
                chain = [x509.load_der_x509_certificate(d if isinstance(d, bytes) else d.public_bytes(ssl.ENCODING_DER))
                         .subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value for d in s.get_verified_chain()]
                print(f"    {'Ланцюжок':<16}{' → '.join(chain)}")
            except Exception:
                pass
            print(f"{B}[4]{X} Перевірка: {G}ланцюжок до довіреного CA валідний, {a.host} є в SAN{X}")


def cmd_echo(a, api):
    if a.http:
        url = f"http://{a.host}:{a.http_port}/echo"
        print(f"{D}POST {url} (без шифрування){X}")
        show(requests.post(url, json={"msg": a.msg}, timeout=5))
    else:
        print(f"{D}POST {api.base}/echo (TLS, довіра: {'системні CA' if a.system_ca else a.ca}){X}")
        show(api.req("POST", "/echo", auth=False, json={"msg": a.msg}))


def cmd_login(a, api):
    pw = a.password if a.password is not None else getpass.getpass(f"Пароль для {a.user}: ")
    body = {"username": a.user, "password": pw}
    if a.otp:
        body["otp"] = a.otp
    r = api.req("POST", "/auth/login", auth=False, json=body)
    if r.status_code == 401 and r.headers.get("X-MFA") == "totp":
        print(f"{Y}Увімкнено MFA: потрібен одноразовий код (TOTP або резервний код){X}")
        body["otp"] = input("Код OTP: ").strip()
        r = api.req("POST", "/auth/login", auth=False, json=body)
    if r.status_code != 200:
        show(r, "LOGIN FAIL ")
        return 4
    d = r.json()
    save_session({"user": a.user, **d})
    print(f"{G}200 LOGIN OK{X}: user={a.user}, role={d['role']}, amr={'+'.join(d['amr'])}, "
          f"access-токен JWT ({len(d['access_token'])} симв., {d['expires_in']} с), refresh-токен збережено у {SESSION}")


def cmd_token_info(a, api):
    tok = load_session().get("access_token")
    if not tok:
        sys.exit("Немає збереженого токена")
    h, p, sig = tok.split(".")
    hdr, pl = b64url_json(h), b64url_json(p)
    print(f"Header : {json.dumps(hdr)}")
    print(f"Payload: {json.dumps(pl, ensure_ascii=False)}")
    left = pl["exp"] - int(time.time())
    print(f"Підпис : ES256, {len(base64.urlsafe_b64decode(sig + '=='))} Б; видано "
          f"{time.strftime('%H:%M:%S', time.localtime(pl['iat']))}, діє ще {left} с"
          + (f" {R}(ПРОСТРОЧЕНО){X}" if left < 0 else ""))


def cmd_refresh(a, api):
    s = load_session()
    used = a.token or s.get("refresh_token", "")
    r = api.req("POST", "/auth/refresh", auth=False, json={"refresh_token": used})
    if r.status_code != 200:
        show(r)
        return 4
    d = r.json()
    s.update(access_token=d["access_token"], refresh_token=d["refresh_token"], old_refresh=used)
    save_session(s)
    print(f"{G}200{X} ротація: новий access ({d['expires_in']} с) + новий refresh; старий refresh …{used[-6:]} анульовано")


def cmd_logout(a, api):
    show(api.req("POST", "/auth/logout"))


def cmd_mfa_setup(a, api):
    r = api.req("POST", "/mfa/setup")
    d = show(r) if r.status_code != 200 else r.json()
    if r.status_code != 200:
        return
    print(f"{B}Секрет TOTP{X} (base32): {d['secret']}")
    print(f"{B}URI{X}: {d['otpauth_uri']}")
    try:
        import qrcode
        q = qrcode.QRCode(border=1)
        q.add_data(d["otpauth_uri"])
        q.print_ascii(invert=True)
    except ImportError:
        pass
    print(f"Відскануйте QR-код застосунком-автентифікатором і підтвердіть: client.py mfa-enable --otp <код>")


def cmd_mfa_enable(a, api):
    r = api.req("POST", "/mfa/enable", json={"otp": a.otp})
    d = show(r) if r.status_code != 200 else r.json()
    if r.status_code == 200:
        print(f"{G}200 MFA enabled{X}. Резервні коди (показуються один раз, зберігайте окремо):")
        print("   " + "  ".join(d["backup_codes"]))


def cmd_brute(a, api):
    words = [w.strip() for w in open(a.wordlist, encoding="utf-8")] if a.wordlist else \
        [f"guess{i:03d}pass" for i in range(a.count)]
    print(f"Перебір паролів для {a.user}: {len(words)} спроб з {a.host}")
    stats = {}
    for i, w in enumerate(words, 1):
        t = time.perf_counter()
        r = api.req("POST", "/auth/login", auth=False, json={"username": a.user, "password": w})
        ms = (time.perf_counter() - t) * 1000
        stats[r.status_code] = stats.get(r.status_code, 0) + 1
        ra = f"  Retry-After={r.headers['Retry-After']} с" if "Retry-After" in r.headers else ""
        print(f"  {i:>3}. {w:<16} → {col(r.status_code)}{r.status_code}{X} {r.json().get('detail')}  {ms:6.0f} мс{ra}")
        if r.status_code == 200:
            print(f"{R}ПАРОЛЬ ПІДІБРАНО{X}")
            break
    print(f"Підсумок: {stats}")


def cmd_flood(a, api):
    path = a.path
    base = f"http://{a.host}:{a.http_port}" if a.plain else api.base

    def one(_):
        t = time.perf_counter()
        try:
            r = api.s.post(base + path, json={"msg": "x"}, timeout=5) if path == "/echo" else api.s.get(base + path, timeout=5)
            return r.status_code, (time.perf_counter() - t) * 1000
        except requests.RequestException as e:
            return type(e).__name__, 0

    t0 = time.perf_counter()
    with cf.ThreadPoolExecutor(a.concurrency) as ex:
        res = list(ex.map(one, range(a.n)))
    dt = time.perf_counter() - t0
    from collections import Counter
    cnt = Counter(r[0] for r in res)
    print(f"Запити {base}{path}: {a.n} шт., {a.concurrency} потоків, {dt:.2f} с ({a.n / dt:.0f} запитів/с)")
    print("  коди: " + ", ".join(f"{col(k) if isinstance(k, int) else R}{k}{X}×{v}" for k, v in sorted(cnt.items(), key=str)))
    seq = "".join("." if r[0] == 200 else ("x" if r[0] == 429 else "!") for r in res)
    lat = sorted(r[1] for r in res if r[0] == 200)
    print(f"  послідовність (. = 200, x = 429, ! = інше): {seq}" +
          (f"\n  затримка успішних: медіана {lat[len(lat) // 2]:.1f} мс, max {lat[-1]:.1f} мс" if lat else ""))


def cmd_jwt_attacks(a, api):
    s = load_session()
    tok = s.get("access_token")
    if not tok:
        sys.exit("Спершу виконайте login")
    h, p, sig = tok.split(".")
    pl = b64url_json(p)
    pub = api.req("GET", "/auth/pubkey", auth=False).json()["pem"].encode()
    evil = dict(pl, role="admin", sub="admin")
    none_tok = f"{b64url(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{b64url(json.dumps(evil).encode())}."
    hs_hdr = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    hs_pl = b64url(json.dumps(evil).encode())
    hs_sig = b64url(hmac.new(pub, f"{hs_hdr}.{hs_pl}".encode(), hashlib.sha256).digest())
    tampered = f"{h}.{b64url(json.dumps(evil).encode())}.{sig}"
    cases = [
        ("Без токена", "/admin/users", ""),
        ("Сміття замість JWT (abc.def.ghi)", "/admin/users", "abc.def.ghi"),
        ("alg=none, роль admin", "/admin/users", none_tok),
        ("HS256 з публічним ключем (alg confusion)", "/admin/users", hs_hdr + "." + hs_pl + "." + hs_sig),
        ("Змінено payload (role=admin), старий підпис", "/admin/users", tampered),
        ("Refresh-токен замість access", "/me", s.get("refresh_token", "x")),
        (f"Чужа нотатка (IDOR, id={a.note})", f"/notes/{a.note}", tok),
        ("Справжній токен user → /admin/users", "/admin/users", tok),
        ("Справжній токен → /me (контроль)", "/me", tok),
    ]
    print(f"{B}Спроби обійти контроль доступу{X} (користувач {s.get('user')}):")
    for label, path, t in cases:
        r = api.req("GET", path, token=t, auth=False) if t else api.req("GET", path, auth=False)
        print(f"  {label:<44} GET {path:<13} → {col(r.status_code)}{r.status_code}{X} {r.json().get('detail', '') if r.status_code >= 300 else 'доступ надано'}")


def simple(method, path, body=None):
    def f(a, api):
        show(api.req(method, path(a) if callable(path) else path, json=body(a) if body else None))
    return f


def main():
    ap = argparse.ArgumentParser(description="Клієнт Secure Net App")
    ap.add_argument("--host", default=os.environ.get("SNA_HOST", "srv"))
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--http-port", type=int, default=8000)
    ap.add_argument("--ca", default=os.environ.get("SNA_CA", "server/certs/ca.crt"))
    ap.add_argument("--system-ca", action="store_true", help="довіряти лише системним CA")
    ap.add_argument("--profile", default="session", help="окремий файл сесії (~/.secnet/<profile>.json)")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("tls-info")
    p = sp.add_parser("echo"); p.add_argument("--http", action="store_true"); p.add_argument("--https", action="store_true"); p.add_argument("--msg", default="hi")
    p = sp.add_parser("login"); p.add_argument("--user", required=True); p.add_argument("--password"); p.add_argument("--otp")
    for n in ("me", "token-info", "logout", "notes", "admin-users", "mfa-setup"):
        sp.add_parser(n)
    sp.add_parser("jwt-attacks").add_argument("--note", type=int, default=2, help="id чужої нотатки")
    p = sp.add_parser("refresh"); p.add_argument("--token", help="конкретний refresh-токен (перевірка повторного використання)")
    p = sp.add_parser("notes-add"); p.add_argument("text")
    p = sp.add_parser("note"); p.add_argument("id", type=int)
    p = sp.add_parser("admin-unlock"); p.add_argument("user")
    p = sp.add_parser("mfa-enable"); p.add_argument("--otp", required=True)
    p = sp.add_parser("brute"); p.add_argument("--user", required=True); p.add_argument("--count", type=int, default=8); p.add_argument("--wordlist")
    p = sp.add_parser("flood"); p.add_argument("--n", type=int, default=60); p.add_argument("--concurrency", type=int, default=1); p.add_argument("--path", default="/echo"); p.add_argument("--plain", action="store_true", help="через HTTP :8000")
    a = ap.parse_args()
    global SESSION
    SESSION = os.path.expanduser(f"~/.secnet/{a.profile}.json")
    api = Api(a)
    table = {
        "tls-info": lambda a, api: cmd_tls_info(a), "echo": cmd_echo, "login": cmd_login, "token-info": cmd_token_info,
        "me": simple("GET", "/me"), "refresh": cmd_refresh, "logout": cmd_logout,
        "notes": simple("GET", "/notes"), "notes-add": simple("POST", "/notes", lambda a: {"text": a.text}),
        "note": simple("GET", lambda a: f"/notes/{a.id}"), "admin-users": simple("GET", "/admin/users"),
        "admin-unlock": simple("POST", lambda a: f"/admin/unlock/{a.user}"),
        "mfa-setup": cmd_mfa_setup, "mfa-enable": cmd_mfa_enable, "brute": cmd_brute, "flood": cmd_flood,
        "jwt-attacks": cmd_jwt_attacks,
    }
    try:
        return table[a.cmd](a, api)
    except requests.exceptions.SSLError as e:
        msg = str(e)
        reason = msg[msg.find("certificate verify failed"):].split(" (_ssl")[0] if "certificate verify failed" in msg else msg[:160]
        print(f"{R}TLS FAIL: {reason}{X}\n  з'єднання відхилено клієнтом, дані не надсилалися")
        return 3
    except ssl.SSLCertVerificationError as e:
        print(f"{R}TLS FAIL: {e.verify_message} (код {e.verify_code}){X}")
        return 3
    except requests.exceptions.ConnectionError as e:
        print(f"{R}Немає з'єднання: {str(e)[:160]}{X}")
        return 3


if __name__ == "__main__":
    sys.exit(main() or 0)
