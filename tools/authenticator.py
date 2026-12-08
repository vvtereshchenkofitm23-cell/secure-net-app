#!/usr/bin/env python3
"""Програмний автентифікатор TOTP (аналог Google Authenticator) для тестового стенда.

    python tools/authenticator.py --uri 'otpauth://totp/...'   або   --secret BASE32
Показує поточний 6-значний код і скільки секунд він ще дійсний.
"""
import argparse, time

import pyotp

ap = argparse.ArgumentParser()
g = ap.add_mutually_exclusive_group(required=True)
g.add_argument("--uri")
g.add_argument("--secret")
ap.add_argument("--next", action="store_true", help="показати також наступний код")
a = ap.parse_args()
t = pyotp.parse_uri(a.uri) if a.uri else pyotp.TOTP(a.secret)
left = t.interval - int(time.time()) % t.interval
print(f"{getattr(t, 'issuer', '') or 'TOTP'} ({getattr(t, 'name', '') or '-'}): {t.now()}  (ще {left} с)")
if a.next:
    print(f"наступний код: {t.at(time.time() + t.interval)}")
