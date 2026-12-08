"""Сховище облікових записів і нотаток (JSON-файли з атомарним записом, права 600)."""
import json, os, threading

from . import config

_lock = threading.RLock()


def _path(name):
    os.makedirs(config.DATA_DIR, exist_ok=True)
    return os.path.join(config.DATA_DIR, name)


def load(name, default):
    p = _path(name)
    if not os.path.exists(p):
        return default
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def save(name, obj):
    p = _path(name)
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


class Users:
    """{"alice": {"pwd": "$2b$12$...", "role": "user", "mfa": {...} | null}}
    Файл перечитується, якщо його змінено ззовні (manage_users при працюючому сервері)."""

    def __init__(self):
        self.mtime = 0
        self.data = {}
        self._reload()

    def _reload(self):
        p = _path("users.json")
        m = os.path.getmtime(p) if os.path.exists(p) else 0
        if m != self.mtime:
            self.data, self.mtime = load("users.json", {}), m

    def get(self, name):
        with _lock:
            self._reload()
            return self.data.get(name)

    def put(self, name, rec):
        with _lock:
            self.data[name] = rec
            save("users.json", self.data)
            self.mtime = os.path.getmtime(_path("users.json"))

    def all(self):
        with _lock:
            self._reload()
            return dict(self.data)


class Notes:
    def __init__(self):
        self.data = load("notes.json", {"next": 1, "items": {}})

    def add(self, owner, text):
        with _lock:
            nid = self.data["next"]
            self.data["next"] += 1
            self.data["items"][str(nid)] = {"owner": owner, "text": text}
            save("notes.json", self.data)
            return nid

    def get(self, nid):
        return self.data["items"].get(str(nid))

    def of(self, owner):
        return {int(k): v["text"] for k, v in self.data["items"].items() if v["owner"] == owner}
