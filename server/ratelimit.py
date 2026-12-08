"""Обмеження швидкості (token bucket на IP) і захист входу від перебору паролів."""
import threading, time
from collections import defaultdict, deque

from . import config


class TokenBucket:
    """Кожна IP має «відро» на RL_BURST запитів, що поповнюється зі швидкістю RL_RPS/с."""

    def __init__(self, rps=None, burst=None):
        self.rps = config.RL_RPS if rps is None else rps
        self.burst = config.RL_BURST if burst is None else burst
        self.b = {}
        self.mu = threading.Lock()

    def take(self, key):
        """→ 0, якщо дозволено, інакше кількість секунд до наступного дозволеного запиту."""
        if self.rps <= 0:
            return 0
        now = time.monotonic()
        with self.mu:
            tokens, ts = self.b.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - ts) * self.rps)
            if tokens >= 1:
                self.b[key] = (tokens - 1, now)
                return 0
            self.b[key] = (tokens, now)
            return max(1, int((1 - tokens) / self.rps + 0.999))


class LoginGuard:
    """LOGIN_MAX_FAILS невдалих спроб за LOGIN_WINDOW с з однієї IP або для одного логіна → блокування LOGIN_LOCK с.
    Перевірка блокування виконується ДО перевірки пароля, тож під час блокування не допомагає і правильний пароль."""

    def __init__(self):
        self.fails = defaultdict(deque)
        self.until = {}
        self.mu = threading.Lock()

    def retry_after(self, keys):
        now = time.monotonic()
        with self.mu:
            return max([int(self.until[k] - now) + 1 for k in keys if self.until.get(k, 0) > now] or [0])

    def fail(self, keys):
        now, locked = time.monotonic(), []
        with self.mu:
            for k in keys:
                q = self.fails[k]
                q.append(now)
                while q and now - q[0] > config.LOGIN_WINDOW:
                    q.popleft()
                if len(q) >= config.LOGIN_MAX_FAILS:
                    self.until[k] = now + config.LOGIN_LOCK
                    q.clear()
                    locked.append(k)
        return locked

    def success(self, keys):
        with self.mu:
            for k in keys:
                self.fails.pop(k, None)

    def unlock(self, key):
        with self.mu:
            self.until.pop(key, None)
            self.fails.pop(key, None)

    def locked(self):
        now = time.monotonic()
        with self.mu:
            return {k: int(t - now) for k, t in self.until.items() if t > now}
