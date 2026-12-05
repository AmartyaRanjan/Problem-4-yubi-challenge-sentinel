"""Per-customer daily spend ledger shared by every call (fixes the per-call `spent_today` bug).

reserve() is an atomic check-and-reserve: two concurrent calls for the same customer cannot both
pass the limit check. Unknown outcomes keep their reservation (conservative); only a definite
failure releases it. In production this is a single row per (customer, day) updated with
`UPDATE ... SET spent = spent + :amt WHERE spent + :amt <= :limit` (or a Redis Lua script).
"""
from __future__ import annotations

import threading
from datetime import date


class DailyLedger:
    def __init__(self, limit: int):
        self.limit = limit
        self._spent: dict[tuple[str, date], int] = {}
        self._lock = threading.Lock()

    def spent(self, customer_id: str, day: date) -> int:
        with self._lock:
            return self._spent.get((customer_id, day), 0)

    def reserve(self, customer_id: str, day: date, amount: int) -> bool:
        with self._lock:
            cur = self._spent.get((customer_id, day), 0)
            if cur + amount > self.limit:
                return False
            self._spent[(customer_id, day)] = cur + amount
            return True

    def release(self, customer_id: str, day: date, amount: int) -> None:
        with self._lock:
            self._spent[(customer_id, day)] = max(0, self._spent.get((customer_id, day), 0) - amount)

    def __deepcopy__(self, memo):  # a shared service, not per-call state: copies share it
        return self
