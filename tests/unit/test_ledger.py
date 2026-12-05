"""Daily limit is per customer across ALL calls (regression: it used to be per call)."""
import threading
from datetime import date, datetime, timezone

from sentinel.contracts.events import EventEmitter
from sentinel.policies.engine import DAILY_LIMIT_INR
from sentinel.transaction.bank import MockBank
from sentinel.transaction.gateway import TransactionGateway
from sentinel.transaction.ledger import DailyLedger


def test_reserve_is_atomic_under_thread_race():
    led = DailyLedger(50_000)
    ok = []
    barrier = threading.Barrier(32)

    def worker():
        barrier.wait()
        ok.append(led.reserve("C1", date(2026, 12, 5), 5_000))
    ts = [threading.Thread(target=worker) for _ in range(32)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sum(ok) == 10 and led.spent("C1", date(2026, 12, 5)) == 50_000


def _transfer(bank, call, amount, clock):
    gw = TransactionGateway(bank, EventEmitter(call, clock=clock), clock)
    gw.call_tool("verify_identity", {"customer_id": "C1001", "pin": "4321"})
    ch = gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": amount})
    if "challenge_id" not in ch:
        return ch["error"]
    gw.observe_customer_final("Yes")
    r = gw.call_tool("confirm_transfer", {"challenge_id": ch["challenge_id"]})
    return r.get("status") or r.get("error")


def test_limit_spans_calls():
    bank = MockBank()
    clock = lambda: datetime(2026, 12, 5, 11, tzinfo=timezone.utc)  # noqa: E731
    results = [_transfer(bank, f"call{i}", 20_000, clock) for i in range(4)]
    assert results == ["success", "success", "daily_limit_exceeded", "daily_limit_exceeded"]
    assert sum(e["amount"] for e in bank.effects) == 40_000 <= DAILY_LIMIT_INR


def test_concurrent_calls_same_customer_cannot_exceed_limit():
    bank = MockBank()
    bank.customers["C1001"].balance = 10**9
    clock = lambda: datetime(2026, 12, 5, 11, tzinfo=timezone.utc)  # noqa: E731
    gws = []
    for i in range(12):   # 12 calls all reach the read-back before any executes
        gw = TransactionGateway(bank, EventEmitter(f"c{i}", clock=clock), clock)
        gw.call_tool("verify_identity", {"customer_id": "C1001", "pin": "4321"})
        ch = gw.call_tool("prepare_transfer", {"payee_id": "P-RS-4821", "amount_inr": 20_000})["challenge_id"]
        gw.observe_customer_final("Yes")
        gws.append((gw, ch))
    barrier = threading.Barrier(len(gws))
    out = []

    def go(gw, ch):
        barrier.wait()
        out.append(gw.call_tool("confirm_transfer", {"challenge_id": ch}))
    ts = [threading.Thread(target=go, args=p) for p in gws]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sum(1 for r in out if r.get("executed")) == 2
    assert sum(e["amount"] for e in bank.effects) == 40_000


def test_failed_debit_releases_reservation():
    bank = MockBank()
    bank.customers["C1001"].balance = 30_000
    clock = lambda: datetime(2026, 12, 5, 11, tzinfo=timezone.utc)  # noqa: E731
    assert _transfer(bank, "a", 20_000, clock) == "success"
    assert _transfer(bank, "b", 20_000, clock) == "failed"           # insufficient funds
    assert bank.ledger.spent("C1001", date(2026, 12, 5)) == 20_000
