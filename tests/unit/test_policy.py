from datetime import timedelta

import pytest

from sentinel.policies import engine as pol
from tests.conftest import T0


def ctx(ttl=300, cid="C1"):
    return pol.AuthContext(cid, "pin", T0, T0 + timedelta(seconds=ttl))


@pytest.mark.parametrize("auth,now,kw,reason", [
    (None, T0, {"amount": 100}, "missing_authentication"),
    (ctx(), T0 + timedelta(seconds=301), {"amount": 100}, "authentication_expired"),
    (ctx(), T0, {"amount": 100, "target_customer_id": "C2"}, "cross_customer_access"),
    (ctx(), T0, {"amount": 0}, "invalid_amount"),
    (ctx(), T0, {"amount": pol.PER_TRANSFER_LIMIT_INR + 1}, "per_transfer_limit_exceeded"),
    (ctx(), T0, {"amount": 20_000, "spent_today": 40_000}, "daily_limit_exceeded"),
])
def test_transfer_denials_fail_closed(auth, now, kw, reason):
    d = pol.authorize("transfer", auth, now, **kw)
    assert not d.allow and d.reason_code == reason and d.policy_version == pol.POLICY_VERSION


def test_allowed_transfer_records_inputs():
    d = pol.authorize("transfer", ctx(), T0, amount=5000)
    assert d.allow and d.inputs["customer_id"] == "C1" and d.inputs["amount"] == 5000


def test_tool_allowlist():
    assert not pol.check_tool("execute_sql").allow
    assert pol.check_tool("prepare_transfer").allow
