from sentinel.transaction.bank import Customer, MockBank, Payee, _pin_hash


def _bank():
    c = Customer("C9", "T", _pin_hash("C9", "1111"), 100_000,
                 [Payee("P1", "Sneha Gupta", "5790"), Payee("P2", "Neha Gupta", "1864"),
                  Payee("P3", "Rahul Sharma", "4821")])
    return MockBank({"C9": c})


def test_no_mid_word_match():  # found by the 100k-call day benchmark
    assert [p.payee_id for p in _bank().find_payees("C9", "Neha Gupta")] == ["P2"]


def test_prefix_and_suffix_still_match():
    b = _bank()
    assert [p.payee_id for p in b.find_payees("C9", "Rahu")] == ["P3"]   # truncated STT
    assert [p.payee_id for p in b.find_payees("C9", "Gupta")] == ["P1", "P2"]
    assert [p.payee_id for p in b.find_payees("C9", "4821")] == ["P3"]
    assert b.find_payees("C9", "  ") == []
