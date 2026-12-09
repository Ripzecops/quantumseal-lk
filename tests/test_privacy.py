from qs.privacy import redact_regex


def test_nic_phone_email_card_redacted():
    text = ("Name: Kamal, NIC 199012345678 / old 901234567V, call 077 123 4567 "
            "or +94771234567, mail kamal@example.lk, card 4111 1111 1111 1111.")
    r = redact_regex(text)
    for secret in ("199012345678", "901234567V", "077 123 4567", "+94771234567",
                   "kamal@example.lk", "4111 1111 1111 1111"):
        assert secret not in r.text
    assert r.kinds == {"EMAIL": 1, "CARD": 1, "PHONE": 2, "NIC": 2}
    assert r.count == 6


def test_ordinary_numbers_kept():
    r = redact_regex("Circular 12/2026, fee Rs. 2500, ref MDE/2026/045")
    assert r.count == 0
