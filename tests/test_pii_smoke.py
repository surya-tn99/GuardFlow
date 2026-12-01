import os

import pytest

CASES = {
    "contact-update": (
        "Replace old@example.com with new@example.org",
        "Replace <EMAIL_ADDRESS> with <EMAIL_ADDRESS>",
    ),
    "billing-receipt": (
        "Send the receipt for card 4111111111111111 to bill@example.com",
        "Send the receipt for card <CREDIT_CARD> to <EMAIL_ADDRESS>",
    ),
    "sign-in-review": (
        "Review the login for demo@example.net from 192.0.2.10",
        "Review the login for <EMAIL_ADDRESS> from <IP_ADDRESS>",
    ),
    "payment-review": (
        "Card 5555555555554444 was used from 198.51.100.20",
        "Card <CREDIT_CARD> was used from <IP_ADDRESS>",
    ),
    "support-handoff": (
        "From: sender@example.org\nTo: helper@example.net\nClient: 203.0.113.9",
        "From: <EMAIL_ADDRESS>\nTo: <EMAIL_ADDRESS>\nClient: <IP_ADDRESS>",
    ),
    "address-history": (
        "Last login: 192.0.2.14; current login: 198.51.100.15",
        "Last login: <IP_ADDRESS>; current login: <IP_ADDRESS>",
    ),
    "refund-request": (
        "Contact refund@example.org about 4111111111111111 or 5555555555554444",
        "Contact <EMAIL_ADDRESS> about <CREDIT_CARD> or <CREDIT_CARD>",
    ),
    "account-audit": (
        "Account=audit@example.com | IP=203.0.113.21 | card=4111111111111111",
        "Account=<EMAIL_ADDRESS> | IP=<IP_ADDRESS> | card=<CREDIT_CARD>",
    ),
    "repeat-contact": (
        "Notify help@example.org from 192.0.2.12 and copy help@example.org",
        "Notify <EMAIL_ADDRESS> from <IP_ADDRESS> and copy <EMAIL_ADDRESS>",
    ),
    "shared-device": (
        "first@example.net and second@example.org used 198.51.100.18",
        "<EMAIL_ADDRESS> and <EMAIL_ADDRESS> used <IP_ADDRESS>",
    ),
}


@pytest.fixture(scope="module")
def pii_flow():
    from guardflow import GuardFlow, PIIGuard

    return GuardFlow(guards=[PIIGuard()])

@pytest.mark.skipif(
    os.environ.get("GUARDFLOW_RUN_PII_SMOKE") != "1",
    reason="Set GUARDFLOW_RUN_PII_SMOKE=1 to run with the real Flair model",
)

@pytest.mark.parametrize("case", CASES)
def test_multi_pii_redaction(pii_flow, case):
    prompt, expected = CASES[case]
    result = pii_flow.inspect(prompt)
    assert result.allowed
    assert result.text == expected