from guardflow import GuardAction, PIIGuard

def test_pii_guard_redacts_synthetic_email() -> None:
    guard = PIIGuard(action=GuardAction.REDACT)
    text = "Contact alice@example.com for details."

    result = guard.evaluate(text)

    assert result.action == GuardAction.REDACT
    assert result.output_text == "Contact <EMAIL_ADDRESS> for details."