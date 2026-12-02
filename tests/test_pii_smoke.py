from guardflow import GuardAction, PIIGuard


def test_pii_guard_redacts_synthetic_email() -> None:
    guard = PIIGuard(action=GuardAction.REDACT)

    email = "alice@example.com"
    text = f"Contact {email} for details."

    result = guard.evaluate(text)

    assert result.action == GuardAction.REDACT
    assert result.output_text is not None
    assert email not in result.output_text
    assert result.output_text.startswith("Contact ")
    assert result.output_text.endswith(" for details.")