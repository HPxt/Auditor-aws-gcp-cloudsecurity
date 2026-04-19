from auditor.security import redact, stable_token


def test_redact_sensitive_keys():
    payload = {
        "AccessKeyId": "AKIA...",
        "nested": {"token": "abc", "ok": "value"},
    }
    redacted = redact(payload)
    assert redacted["AccessKeyId"] == "[REDACTED]"
    assert redacted["nested"]["token"] == "[REDACTED]"
    assert redacted["nested"]["ok"] == "value"


def test_stable_token_is_deterministic():
    a = stable_token("cloud:account:principal")
    b = stable_token("cloud:account:principal")
    assert a == b
    assert a.startswith("sha256:")
