from claude_env_shield.redaction import hash_ip, is_public_ipv4, redact_structure, redact_text


def test_is_public_ipv4_rejects_private_and_fake_ip():
    assert is_public_ipv4("203.0.113.10") is False  # RFC 5737 TEST-NET is non-global in Python 3.9+
    assert is_public_ipv4("1.1.1.1") is True
    assert is_public_ipv4("127.0.0.1") is False
    assert is_public_ipv4("10.0.0.1") is False
    assert is_public_ipv4("192.168.1.1") is False
    assert is_public_ipv4("198.18.0.5") is False  # Mihomo fake-ip range
    assert is_public_ipv4("2001:db8::1") is False
    assert is_public_ipv4("not-an-ip") is False


def test_redact_text_scrubs_ips_emails_secrets_and_usernames():
    sample = (
        "Contact demo@example.com from 1.1.1.1 via http://alice:supersecret@127.0.0.1:7898 "
        "with bearer=xyz123 at C:\\Users\\sampleuser\\AppData\\Local"
    )
    redacted = redact_text(sample)
    assert "demo@example.com" not in redacted
    assert "1.1.1.1" not in redacted
    assert "supersecret" not in redacted
    assert "xyz123" not in redacted
    assert "sampleuser" not in redacted
    assert "127.0.0.1" in redacted  # loopback preserved
    assert f"[REDACTED_IP:{hash_ip('1.1.1.1')[:8]}]" in redacted


def test_redact_structure_recursive():
    obj = {"a": ["demo@example.com", {"ip": "8.8.8.8", "count": 3}]}
    out = redact_structure(obj)
    assert out["a"][0] == "[REDACTED_EMAIL]"
    assert "8.8.8.8" not in out["a"][1]["ip"]
    assert out["a"][1]["count"] == 3
