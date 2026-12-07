import pytest

from claude_env_shield.env_check import compute_health_score
from claude_env_shield.probes import classify_asn_org
from claude_env_shield.triage import triage_error


def test_asn_org_classification():
    assert classify_asn_org("Amazon.com, Inc. (AWS)") == "datacenter_suspected"
    assert classify_asn_org("DigitalOcean, LLC") == "datacenter_suspected"
    assert classify_asn_org("Comcast Cable Communications, LLC") == "isp_or_residential"
    assert classify_asn_org("") == "unknown"


def test_health_score_calculation():
    perfect = compute_health_score([])
    assert perfect["score"] == 100
    assert perfect["grade"] == "A"

    degraded = compute_health_score([{"code": "a", "points": 25}, {"code": "b", "points": 20}])
    assert degraded["score"] == 55
    assert degraded["grade"] == "D"


def test_triage_error_ranks_causes_accurately():
    r529 = triage_error(529, audit_report={"findings": []})
    assert "overload" in r529["hypotheses"][0]["cause"].lower()
    assert "not" in r529["hypotheses"][0]["action"].lower()

    r401 = triage_error(
        401,
        audit_report={"findings": [{"scope": "third-party", "kind": "env-var"}]},
    )
    assert r401["local_signals"]["has_env_override"] is True
    assert r401["hypotheses"][0]["priority"] == "high"

    r403 = triage_error(
        403,
        audit_report={"findings": []},
        probe_report={
            "egress_metadata": {"network_type": "datacenter_suspected", "asn_org": "Example Cloud VPS"},
            "direct_ipv6_probe": {"direct_ipv6_reached": True},
            "webrtc_udp_matches_proxy": False,
        },
    )
    causes = " ".join(h["cause"] for h in r403["hypotheses"])
    assert "datacenter" in causes.lower()
    assert "ipv6" in causes.lower()

    with pytest.raises(ValueError):
        triage_error(200)
