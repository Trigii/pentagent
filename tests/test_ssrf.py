"""SSRF probe module: param ranking, IP evasions, detection, probe wiring."""
from __future__ import annotations

from pentagent.exploit import (
    CATALOG,
    detect_metadata,
    encode_ip_variants,
    evaluate,
    probes_for,
    rank_params,
    ssrf_probe_specs,
)


# --------------------------------------------------------------- param ranking
def test_rank_params_orders_url_like_first():
    ranked = rank_params(["id", "page", "url", "image", "q"])
    names = [n for n, _ in ranked]
    assert names[0] == "url"
    assert "id" not in names and "q" not in names   # non-SSRF params dropped
    assert "image" in names


def test_rank_params_substring_match_discounted():
    ranked = dict(rank_params(["redirect_target", "callbackUrl"]))
    # contains 'redirect'/'callback'/'url' → included at a discount, not full weight
    assert all(0 < v < 1.0 for v in ranked.values())


def test_rank_params_empty():
    assert rank_params([]) == []
    assert rank_params(["widget", "colour"]) == []


# --------------------------------------------------------------- ip evasions
def test_encode_ip_variants_metadata():
    variants = encode_ip_variants("169.254.169.254")
    assert "169.254.169.254" in variants
    assert str((169 << 24) | (254 << 16) | (169 << 8) | 254) in variants   # flat decimal
    assert any(v.startswith("0x") for v in variants)                        # hex


def test_encode_ip_variants_bad_input_passthrough():
    assert encode_ip_variants("not-an-ip") == ["not-an-ip"]


# --------------------------------------------------------------- detection
def test_detect_metadata_per_provider():
    assert detect_metadata("...ami-id\niam/security-credentials/role...") == "aws"
    assert detect_metadata('{"computeMetadata":true}') == "gcp"
    assert detect_metadata('"azEnvironment": "AzurePublicCloud"') == "azure"
    assert detect_metadata("nothing interesting here") is None


def test_detect_metadata_generic_fallback():
    assert detect_metadata("response includes meta-data index") == "cloud"


# --------------------------------------------------------------- probe wiring
def test_catalog_ssrf_expanded():
    probes = CATALOG["ssrf"]
    assert len(probes) >= 5
    evaluators = {p.evaluator for p in probes}
    assert {"ssrf_metadata", "ssrf_oob", "ssrf_file"} <= evaluators
    assert all(p.vuln_class == "ssrf" for p in probes)


def test_probes_for_fills_oob_canary():
    pairs = probes_for("ssrf", "CANARY123")
    oob = [payload for p, payload in pairs if p.evaluator == "ssrf_oob" and p.uses_canary]
    assert oob and any("CANARY123" in payload for payload in oob)


def test_specs_are_plain_dicts():
    for spec in ssrf_probe_specs():
        assert set(spec) >= {"payload", "evaluator", "what_to_look_for", "severity", "uses_canary"}


# --------------------------------------------------------------- evaluators
def test_ssrf_metadata_evaluator_confirms_aws():
    v = evaluate(
        evaluator="ssrf_metadata", vuln_class="ssrf", canary="",
        payload="http://169.254.169.254/latest/meta-data/",
        baseline="normal page", response="ami-id: ami-123\niam/security-credentials/",
    )
    assert v.confirmed and "aws" in v.signal


def test_ssrf_metadata_evaluator_negative_when_in_baseline():
    meta = "ami-id instance-id meta-data"
    v = evaluate(evaluator="ssrf_metadata", vuln_class="ssrf", canary="",
                 payload="x", baseline=meta, response=meta)
    assert not v.confirmed


def test_ssrf_file_evaluator():
    v = evaluate(evaluator="ssrf_file", vuln_class="ssrf", canary="",
                 payload="file:///etc/passwd", baseline="home",
                 response="root:x:0:0:root:/root:/bin/bash")
    assert v.confirmed


def test_ssrf_oob_needs_reflection_or_listener():
    # blind: no reflection → not confirmed in-band (by design)
    v = evaluate(evaluator="ssrf_oob", vuln_class="ssrf", canary="CAN1",
                 payload="http://CAN1.oob/", baseline="x", response="202 Accepted")
    assert not v.confirmed
    # reflected canary → confirmed
    v2 = evaluate(evaluator="ssrf_oob", vuln_class="ssrf", canary="CAN1",
                  payload="http://CAN1.oob/", baseline="x", response="fetched CAN1.oob ok")
    assert v2.confirmed
