"""Deterministic domain analysis (pure functions imported from the contract module via a deployed instance is not
possible, so these tests use the keyless view analyze_domains). No network."""
import json

import pytest


def _c(direct_deploy, direct_vm, direct_alice):
    c = direct_deploy("contracts/lookalike_registry.py")
    direct_vm.sender = direct_alice
    return c


def rel(c, project, official, candidate):
    return json.loads(c.analyze_domains(project, official, candidate))


CASES = [
    ("GenLayer", "https://genlayer.com", "https://www.genlayer.com/", "SAME_HOST"),
    ("GenLayer", "https://www.genlayer.com", "https://docs.genlayer.com/developers", "SAME_SITE"),
    ("GenLayer", "https://genlayer.com", "https://portal.genlayer.foundation", "SAME_LABEL_OTHER_TLD"),
    ("Quip Network", "https://quip.network", "https://quipnetwork.xyz", "CONFUSABLE"),
    ("GenLayer", "https://genlayer.com", "https://gen1ayer.com", "CONFUSABLE"),
    ("GenLayer", "https://genlayer.com", "https://genlayerr.com", "CONFUSABLE"),
    ("GenLayer", "https://genlayer.com", "https://genlayer.xyz", "SAME_LABEL_OTHER_TLD"),
    ("Asentum", "https://www.asentum.com", "https://asenturn.com", "CONFUSABLE"),
    ("GenLayer", "https://genlayer.com", "https://genlayer-airdrop.com", "BRAND_IN_DOMAIN"),
    ("GenLayer", "https://genlayer.com", "https://genlayer.com.secure-claim.xyz", "BRAND_IN_DOMAIN"),
    ("Quip Network", "https://quip.network", "https://claim-quipnetwork.io", "BRAND_IN_DOMAIN"),
    ("Ammora", "https://ammora.org", "https://uniswap.org", "DIFFERENT"),
    ("GenLayer", "https://genlayer.com", "https://example.org", "DIFFERENT"),
]


@pytest.mark.parametrize("project,official,candidate,expected", CASES)
def test_domain_relation(direct_deploy, direct_vm, direct_alice, project, official, candidate, expected):
    got = rel(_c(direct_deploy, direct_vm, direct_alice), project, official, candidate)
    assert got["relation"] == expected, got


def test_punycode_signal(direct_deploy, direct_vm, direct_alice):
    got = rel(_c(direct_deploy, direct_vm, direct_alice), "GenLayer", "https://genlayer.com", "https://xn--genlyer-9za.com")
    assert got["non_ascii"] is True


def test_airdrop_word_signal(direct_deploy, direct_vm, direct_alice):
    got = rel(_c(direct_deploy, direct_vm, direct_alice), "GenLayer", "https://genlayer.com", "https://genlayer-airdrop.com")
    assert any("airdrop" in s for s in got["signals"])


BAD = [
    ("http://genlayer.com", "https://x.example.com"),      # official must be https
    ("https://genlayer.com", "ftp://x.example.com"),
    ("https://user@example.com", "https://x.example.com"),
    ("https://127.0.0.1", "https://x.example.com"),
    ("https://genlayer.com", "https://localhost"),
    ("https://genlayer.com", "https://exa mple.com"),
    ("https://", "https://x.example.com"),
]


@pytest.mark.parametrize("official,candidate", BAD)
def test_rejects_bad_urls(direct_deploy, direct_vm, direct_alice, official, candidate):
    c = _c(direct_deploy, direct_vm, direct_alice)
    with pytest.raises(Exception):
        c.register_check("bad", "GenLayer", official, candidate)


def test_http_candidate_allowed(direct_deploy, direct_vm, direct_alice):
    c = _c(direct_deploy, direct_vm, direct_alice)
    c.register_check("h1", "GenLayer", "https://genlayer.com", "http://genlayer-airdrop.com")
    assert json.loads(c.list_check_ids()) == ["h1"]


def test_register_validation_and_duplicates(direct_deploy, direct_vm, direct_alice):
    c = _c(direct_deploy, direct_vm, direct_alice)
    c.register_check("ok.id-1", "GenLayer", "https://genlayer.com", "https://genlayer.xyz")
    with pytest.raises(Exception):
        c.register_check("ok.id-1", "GenLayer", "https://genlayer.com", "https://genlayer.xyz")
    with pytest.raises(Exception):
        c.register_check("bad id", "GenLayer", "https://genlayer.com", "https://genlayer.xyz")
    with pytest.raises(Exception):
        c.register_check("empty", "  ", "https://genlayer.com", "https://genlayer.xyz")
    with pytest.raises(Exception):
        c.get_check("missing")
    with pytest.raises(Exception):
        c.run_check("missing")
    rec = json.loads(c.get_check("ok.id-1"))
    assert rec["reason_code"] == "NOT_CHECKED" and rec["verdict"] == ""
    rows = json.loads(c.list_checks())
    assert rows[0]["check_id"] == "ok.id-1" and rows[0]["reason_code"] == "NOT_CHECKED"
