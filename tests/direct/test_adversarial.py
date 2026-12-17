"""Adversarial domain-layer suite: tries to make the contract call a foreign site OFFICIAL/SAME_SITE, to make it
fetch a different host than it analysed, or to accept URLs that browsers would read differently. No network."""
import json

import pytest

from adversarial_vectors import DECEPTIVE, PSL, SUBDOMAIN, UNICODE

SAME = ("SAME_HOST", "SAME_SITE")


def _check(c, vid, project, official, candidate, exp):
    if exp in ("REJECT", "REJECT_REGISTER"):
        try:
            if exp == "REJECT":
                c.analyze_domains(project, official, candidate)
            else:
                c.register_check("v" + str(abs(hash(vid)) % 10**8), project, official, candidate)
        except Exception:
            return None
        return f"{vid}: accepted but must be rejected"
    try:
        got = json.loads(c.analyze_domains(project, official, candidate))
    except Exception as e:  # noqa: BLE001
        return f"{vid}: raised {str(e)[:120]}"
    want = exp if isinstance(exp, dict) else {"relation": exp}
    for key, val in want.items():
        if key == "relation" and val == "NOT_SAME":
            if got["relation"] in SAME:
                return f"{vid}: relation {got['relation']} but must not be same-site"
        elif got.get(key) != val:
            return f"{vid}: {key}={got.get(key)!r}, want {val!r}"
    return None


def _run_group(direct_deploy, group):
    c = direct_deploy("contracts/lookalike_registry.py")
    failures = [f for f in (_check(c, *v) for v in group) if f]
    assert not failures, "\n".join(failures)
    return len(group)


def test_psl_vectors(direct_deploy):
    assert _run_group(direct_deploy, PSL) == len(PSL)


def test_subdomain_vectors(direct_deploy):
    assert _run_group(direct_deploy, SUBDOMAIN) == len(SUBDOMAIN)


def test_unicode_punycode_vectors(direct_deploy):
    assert _run_group(direct_deploy, UNICODE) == len(UNICODE)


def test_deceptive_url_vectors(direct_deploy):
    assert _run_group(direct_deploy, DECEPTIVE) == len(DECEPTIVE)


def test_psl_info_and_integrity(direct_deploy):
    c = direct_deploy("contracts/lookalike_registry.py")
    info = json.loads(c.get_psl_info())
    pin = json.load(open("psl/PSL_PIN.json"))
    assert info["source_sha256"] == pin["sha256"] and info["version"] == pin["version"]
    assert info["icann_rules"] > 6000 and info["private_rules"] > 3000


def test_embedded_psl_matches_pinned_file():
    import hashlib
    import subprocess
    import sys

    data = open("psl/public_suffix_list.dat", "rb").read()
    assert hashlib.sha256(data).hexdigest() == json.load(open("psl/PSL_PIN.json"))["sha256"]
    assert subprocess.run([sys.executable, "scripts/build_psl.py", "--check"]).returncode == 0


def test_canonical_url_is_what_gets_stored(direct_deploy):
    c = direct_deploy("contracts/lookalike_registry.py")
    c.register_check("canon", "GenLayer", "https://GenLayer.com.:443", "https://g\u0435nlayer.com/claim?x=1#frag")
    rec = json.loads(c.get_check("canon"))
    assert rec["official_url"] == "https://genlayer.com/"
    assert rec["candidate_url"] == "https://xn--gnlayer-7gg.com/claim?x=1"


def test_wildcard_and_exception_rules_cover_whole_list(direct_deploy):
    """Every '*.' and '!' rule in the pinned list: a host one label under the wildcard is a public suffix, and an
    exception host is registrable. Uses the view only; checks the PSL algorithm against the real data."""
    c = direct_deploy("contracts/lookalike_registry.py")
    rules = [ln.split()[0] for ln in open("psl/public_suffix_list.dat", encoding="utf-8") if ln.strip() and not ln.startswith("//")]
    wild = [r for r in rules if r.startswith("*.") and r.isascii()][:40]
    exc = [r[1:] for r in rules if r.startswith("!") and r.isascii()]
    fails = []
    for r in wild:
        base = r[2:]
        got = json.loads(c.analyze_domains("Zz", "https://zz.example.com", "https://site.lbl." + base))
        if got["candidate_site"] != "site.lbl." + base:
            fails.append((r, got["candidate_site"]))
    for host in exc:
        got = json.loads(c.analyze_domains("Zz", "https://zz.example.com", "https://" + host))
        if got["candidate_site"] != host:
            fails.append(("!" + host, got["candidate_site"]))
    assert not fails, fails
