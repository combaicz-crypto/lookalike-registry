"""Static checks for ui/index.html (no network, no browser)."""
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

UI = Path(__file__).resolve().parents[2] / "ui" / "index.html"
HTML = UI.read_text(encoding="utf-8")


def _module_script() -> str:
    m = re.search(r'<script type="module">(.*?)</script>', HTML, re.S)
    assert m, "module script missing"
    return m.group(1)


def test_pins_genlayer_js_version():
    urls = re.findall(r"https://esm\.sh/[^\"']+", HTML)
    assert urls
    for url in urls:
        assert "genlayer-js@2.2.0" in url, url


def test_no_private_key_or_seed_material():
    assert not re.search(r"0x[0-9a-fA-F]{64}", HTML), "64-hex string looks like a private key"
    assert not re.search(r"(privateKey|mnemonic)\s*[:=]", HTML, re.I)
    assert "createAccount(" not in HTML and "generatePrivateKey" not in HTML


def test_reads_use_account_free_client():
    script = _module_script()
    read_fn = script[script.index("async function readMethod"): script.index("async function guarded")]
    assert "createClient({ chain: studionet })" in read_fn
    assert "account" not in read_fn.replace("account-free", "")


def test_calls_the_contract_views():
    for fn in ("list_checks", "get_check", "analyze_domains", "register_check", "run_check"):
        assert '"' + fn + '"' in HTML, fn


def test_explorer_and_studio_link_templates():
    assert "https://explorer-studio.genlayer.com/address/" in HTML
    assert "https://studio.genlayer.com/?import-contract=" in HTML


def test_has_error_states_disclaimer_and_examples():
    for needle in ("Paste a 20-byte Studionet contract address", "Check ID is empty", "No such check ID", "Network problem", "Not a guarantee"):
        assert needle in HTML, needle
    for cid in ("quip-xyz", "gl-typo", "gl-www", "gl-docs", "gl-app", "gl-foundation", "gl-unrelated"):
        assert cid in HTML, cid


def test_html_escapes_untrusted_values():
    script = _module_script()
    assert "function esc(" in script
    # every dynamic value inserted into innerHTML goes through esc()
    for raw in ("r.check_id +", "r.candidate_url +", "v.reason +", "p.excerpt +"):
        assert raw not in script.replace("esc(" + raw[:-2] + ")", ""), raw


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_module_script_parses_with_node():
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "ui.mjs"
        f.write_text(_module_script(), encoding="utf-8")
        r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def test_config_js_is_the_single_address_setting():
    cfg = (UI.parent / "config.js").read_text(encoding="utf-8")
    assert "window.LOOKALIKE_CONFIG" in cfg
    m = re.search(r'address:\s*"([^"]*)"', cfg)
    assert m and (m.group(1) == "" or re.fullmatch(r"0x[0-9a-fA-F]{40}", m.group(1)))
    assert '<script src="config.js"></script>' in HTML
