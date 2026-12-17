#!/usr/bin/env python3
"""Small pre-publish scan for secrets and personal data. Python standard library only.

Usage: scan_secrets.py [PATH] [--extra-term TEXT ...]
Exit 0 = clean, 1 = findings. Findings print file:line and the rule name only (never the secret value).
Extra terms (for example a private username or local path prefix) are passed on the command line so they are
never committed to the repository.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", "artifacts"}
SKIP_SUFFIX = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mov", ".webm", ".pyc", ".zip"}
FORBIDDEN_NAMES = re.compile(r"(^\.env($|\.)|\.pem$|\.key$|\.p12$|\.pfx$|keystore|id_rsa|id_ed25519|\.wallet$|mnemonic|seed-phrase)", re.I)

RULES = {
    "hex64-private-key-like": re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b"),
    "pem-private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    "generic-api-key": re.compile(r"\b(?:sk|pk|xox[abp])-[A-Za-z0-9-]{20,}"),
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "bearer-token": re.compile(r"[Bb]earer\s+[A-Za-z0-9._-]{24,}"),
    "mnemonic-12-words": re.compile(r"(?:\b[a-z]{3,8}\b\s+){11}\b[a-z]{3,8}\b(?=\s*$)", re.M),
    "email-address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "local-home-path": re.compile(r"(?:/home/[a-z0-9_-]+|/Users/[A-Za-z0-9_-]+|C:\\Users\\[A-Za-z0-9_-]+|/workspace/|/cursor/stores/)"),
    "assigned-secret": re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|private[_-]?key|token)\b\s*[:=]\s*['\"][^'\"\s]{8,}['\"]"),
}
# Hex values that are public by nature (hashes in fixtures) are allowed in these files only.
HEX64_ALLOWED_FILES = {"contracts/lookalike_registry.py", "psl/PSL_PIN.json", "docs/ADVERSARIAL-REVIEW.md",  # public PSL SHA-256 pins only
                       "tests/fixtures/official-pages-2026-12-02.json", "docs/evidence-bundle.md", "docs/demo-cases.json"}
# Reviewed false positives: (file, rule). The test deliberately uses a fake user:pass@host URL to prove it is rejected.
ALLOWED = {("psl/public_suffix_list.dat", "email-address"), ("tests/direct/adversarial_vectors.py", "email-address"),  # PSL maintainer contacts; fake userinfo test URLs
           ("tests/direct/test_official_claim_verifier.py", "email-address"), ("scripts/scan_secrets.py", "local-home-path")}
# Ethereum-style 40-hex public addresses are not flagged.


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--git-history", action="store_true", help="also scan `git log --all -p` of PATH (commit messages, authors, every diff)")
    ap.add_argument("--extra-term", action="append", default=[], help="case-insensitive literal to forbid (kept off the command history of the repo)")
    args = ap.parse_args()
    root = Path(args.path).resolve()
    findings: list[str] = []
    extra = [t.lower() for t in args.extra_term if t]
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or not f.is_file():
            continue
        if FORBIDDEN_NAMES.search(f.name):
            findings.append(f"{rel}: forbidden-filename")
            continue
        if f.suffix.lower() in SKIP_SUFFIX:
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            findings.append(f"{rel}: unreadable-or-binary (review manually)")
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for name, rx in RULES.items():
                if rx.search(line):
                    if name == "hex64-private-key-like" and str(rel).replace("\\", "/") in HEX64_ALLOWED_FILES:
                        continue
                    if name == "email-address" and re.search(r"@(example\.(com|org)|users\.noreply\.github\.com)$", rx.search(line).group(0)):
                        continue
                    if (str(rel).replace("\\", "/"), name) in ALLOWED:
                        continue
                    findings.append(f"{rel}:{i}: {name}")
            low = line.lower()
            for t in extra:
                if t in low and str(rel).replace("\\", "/") != "scripts/scan_secrets.py":
                    findings.append(f"{rel}:{i}: extra-term")
    if args.git_history:
        import subprocess
        log = subprocess.run(["git", "-C", str(root), "log", "--all", "-p", "--format=fuller"], capture_output=True, text=True)
        if log.returncode != 0:
            findings.append("git-history: cannot read git log (is PATH a git repository?)")
        cur = ""
        for i, line in enumerate(log.stdout.splitlines(), 1):
            if line.startswith("diff --git a/"):
                cur = line.split(" b/", 1)[-1]
            for name, rx in RULES.items():
                m = rx.search(line)
                if m and ((cur, name) in ALLOWED or (name == "hex64-private-key-like" and cur in HEX64_ALLOWED_FILES)):
                    continue
                if not m or name == "mnemonic-12-words":
                    continue
                if name == "email-address" and re.search(r"@(example\.(com|org)|users\.noreply\.github\.com)$", m.group(0)):
                    continue
                if name == "hex64-private-key-like" and line.startswith(("+", " ")) and "sha256" in line.lower():
                    continue
                findings.append(f"git-history:{i}: {name}")
            low = line.lower()
            for t in extra:
                if t in low and cur != "scripts/scan_secrets.py":
                    findings.append(f"git-history:{i}: extra-term")
    if findings:
        print("FINDINGS:")
        print("\n".join(findings))
        return 1
    print("clean: no findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
