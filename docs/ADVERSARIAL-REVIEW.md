# Adversarial review: v2 (17 Dec 2026)

## Why v1 was rejected

v1 cut registrable domains with a hard-coded table of about 40 two-level suffixes. `co.ke` was missing, so
`project.co.ke` and `other.co.ke` both reduced to `co.ke`. The relation became `SAME_SITE` and the contract stored
**OFFICIAL** for a site that the project does not own. Every suffix missing from the table had the same flaw: hundreds of
ICANN suffixes, wildcards such as `*.ck`, and shared-hosting suffixes such as `github.io`, `blogspot.com` and `vercel.app`.

## Fix

| Area | v2 behaviour |
| --- | --- |
| Registrable domain | Computed with a **pinned copy of the official Public Suffix List**: `psl/public_suffix_list.dat`, VERSION `2026-12-17_07-21-38_UTC`, COMMIT `d55ac0cfb7319178f9a0fa26a12a5d259a553226`, SHA-256 `8381fcca6b8704cb38e6c226af39684fd2e0b44ed6ffc82d59de4713c08b2b58`, fetched 17 Dec 2026 from https://publicsuffix.org/list/public_suffix_list.dat (pin: `psl/PSL_PIN.json`). |
| PSL semantics | Full algorithm from the PSL wiki: exception rules (`!`) win; otherwise the matching rule with the most labels wins; `*` matches exactly one label; the default rule is `*`. A host that is itself a public suffix has no registrable domain. It can never be SAME_SITE, and it is refused as an official URL. |
| ICANN vs PRIVATE | **Both sections are applied.** PRIVATE entries (`github.io`, `blogspot.com`, `vercel.app`, `pages.dev`, `herokuapp.com` and others) are platforms where many unrelated owners get sibling subdomains. Treating them as public suffixes keeps `alice.github.io` and `bob.github.io` apart. The same name on a shared-hosting suffix (`genlayer.github.io` against `genlayer.com`) is classed as brand use on a foreign site, not as a possible alternate official domain. |
| Size and limits | 6,953 ICANN + 3,649 PRIVATE rules. They are converted to A-labels, zlib-compressed and base64-embedded (about 60 KB), with the SHA-256 of the rule text pinned in the contract and checked on load. Lookups are a few substring searches per host, with no large data structure. The contract source is about 112 KB; deploy and calls run normally on Studionet. `scripts/build_psl.py --check` and a test prove that the embedded block matches the pinned `.dat`. |
| URL parsing | Strict parser. Rejects userinfo (`a@b`, `user:pass@`), backslashes, percent-encoded hosts, any whitespace, control, zero-width, bidi or format character, quotes, non-http(s) schemes, `https:/x`, `https:x`, `https:///x`, empty, non-numeric or out-of-range ports, IPv4 in any form (dotted, integer, hex, short, numeric last label), IPv6 literals, single-label hosts, `localhost`, `.local`, `.internal`, `.onion`, `.test`, `.arpa`, empty labels, labels over 63 characters, and leading or trailing hyphens. One trailing dot is accepted, and the default port is dropped. |
| IDNA | NFKC plus lower case, and IDNA dot variants (`。．｡`) become `.`, as browsers do. Labels are converted to A-labels (punycode). `xn--` input is decoded, checked for validity and canonical form (round trip, not pure ASCII, NFKC-stable), and re-encoded. Unicode and punycode spellings of a host therefore compare equal. Symbols, emoji, punctuation and leading combining marks are rejected. |
| Homographs | Skeleton = NFKC → NFKD → drop combining marks → map Cyrillic, Greek, Armenian and Latin-extended look-alikes and digit look-alikes → `rn→m`, `vv→w` and similar. Mixed-script labels are flagged. A homograph of the official name is CONFUSABLE → LOOKALIKE. |
| Fetching | The contract fetches only the **canonical URL** it analysed (A-label host, no fragment), so parser and fetcher cannot disagree about the host. Stored URLs are the canonical form. |
| Official anchor | OFFICIAL also requires the requester's official URL to be plausible: no risky words (claim, airdrop, wallet and so on) in its domain, not punycode, and either the domain label matches the project name or the official page is labelled PROJECT_SITE. The page must not be labelled NOT_PROJECT_SITE. Otherwise the result is UNKNOWN / OFFICIAL_SOURCE_SUSPICIOUS, OFFICIAL_SOURCE_UNVERIFIED or OFFICIAL_SOURCE_MISMATCH. |
| Invariant | OFFICIAL is reachable **only** through SAME_HOST or SAME_SITE (PSL) plus a passing anchor. Page text and LLM output cannot turn a foreign registrable domain into OFFICIAL (tested with a hostile LLM mock). |

## Adversarial test results

- **139 domain vectors** in `tests/direct/adversarial_vectors.py`: 31 PSL, 14 subdomain, 37 Unicode/punycode and
  57 deceptive-URL vectors. **139/139 pass locally (direct mode) and 139/139 pass live** against the deployed contract
  (`scripts/live_verify.mjs`, keyless views; the 2 register-only rejections run as fee-estimate simulations, so nothing is sent).
- **PSL sweep**: 40 wildcard rules and all 8 exception rules of the real list are checked against the real data.
- **Verdict-level adversarial tests**: hostile LLM (claims PROJECT_SITE and PRESENTS_AS_PROJECT) on 7 foreign-site pairs,
  LLM JSON trying to inject `verdict: OFFICIAL`, prompt injection inside the page, an attacker-supplied official URL
  (risky word, homograph, unbranded), and a homograph that must be fetched under its punycode host.
- Total test suite: **76 tests, all passing** (`./scripts/check.sh`).

### Bypasses found during our own red-teaming, all closed

1. **co.ke and every missing suffix → OFFICIAL** (the reviewer's finding). Closed by the pinned PSL.
2. **Shared hosting**: `alice.github.io` against `bob.github.io` (and blogspot, vercel, pages.dev and others) would be the same site under an ICANN-only list. Closed by applying the PRIVATE section.
3. **Same name on shared hosting** (`genlayer.github.io`, `uniswap.org.ru`) was SAME_LABEL_OTHER_TLD → UNKNOWN, a possible "alternate domain". Now BRAND_IN_DOMAIN → LOOKALIKE when the page impersonates the project.
4. **Parser/fetcher disagreement**: v1 analysed its own host split but fetched the raw string. `https://official.com\@evil.com` and similar could be read differently by the fetcher. Closed by rejecting backslashes and userinfo and by fetching only the canonical URL.
5. **Invisible and format characters** (ZWJ, ZWSP, soft hyphen, bidi override, NBSP) and **percent-encoded hosts** were not all rejected. Closed.
6. **Multi-character Unicode homographs** (whole-script `аррӏе.com`, `genlåyer.com`) and Unicode/punycode equivalence were not reliably handled (v1 caught single-character swaps only through edit distance). Now CONFUSABLE via the Unicode skeleton, and identical whether submitted as Unicode or `xn--`.
7. **Attacker-supplied official URL**: with v1 anyone could register project "GenLayer" with `official_url = https://genlayer-claim.xyz` and a candidate on the same site, and get OFFICIAL. The official-anchor rules now return UNKNOWN.
9. **Fullwidth solidus** `https://evil.com／.official.com`: v1 returned SAME_SITE with official.com (verified live on v1), while browsers map `／` to `/` and go to evil.com. Now rejected.
8. **Public-suffix-only hosts** (`https://co.ke`, `https://github.io`) as official URL are now refused.

## Known limits (documented, not bypasses of the PSL fix)

- The official URL is still supplied by the requester. If an attacker's own domain carries the project name *and* its page convincingly presents as the project (for example `genlayerr.xyz`, a near-copy), the anchor can pass. Consumers must check the stored official URL. The registry shows it with every result.
- Open redirects on the official site (`official.com/redirect?to=evil`) are SAME_HOST → OFFICIAL: the URL is on the official host.
- The confusable table is a curated subset of Unicode `confusables.txt`, not the full table.
- The PSL copy is pinned. New suffixes need a rebuild (`scripts/build_psl.py`) and a redeploy.

## Live confirmation of the v1 flaws (keyless analyze_domains on v1 0x1Aec94e8…A330, 17 Dec 2026)

| Candidate vs official | v1 relation | v2 |
| --- | --- | --- |
| other.co.ke vs project.co.ke | SAME_SITE (site "co.ke") | DIFFERENT |
| bob.github.io vs alice.github.io | SAME_SITE (site "github.io") | NOT same site (PRIVATE suffix) |
| baz.bar.ck vs foo.bar.ck | SAME_SITE (site "bar.ck") | NOT same site (*.ck wildcard) |
| evil.com／.official.com vs official.com | SAME_SITE | REJECTED |
