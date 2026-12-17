# Official Domain / Lookalike Registry

A [GenLayer](https://www.genlayer.com) Intelligent Contract that checks whether a **candidate URL** belongs to a project's
**official site**, is a **look-alike**, or cannot be decided. It stores every result on chain so anyone can read it later.

| | |
| --- | --- |
| Network | GenLayer **Studionet** (chain ID 61999) |
| Contract | [`contracts/lookalike_registry.py`](contracts/lookalike_registry.py) |
| Live address | `0xeE393fa9657f8a4b136106fe70705935A1A7A777` (Studionet, v2, 17 Dec 2026) |
| Public Suffix List | pinned official copy `2026-12-17_07-21-38_UTC`, SHA-256 `8381fcca…8b2b58` ([`psl/`](psl/), ICANN + PRIVATE sections) |
| Security review | [`docs/ADVERSARIAL-REVIEW.md`](docs/ADVERSARIAL-REVIEW.md): 139 adversarial domain vectors, all passing locally and live |
| Keyless reader UI | [`ui/index.html`](ui/index.html) (static, GitHub Pages-ready) |
| Tests | direct-mode pytest + static UI checks, one command (below) |
| License | MIT |

> **Not a guarantee of accuracy or safety.** A verdict reflects the two pages at the moment validators fetched them and the
> official URL supplied by the requester. It is a help for spotting look-alike domains, not a security audit, and never a reason
> to enter a seed phrase or private key anywhere.

## What it does

1. `register_check(check_id, project_name, official_url, candidate_url)` stores the question.
   The official URL must be HTTPS; the candidate may be HTTPS or HTTP (phishing pages are often plain HTTP).
   URLs are parsed strictly and stored in canonical form (lower case, IDN as punycode A-labels, default port dropped, no
   fragment). Userinfo (`a@b`), backslashes, percent-encoded hosts, whitespace/control/zero-width/bidi characters, IP literals in
   any form, single-label, local and special-use hosts, and non-http(s) schemes are rejected. The contract fetches exactly the
   canonical URL it analysed.
2. `run_check(check_id)` lets validators:
   - compare the domains **deterministically** (same host, same registrable domain, same name under another ending,
     confusable name, brand inside a foreign domain, different). Registrable domains come from a **pinned copy of the official
     Public Suffix List** with full PSL semantics (exception `!` rules, wildcard `*` rules, default `*`). Both the ICANN and the PRIVATE
     section are applied, so `alice.github.io` and `bob.github.io` are different sites, and so are `project.co.ke` and `other.co.ke`.
     Unicode and punycode hosts are normalised (NFKC, IDNA dots, A-labels) and compared through a confusable skeleton;
   - **fetch both pages** (visible text only; a browser render is tried for JavaScript shells; bot-challenge pages are marked BLOCKED);
   - ask the **network LLM** for structured labels only: does the candidate page present itself as the project, is the official page
     really the project's site, does the candidate ask for a seed phrase or private key;
   - compute the verdict with **fixed rules** from the domain relation, page status and labels. Validators agree on
     `verdict`, `reason_code` and `domain_relation`, not on free model prose.
3. `get_check(check_id)`, `list_checks()` and `list_check_ids()` read stored results without a wallet.
   `analyze_domains(...)` gives the deterministic domain comparison alone (no fetch, no model).

### Verdicts

| Verdict | Meaning |
| --- | --- |
| `OFFICIAL` | The candidate is on the same host or the same registrable domain (per the pinned Public Suffix List) as the official URL (for example `www.` or `docs.`), **and** the official URL passed the anchor checks (no risky words or punycode in its domain; its label matches the project name or its page is the project site). Page content alone can never make a foreign domain OFFICIAL. |
| `LOOKALIKE` | A different site that imitates the project: a confusable domain (typo, look-alike characters, the name run together), the brand inside a foreign domain, a page that presents itself as the project, or a page asking for a wallet secret. |
| `UNKNOWN` | Not enough evidence, or a case the contract deliberately does not decide. **UNKNOWN is a normal answer, not an error.** |

Reason codes: `SAME_HOST`, `SAME_REGISTERED_DOMAIN`, `CONFUSABLE_DOMAIN`, `BRAND_IN_FOREIGN_DOMAIN`,
`BRAND_IN_DOMAIN_UNRELATED_CONTENT`, `CONTENT_PRESENTS_AS_PROJECT`, `ASKS_WALLET_SECRET`, `SAME_NAME_OTHER_DOMAIN`,
`SAME_NAME_OTHER_DOMAIN_UNRELATED`, `OFFICIAL_SOURCE_MISMATCH`, `OFFICIAL_SOURCE_SUSPICIOUS`, `OFFICIAL_SOURCE_UNVERIFIED`, `CANDIDATE_UNREADABLE`, `DIFFERENT_SITE_NO_IMITATION`,
`INSUFFICIENT_EVIDENCE`.

Each stored result also contains the domain signals, page status per side (OK / BLOCKED / UNREACHABLE / UNUSABLE), the model labels
and a short model note, and an evidence block with HTTP status, fetch mode, text length, SHA-256 of the visible text and an excerpt.

## Live demo checks (Studionet, v2, 17 Dec 2026, each run once)

| Check ID | Project | Official URL | Candidate URL | Verdict / reason |
| --- | --- | --- | --- | --- |
| `ke-reviewer` | Safaricom | https://www.safaricom.co.ke | https://www.kcbgroup.co.ke | **UNKNOWN** / DIFFERENT_SITE_NO_IMITATION. Relation DIFFERENT: `co.ke` is a public suffix, so `safaricom.co.ke` and `kcbgroup.co.ke` are different sites (v1 said SAME_SITE → OFFICIAL) |
| `gl-shared-hosting` | GenLayer | https://genlayer.com | https://genlayer.github.io | **LOOKALIKE** / BRAND_IN_FOREIGN_DOMAIN (`github.io` is a PRIVATE-section public suffix: anyone can claim the name) |
| `gl-homograph` | GenLayer | https://genlayer.com | https://gеnlayer.com (Cyrillic е) | **LOOKALIKE** / CONFUSABLE_DOMAIN (stored and fetched as `xn--gnlayer-7gg.com`) |
| `gl-suffix-trick` | GenLayer | https://genlayer.com | https://genlayer.com.secure-claim.xyz | **LOOKALIKE** / BRAND_IN_FOREIGN_DOMAIN (registrable domain `secure-claim.xyz`) |
| `gl-docs` | GenLayer | https://genlayer.com | https://docs.genlayer.com/developers | **OFFICIAL** / SAME_REGISTERED_DOMAIN |
| `quip-xyz` | Quip Network | https://quip.network | https://quipnetwork.xyz | **LOOKALIKE** / CONFUSABLE_DOMAIN (candidate behind a bot challenge) |
| `gl-app` | GenLayer | https://genlayer.com | https://genlayer.app | **UNKNOWN** / SAME_NAME_OTHER_DOMAIN_UNRELATED (a different "GenLayer") |
| `gl-unrelated` | GenLayer | https://genlayer.com | https://writ.fi | **UNKNOWN** / DIFFERENT_SITE_NO_IMITATION |

Explorer: https://explorer-studio.genlayer.com/address/0xeE393fa9657f8a4b136106fe70705935A1A7A777 ·
Studio import: https://studio.genlayer.com/?import-contract=0xeE393fa9657f8a4b136106fe70705935A1A7A777

v1 (`0x1Aec94e8606Ea51cC51354E643B866F2eA13A330`, 14 Dec 2026) is superseded. It used a hard-coded suffix table. See
[`docs/ADVERSARIAL-REVIEW.md`](docs/ADVERSARIAL-REVIEW.md) for the root cause and every bypass that was closed.

## Adversarial testing

`tests/direct/adversarial_vectors.py` has 139 vectors: PSL edge cases (`co.ke`, `co.uk`, `com.au`, `gov.uk`, `pvt.k12.ma.us`,
`*.ck`/`!www.ck`, `*.kawasaki.jp`/`!city.kawasaki.jp`, `github.io`, `blogspot.com`, `vercel.app`, IDN suffixes, unlisted TLDs), subdomain tricks,
Unicode/punycode homographs and invisible characters, and deceptive URLs (userinfo, backslash, ports, percent-encoding, IP forms,
schemes, whitespace). They run in direct mode (`pytest`) and against the live contract with keyless views:

```bash
python3 -c "import json,sys; sys.path.insert(0,'tests/direct'); import adversarial_vectors as a; print(json.dumps(a.ALL))" > /tmp/vectors.json
cd scripts && node live_verify.mjs /tmp/vectors.json --psl
```

Updating the Public Suffix List: download a new `public_suffix_list.dat` into `psl/`, update `psl/PSL_PIN.json` (date, VERSION,
COMMIT, SHA-256), run `scripts/build_psl.py`, run the tests, redeploy.

## Limits (please read)

- **The official URL is supplied by the requester.** Anchor checks reject official URLs with risky words, punycode, or no link to the
  project name or page. Still, a branded attacker domain whose page convincingly presents as the project can pass, so always check the
  stored official URL. The contract cannot know every domain a project owns. A real official property on
  another domain (for example `portal.genlayer.foundation` when the official URL is `genlayer.com`) returns UNKNOWN, not OFFICIAL.
- The same name under another ending can be the project's own alternate domain or a copycat, so it is UNKNOWN unless the page asks
  for a wallet secret.
- Pages behind bot challenges, logins or heavy JavaScript may be unreadable. For confusable domains the domain itself is still
  evidence; otherwise the result is UNKNOWN.
- Public suffixes come from a pinned PSL snapshot (new suffixes need a rebuild and redeploy). Look-alike characters use a curated
  subset of Unicode confusables. Rare scripts may be missed (they are still flagged as non-ASCII or mixed-script).
- An open redirect on the official host is still "on the official host" (SAME_HOST).
- The LLM labels are a judgement about page text. Pages are treated as untrusted data, but model errors are possible.
- Anyone can register checks; stored results are public. Re-running a check replaces its stored result.
- Studionet is a temporary hosted development network and can be reset.

## Quick start (clean clone, one command)

Needs Python 3.12+. No wallet, key or account is created or required.

```bash
./scripts/check.sh
```

## Read results from the command line (keyless)

```bash
cd scripts && npm install
node lookalike.mjs --list
node lookalike.mjs --read quip-xyz
node lookalike.mjs --domains "Quip Network" https://quip.network https://quipnetwork.xyz
```

## Write a new check (Studionet only, throwaway key)

```bash
node lookalike.mjs --init-key          # creates a new throwaway key outside the repo, prints only its address
node lookalike.mjs --register my-1 "Quip Network" https://quip.network https://quipnetwork.xyz
node lookalike.mjs --run my-1
```

The key is stored in a key file outside the repository (mode 600), never printed and never committed. Use only a dedicated
throwaway testnet key. No mainnet, no personal wallets.

## UI

Serve `ui/` as static files (for example `python3 -m http.server --directory ui`). The page lists all stored checks, reads one
result, offers a domain-only preview, and optionally sends writes through an injected wallet. Reads use genlayer-js without an account.
