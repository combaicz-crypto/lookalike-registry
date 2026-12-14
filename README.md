# Official Domain / Lookalike Registry

A [GenLayer](https://www.genlayer.com) Intelligent Contract that checks whether a **candidate URL** belongs to a project's
**official site**, is a **look-alike**, or cannot be decided. It stores every result on chain so anyone can read it later.

| | |
| --- | --- |
| Network | GenLayer **Studionet** (chain ID 61999) |
| Contract | [`contracts/lookalike_registry.py`](contracts/lookalike_registry.py) |
| Live address | `0x1Aec94e8606Ea51cC51354E643B866F2eA13A330` (Studionet, 14 Dec 2026) |
| Keyless reader UI | [`ui/index.html`](ui/index.html) (static, GitHub Pages-ready) |
| Tests | direct-mode pytest + static UI checks, one command (below) |
| License | MIT |

> **Not a guarantee of accuracy or safety.** A verdict reflects the two pages at the moment validators fetched them and the
> official URL supplied by the requester. It is a help for spotting look-alike domains, not a security audit, and never a reason
> to enter a seed phrase or private key anywhere.

## What it does

1. `register_check(check_id, project_name, official_url, candidate_url)` stores the question.
   The official URL must be HTTPS; the candidate may be HTTPS or HTTP (phishing pages are often plain HTTP).
   URLs with credentials, IP literals, local hosts or invalid characters are rejected.
2. `run_check(check_id)` lets validators:
   - compare the domains **deterministically** (same host, same registered domain, same name under another ending,
     confusable name, brand inside a foreign domain, different);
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
| `OFFICIAL` | The candidate is on the same host or the same registered domain as the official URL (for example `www.` or `docs.`). |
| `LOOKALIKE` | A different site that imitates the project: a confusable domain (typo, look-alike characters, the name run together), the brand inside a foreign domain, a page that presents itself as the project, or a page asking for a wallet secret. |
| `UNKNOWN` | Not enough evidence, or a case the contract deliberately does not decide. **UNKNOWN is a normal answer, not an error.** |

Reason codes: `SAME_HOST`, `SAME_REGISTERED_DOMAIN`, `CONFUSABLE_DOMAIN`, `BRAND_IN_FOREIGN_DOMAIN`,
`BRAND_IN_DOMAIN_UNRELATED_CONTENT`, `CONTENT_PRESENTS_AS_PROJECT`, `ASKS_WALLET_SECRET`, `SAME_NAME_OTHER_DOMAIN`,
`SAME_NAME_OTHER_DOMAIN_UNRELATED`, `OFFICIAL_SOURCE_MISMATCH`, `CANDIDATE_UNREADABLE`, `DIFFERENT_SITE_NO_IMITATION`,
`INSUFFICIENT_EVIDENCE`.

Each stored result also contains the domain signals, page status per side (OK / BLOCKED / UNREACHABLE / UNUSABLE), the model labels
and a short model note, and an evidence block with HTTP status, fetch mode, text length, SHA-256 of the visible text and an excerpt.

## Live demo checks (Studionet, 14 Dec 2026, each run once)

| Check ID | Project | Official URL | Candidate URL | Verdict / reason |
| --- | --- | --- | --- | --- |
| `quip-xyz` | Quip Network | https://quip.network | https://quipnetwork.xyz | **LOOKALIKE** / CONFUSABLE_DOMAIN (candidate behind a bot challenge, HTTP 403) |
| `gl-typo` | GenLayer | https://genlayer.com | https://gen1ayer.com | **LOOKALIKE** / CONFUSABLE_DOMAIN (candidate unreachable) |
| `gl-www` | GenLayer | https://genlayer.com | https://www.genlayer.com | **OFFICIAL** / SAME_HOST |
| `gl-docs` | GenLayer | https://genlayer.com | https://docs.genlayer.com | **OFFICIAL** / SAME_REGISTERED_DOMAIN |
| `quip-official` | Quip Network | https://quip.network | https://quip.network/ | **OFFICIAL** / SAME_HOST |
| `asentum-docs` | Asentum | https://asentum.com | https://www.asentum.com/docs/investors/airdrop-ecosystem-program | **OFFICIAL** / SAME_HOST |
| `gl-app` | GenLayer | https://genlayer.com | https://genlayer.app | **UNKNOWN** / SAME_NAME_OTHER_DOMAIN (a different "GenLayer", a Solana token studio) |
| `gl-foundation` | GenLayer | https://genlayer.com | https://portal.genlayer.foundation | **UNKNOWN** / SAME_NAME_OTHER_DOMAIN (really official, but on another domain the contract cannot vouch for) |
| `gl-unrelated` | GenLayer | https://genlayer.com | https://writ.fi | **UNKNOWN** / DIFFERENT_SITE_NO_IMITATION |

Explorer: https://explorer-studio.genlayer.com/address/0x1Aec94e8606Ea51cC51354E643B866F2eA13A330 ·
Studio import: https://studio.genlayer.com/?import-contract=0x1Aec94e8606Ea51cC51354E643B866F2eA13A330

## Limits (please read)

- **The official URL is trusted as given.** The contract cannot know every domain a project owns. A real official property on
  another domain (for example `portal.genlayer.foundation` when the official URL is `genlayer.com`) returns UNKNOWN, not OFFICIAL.
- The same name under another ending can be the project's own alternate domain or a copycat, so it is UNKNOWN unless the page asks
  for a wallet secret.
- Pages behind bot challenges, logins or heavy JavaScript may be unreadable. For confusable domains the domain itself is still
  evidence; otherwise the result is UNKNOWN.
- Domain comparison uses a small heuristic for public suffixes and a short list of look-alike characters. Unusual suffixes or
  scripts can be misclassified.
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

The key is stored in `a key file outside the repository (mode 600)` (mode 600), never printed and never committed. Use only a dedicated
throwaway testnet key. No mainnet, no personal wallets.

## UI

Serve `ui/` as static files (for example `python3 -m http.server --directory ui`). The page lists all stored checks, reads one
result, offers a domain-only preview, and optionally sends writes through an injected wallet. Reads use genlayer-js without an account.
