# webdev-harness — the web development guardrail framework

**Why it exists, how to use it, what it buys you** — the rest of the files
are the details.

> 中文版：[README.zh-CN.md](README.zh-CN.md) · Chinese version here.

## 1. Why it exists

The real division of labour in this workspace: **an AI agent writes the code
(fast, and every mistake is written the laziest possible way), a product
owner accepts it (and does not review code)**. In that pairing, mistakes are
not a question of "if" but of "how many days until anyone notices". Every
rule in this framework comes from a real incident, not from a theory list:

| Incident | Lesson → where it lives in the framework |
|---|---|
| **2026-12-16 Turso read quota burned through**: 2.5B rows in 16 days, database blocked, every word page 500. Three "tiny everywhere" causes: a full scan on cold start × an uncached expensive page × an uncapped API page number, unnoticed for 16 days | the **cost & caching layer** (R15–R17), the read-cost guard test (recipe 18), the runbook (recipe 20), the crawler policy (recipe 22) |
| **2026-12-20 route collision**: `/` served the whole 5.7 MB dictionary page for four days because `app/page.tsx` and `app/index/page.tsx` prerender to the same build-output file | **R23** (critical), recipe 15 pitfall ⑤ |
| **2026-12-20 the stale platform note**: the README said the edge firewall was off while the rule had been live for hours (a parallel session had added it) — platform-side config is invisible to the repo | **R24** + recipe 27: the edge rate limit under the DB limiter |
| **2026-12-18 the 36× spike "from Google LLC"**: a scraper renting Google Cloud VMs inside the one ASN we dare not block | recipe 22 pitfall ④: an ASN is not an identity |
| **2026-11-26 Vercel 402 outage**: account-level quota, every deployment stopped | the vendor quota table in the runbook template (recipe 20) |
| **2026-11-29 word pages 500**: 4,775 rows with empty verification JSON | "every security/data behaviour must be asserted by a test" (layer ⑧) |
| **2026-12-14 the framework existed but nobody read it** | layer ⑨ **execution discipline**: pre-commit hook, AGENTS snippet, incident replay — turning "the framework exists" into "the framework catches you" |
| Fail-open limiters, SQL interpolation, keys pasted into chat… | one rule each in layers ①–④, sources in the CHECKLIST (P/F/N numbers) |

In one sentence: **anything nobody watches will break; a framework that
merely exists is worthless — a framework that stops you at commit time is
not.**

## 2. What it is

Nine layers, 24 machine rules (`R1–R24`, one-to-one with the auditor) plus
yes/no human items per layer:

| Layer | Covers | Representative rules |
|---|---|---|
| ① Identity & keys | hash-only storage, exposure registry, deadlines | R1 R5 R9 R22 |
| ② Sanitisation | parameterised SQL, outbound stripping, URL allowlists | R3 R4 R12 |
| ③ Abuse & rate limiting | quotas on reads and writes, fail-closed *and visible* | R5 R13 |
| ④ Transport & content | CSP/HSTS/cookies, caches never leak keyed data, crawler policy | R6 R7 R8 R11 R19 |
| ⑤ Data integrity & build output | transaction normalisation, schema convergence, **route-output collision** | R23 |
| ⑥ Cost & caching | database reads are the bill: ISR, indexes, startup paths | R15 R16 R17 |
| ⑦ Ops & observability | env-name check, runbook, build without the DB | R18 R20 R21 |
| ⑧ Verification | secret patterns, dynamic execution, commit identity | R2 R10 R14 |
| ⑨ Execution discipline | making the framework actually run (hooks/replay/registry) | (human) |

## 3. How to use it

**Adopt it in a new repository (5 minutes, once):**

```bash
# 1. copy the commit hook and switch it on (re-do after every clone)
mkdir -p <repo>/.githooks && cp webdev-harness/githooks/pre-commit <repo>/.githooks/
git -C <repo> config core.hooksPath .githooks
# 2. paste TEMPLATE-AGENTS-SNIPPET.md into the repository's AGENTS.md
# 3. build by RECIPES.md; write docs/RUNBOOK.md (template in recipe 20)
```

**Daily rhythm:**

```bash
python audit.py <repo>       # before every commit (the hook runs it); 0/1/2 = clean/warnings/critical
python platform_env_check.py <repo> --project <vercel-project>   # pre-launch: env names (names only)
python selftest.py           # after every change to this framework (fixtures + doclint)
```

**After an incident (within 48 hours):** fold the new trap into CHECKLIST +
RECIPES + audit.py + a selftest fixture → **replay the auditor against the
pre-fix commit** to prove the new rule would have fired (below).

### Incident replay (proving a rule is not decorative)

```bash
# Example: the auditor against the commit BEFORE the 2026-12-16 quota fix
git -C ../ai-neologism worktree add /tmp/replay 2adda3b^
python audit.py /tmp/replay
git -C ../ai-neologism worktree remove /tmp/replay
```

Replayed 2026-12-16: R16 + R17 + R20 all fire on the pre-fix commit. The
route-collision rule R23 fires on the pre-fix commit of the 12-20 incident.

## 4. What it buys you

1. **24+ known mistake classes caught in seconds** — each sourced from a real
   incident; 24 "deliberately broken mini-repositories" prove every rule
   actually fires (`selftest.py`, exit 0 or it does not count).
2. **Cost regression**: any full table scan on a public read path fails the
   build — "database reads" become asserted behaviour instead of an
   unread bill. Most of the 2.5B rows of 12-16 burned on queries this
   framework now stops.
3. **Incidents provably caught**: the replay against the pre-fix commit
   fires R16/R17/R20 — the rules are not paper.
4. **Configuration mistakes surface early**: `platform_env_check.py`
   found `TRUST_PROXY` (one shared limiter bucket) and `CRON_SECRET` (the
   nightly job 401-ing for 15 nights) missing in production.
5. **Secrets stop being "pasted and forgotten"**: `secrets-registry.json`
   keeps names and dates only (never values) and the auditor reminds until
   "rotated".
6. **The framework cannot rot**: `doclint` forces CHECKLIST ↔ audit.py ↔
   the priority table ↔ the fixtures (English *and* Chinese) to agree; even
   a wrong recipe count fails.
7. **It saves real money**: a blocked quota = a site down; overages =
   $1 per billion rows. After the crawler policy + ISR + indexes, the same
   traffic sits near 2% of the quota.

## 5. Boundaries (honest declaration)

- The auditor is a **heuristic static scan**: it reads text, never executes
  target code; it catches the laziest mistakes, it cannot prove safety or
  cheapness.
- It **cannot see outside the repository**: the platform firewall, the Turso
  usage curve, whether env vars are actually set (use platform_env_check),
  and every human yes/no item — a person answers those.
- **Do not run audit.py on this folder itself** — its own source contains the
  secret-detection patterns and will flag itself.
- It expects the harness to sit **next to** the audited repository
  (`../webdev-harness`) or be pointed at via `$WEBDEV_HARNESS`; a missing
  harness makes the hook say SKIPPED and allow the commit — re-enable the
  hook after cloning on another machine.

## Files

| File | Purpose |
|---|---|
| `CHECKLIST.md` | the nine-layer rulebook (R1–R24 defined here, per-layer human items) |
| `CHECKLIST.zh-CN.md` | the same checklist in Chinese |
| `RECIPES.md` | 27 module recipes: how to build it, key code, real traps |
| `RECIPES.zh-CN.md` | the same recipes in Chinese |
| `audit.py` | the static auditor (Python 3 stdlib, no dependencies; tracked + untracked files) |
| `selftest.py` | negative self-test: one defect fixture per rule + doclint (EN/zh consistency) |
| `platform_env_check.py` | env names the code reads vs names the platform defines (read-only, names only) |
| `secrets-registry.json` | exposed secrets: names/places/dates only (local-only, never committed) |
| `secrets-registry.template.json` | the committed template of the same |
| `githooks/pre-commit` | copy-paste commit hook (critical refuses, warning passes, missing harness says SKIPPED) |
| `TEMPLATE-AGENTS-SNIPPET.md` | guardrail instructions for any repository's AGENTS.md (EN + 中文) |
