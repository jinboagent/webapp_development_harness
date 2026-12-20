# Nine-Layer Web Development Guardrail Checklist

Rule numbers `R*` map one-to-one to `audit.py`. Every rule must appear in four
places — this table, the auditor, the priority table and a `selftest.py`
fixture — and `doclint` (inside selftest.py) fails when they drift apart.
Each layer = machine rules + yes/no human items.
Field provenance: P1–P10 (bug reports), F3 (rate limiting), N1–N10 (security
second review), 4f33c53 (Hrana trap), the 11-21 campaigns (read cost +
keying), and the **2026-12-16 read-quota outage** (Turso plan exhausted in 16
days, database blocked, every word page 500).

One-sentence summary: **database reads are money; crawlers are most of a
public site's traffic; anything nobody watches will break.**

> 中文版：[CHECKLIST.zh-CN.md](CHECKLIST.zh-CN.md) · Chinese version here.

---

## ① Identity and Keys

**Goal**: traceable, promotable, revocable identity without an account
system; every credential stored only as a hash; exposed secrets rotated on a
deadline.

- [R1] **(critical)** any `.env*` file tracked by git (whitelist:
  `.env.example`) → untrack and rotate everything inside.
- [R9] **(critical)** passwords/secrets compared in **plaintext equality**
  (compare hashes; constant-time preferred).
- [R5] **(warning)** a `GET` route with neither a read gate nor an explicit
  open marker → "intentionally public" must be an allowlist, not an accident.
- [R22] **(warning)** a known-exposed secret not marked rotated for more than
  2 days. Registered in this folder's `secrets-registry.json` — names,
  places, dates, channels only, **never a value**.
- Human (yes/no):
  - Any credential that has been through **chat, a terminal echo or an agent
    transcript** counts as exposed (not only "stored in a local file"). Was
    it rotated within 72 hours?
  - New values go only into the platform console and a local ignored file —
    never through chat again?
  - Do read paths use a read-only token? Do tokens have an expiry (≤ 90 days)?
  - Does every rotation have an owner and a deadline? ("remembered in a todo
    list" is not a mechanism — on 12-16 a rotation todo had hung for 38 days.)

## ② Input and Output Sanitisation

**Goal**: exactly one trust boundary — **sanitise on write, re-check on
render, strip on outbound**; client claims are never trusted.

- [R3] **(critical)** `${…}` interpolation inside an SQL template string
  (everything must be `?`-parameterised).
- [R4] **(info)** an API route referencing private columns (`*_key_hash` /
  `contact_email` / `voter_hash`) with no `toPublic`/sanitiser in sight →
  manually re-check the outbound boundary.
- [R12] **(info)** the project accepts user URLs but no scheme allowlist
  (`javascript:` / `data:` blocking) can be found.
- Human: per-field limits (LIMITS) checked one by one; category/enum
  allowlists; **server-authoritative verification** (client-supplied
  verification payloads are discarded and re-run — recipe 6).

## ③ Abuse and Rate Limiting

**Goal**: every write endpoint has a quota; the limiter is **fail-closed**
and **visibly failing**; identity fingerprints cannot be forged.

- [R13] **(critical)** the limiter's `catch` block `return true` → broken
  limiter lets everything through (fail-open).
- [R5] ditto, a write endpoint with no `rateLimit` reference → warning.
- Human (yes/no):
  - For every key-identity limit, can a new key open a new bucket? (**fixed
    in code 2026-12-20**: the three public paths — submissions, seeds, reads
    — now have a per-address floor *beneath* the per-key limit. Remember the
    pattern: **every per-key limit needs a per-address floor**, because keys
    are free and infinitely mintable.)
  - Rate-limit windows and quotas (reference project: submissions 10/h +
    20/h per address, seeds 30/h + 60/h per address, edits 30/h, votes
    20/min, key minting 10/h, **reads 120/min per key + 600/min per
    address**); the identity design of every limit key.
  - Does the limiter's identity depend on an environment variable that is
    **actually set on the platform**? With no `TRUST_PROXY` and no VERCEL
    detection, every visitor collapses into one shared bucket (measured in
    production 12-16; VERCEL auto-detection shipped 12-20). Check with
    `platform_env_check.py`.
  - When the limiter's storage dies, does the caller get **503 + a log
    line**, or a silent 429? A silent 429 erases the outage's traffic from
    the logs.

## ④ Transport and Content Protection

**Goal**: transport locked down by default; **caching never hands keyed data
to keyless callers**; content rights have a legal statement; crawlers have a
policy.

- [R6] **(critical)** a keyed endpoint with `s-maxage` /
  `stale-while-revalidate` / `public` cache headers → the edge cache does
  not vary on custom headers (Vercel ignores Vary) and hands A's response to
  keyless callers. Keyed responses must be `private, no-store`.
- [R7] **(warning)** next.config missing CSP or HSTS.
- [R8] **(warning)** a `cookies.set` call without `secure` (secure mandatory
  in production; bearer cookies also need httpOnly + SameSite).
- [R11] **(info)** robots.txt does not disallow `/api` and personal pages.
- [R19] **(info)** no written crawler policy → when 68% of 600k requests
  come from datacenter scrapers, nobody ever decided whether to block them.
- Human (yes/no):
  - **Keys protect endpoints, not pages.** A route that hands out a whole
    dataset per page view (an A-Z index = an entire language edition) —
    block it or paginate it? That decision must be written down.
  - AI crawlers (ChatGPT, Claude, Meta…): allowed or denied? Denying = they
    stop quoting your content; allowing = the corpus is taken for training.
    State it in robots and the firewall.
  - Crawler attribution: **an ASN is not an identity** (12-18: a 36× spike
    "from Google LLC" was a scraper renting Google Cloud VMs — the verified
    googlebot was 105 requests in that window). Attribute via Vercel's
    verified botName, then reverse DNS (a real Google crawler always carries
    a `*.googlebot.com` PTR), then single-IP concentration.
  - What share of traffic comes from datacenter ASNs with rotating browser
    user agents? Above 20%, add firewall rules.
  - Proprietary licence / ToS copy (single words are not copyrightable — the
    creative prose is; see the About page).

## ⑤ Data Integrity and Build Output

**Goal**: the same SQL behaves identically on a local file database and the
remote protocol; the schema converges on its own; migrations are backward
compatible; **the build output is exactly what the routes say it is**.

- [R23] **(critical)** an `app/index/` route directory beside the root
  `app/page.tsx` → both prerender to the same build-output file
  (`.next/server/app/index.html`), last writer wins, and one route silently
  serves the other's page (12-20: "/" served a whole dictionary page for
  four days). Rename the route with a 308 redirect.
- Human (static analysis is hard here — rely on tests):
  - **Transaction argument shape** — libsql's `Transaction.execute` silently
    drops its second `args` argument (the local driver accepts both forms,
    Hrana does not → the classic "green locally, 404 in production";
    normalise at the withTx choke point, recipe 12).
  - Concurrency re-checks inside transactions; ensureSchema idempotent
    self-migration.
  - Schema changes are backward compatible: add first, remove in the next
    release (old and new code run side by side during a deploy).
  - Does every table have a retention policy and a cleanup job? Tables
    storing e-mail/fingerprints need a privacy page and a deletion path.
  - Dynamic route segments arrive **percent-encoded** (a literal Ä is
    `%C3%84` on the wire) — normalisers must `decodeURIComponent` before
    matching (caught by the e2e umlaut check, 12-20).
- Rule of thumb: for any "works locally, broken remotely" database symptom,
  check the transaction/batch argument shape first.

## ⑥ Cost and Caching

**Goal**: what every public request costs in "reads" is known, budgeted and
guarded by tests. **Database read volume is the bill** (Turso bills every
row a query *visits*, not the rows it returns).

- [R15] **(warning)** a `page.tsx` that itself queries the database,
  force-dynamic, and reads neither `cookies()` (owner visibility) nor
  `searchParams` (query dependence) → no reason not to ISR.
- [R17] **(warning)** a force-dynamic page that reads the database *through
  an imported component* — the same mistake one import away (12-16: the old
  auditor only looked at the page file itself while `/index` read ~70k rows
  per view for a month without an alarm).
- [R16] **(warning)** a data query inside the schema bootstrap with no
  query-plan guard test in the repo → every cold start bills (12-16: ~10k
  rows per start, paid by every route).
- Human (yes/no):
  - Does every public route have a "rows per request" number within budget?
    **"no full scan" ≠ cheap** — an indexed search can still read ten
    thousand rows. Guard test + measure `rows_read` on the real engine
    (recipe 18).
  - Was the cache duration costed? `rows/render × locales × 86400 ÷ N × 30
    days ≤ 5% of the monthly quota`? (A homepage at 18k rows × 4 locales
    every 5 minutes = 620M rows/month — a quarter of the quota.)
  - In-process caches are a single-instance optimisation, **never a
    cross-instance cache**? (Serverless: one copy per instance, wiped on
    cold start.)
  - Aggregates (COUNT / GROUP BY / leaderboards) are not computed per
    request: merged into one scan, materialised, or placed inside ISR?
  - Every OFFSET pagination has a cap?
  - Any route handing out ≥ 100 records per page view must be ISR or gated?
  - The sitemap and the homepage do not advertise database-heavy dynamic
    pages (12-20: /popularity removed from the sitemap — a "daily" entry was
    an invitation to crawl it around the clock)?
  - Before adding a route: does its build-output filename collide with
    another route's? (see R23.)

## ⑦ Operations and Observability

**Goal**: breakage is noticed; the person who notices has a one-page
runbook; the fix deploys even during the outage.

- [R18] **(info)** the list of environment names the code reads → check
  each name on the platform (`platform_env_check.py`; values are never
  looked at). A literal-compared switch (e.g. `TRUST_PROXY === "true"`)
  unset = that protection silently off.
- [R20] **(warning)** the repository has no quota/outage runbook (limits,
  what 100% means — block or bill —, reset dates, recovery steps —
  recipe 20).
- [R21] **(info)** routes are rendered at build time from the database → a
  database outage also blocks deploys; the runbook must include "redeploy
  after unblocking".
- [R24] **(warning)** rate limits are counted inside the app but no document
  pins the outer gate down **with a date** (a Vercel Firewall edge rate
  limit) — floods pay a function invocation + database writes **before**
  the refusal, and an undated platform note ("not yet enabled") gets
  "corrected" by the next reader (12-20: the README said the firewall was
  off while it had been live for hours). Add the rule; keep its reason and
  date in the rule's own description and in a dated README line
  (recipe 27).
- Human (yes/no):
  - Does every metered quota have 50% / 80% alerts, proven to reach a human?
  - For every vendor: metering unit, monthly quota, reset date, behaviour at
    100% (block or bill), whether overages need enabling? (The VENDORS table
    in the runbook.)
  - When the database dies: ISR pages keep serving stale? Dynamic pages
    serve a degradation page instead of 500? Asserted by a test that makes
    the database throw?
  - If a nightly job skips one run, does anyone know within 24 hours
    (`cron_runs` table / last-success / dead man's switch)? (12-16: the
    coining cron answered 401 for 15 nights, unnoticed.)
  - All 5xx go to one error sink; one external uptime probe exists?
  - Traffic composition reviewed weekly (recipe 21); datacenter share of the
    last 7 days < 20%?
  - Daily backups to another storage provider; a restore drill each quarter
    with row counts compared?

## ⑧ Verification Guardrails

**Goal**: security behaviour *and* cost behaviour are **asserted
behaviour**, not promises.

- [R2] **(critical)** secret patterns in tracked files (AKIA / sk- / JWT /
  high-entropy assignments; placeholders exempt).
- [R10] **(critical/warning)** `eval(`, `new Function(` (critical);
  `dangerouslySetInnerHTML` (warning — manually verify sanitisation).
- [R14] **(info)** git commit identity carries a real mailbox (switch to
  noreply before any public push; rewriting after a push = history rewrite).
- Human:
  - One test per security behaviour (spoofed-XFF immunity, DNS-rebinding
    block, private-field leak suite, keyless 401, fake-key 401, limiter 429)
    and one query-plan guard per cost behaviour.
  - **Pre-publish audit** (prepublish-audit: token-format greps + git
    history check).
  - CI = auditor + unit tests + cost guards + **a build that works without
    the database** + a post-deploy smoke test; failure auto-rolls back.
  - Does the test suite coexist with the rate-limit floors? Locally every
    request shares one fingerprint and the limiter table persists across
    runs — the suite must clear its `%-ip:%` rows at start (12-20), or the
    floors 429 the suite.
  - Smoke tests also assert canonical / hreflang / accessibility (axe);
    dependencies have scheduled updates and `npm audit`.

## ⑨ Execution Discipline

**Goal**: the framework is actually executed, not merely present. The 12-14
lesson: three weeks after the harness was built, a new site was started
without anyone reading it.

- Human (yes/no):
  - Every repository has the pre-commit hook (`.githooks/pre-commit` +
    `git config core.hooksPath .githooks`) so the auditor runs itself
    before every commit? Re-set after a fresh clone.
  - Human items are registered with an owner, a deadline and evidence;
    overdue counts as failed. ("Remembering" is nothing.)
  - After every incident, a rule + fixture is produced within 48 hours and
    **replayed against the pre-fix commit** to prove the new rule would
    have fired (replay recipe in the README).
  - The agent never reads or prints any `.env*` file, never repeats
    credentials in a reply, and every commit report quotes the auditor's
    summary line.
  - After changing the harness, was `python selftest.py` run (doclint +
    negative fixtures)?

---

## Priority Quick Table

Critical (R1 / R2 / R3 / R6 / R9 / R10-eval / R13 / R23) = must be zero
before launch;
Warnings (R5 / R7 / R8 / R10-innerHTML / R15 / R16 / R17 / R20 / R22 / R24) = fix
or write down why they do not apply;
Info (R4 / R11 / R12 / R14 / R18 / R19 / R21, plus the dynamic-page notes of
R16 and R17) = schedule them; the human items are answered one by one.

`audit.py`'s exit code only reflects the machine rules; every "human" item
across the nine layers is invisible to it.
