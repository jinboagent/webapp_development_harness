# Module Recipes (with known pitfalls)

27 recipes, ordered by "how a new project is assembled"; 18–25 come from the
2026-12-16 read-quota outage, 26 from the share-buttons work, 27 from the
game site's edge gate, with 12-18 and 12-20 lessons folded in throughout. Code
snippets are TypeScript / Next.js App Router; the live reference
implementation is `ai-neologism/src/lib/*`. Each recipe ends with the traps
hit in practice. Anything marked "revised 12-16 / fixed 12-20" is a place
where an older version of this file gave the opposite or harmful advice.

> 中文版：[RECIPES.zh-CN.md](RECIPES.zh-CN.md) · Chinese version here.

---

## 1. Security response headers (the first thing)

Set them centrally in `next.config.ts` so they apply site-wide:
`Content-Security-Policy` (default-src 'self'; scripts self + analytics
origins; object/iframe/base-uri fully closed), HSTS (max-age 2 years +
includeSubDomains), X-Content-Type-Options, X-Frame-Options DENY,
Referrer-Policy, Permissions-Policy.
**Trap**: a nonce-based CSP forces every page off static rendering — public
content sites use the official "no-nonce + unsafe-inline" recipe to keep ISR
(measured decision, N1); development additionally needs `unsafe-eval`,
production must not have it.

## 2. A fail-closed, database-backed rate limiter

An in-process Map is useless on serverless (one copy per instance, wiped on
cold start, bypassed by any parallelism). Put the quota table in the
database: `(identity, window_start) → count`, primary key prevents duplicate
rows.

```ts
export async function rateLimit(identity: string, max: number, windowMs: number) {
  const start = Math.floor(Date.now() / windowMs) * windowMs;
  try {
    await qRun("INSERT OR IGNORE INTO rate_limits (identity, window_start, count) VALUES (?, ?, 0)", [identity, start]);
    const row = await qGet<{ count: number }>("UPDATE rate_limits SET count = count + 1 WHERE identity = ? AND window_start = ? RETURNING count", [identity, start]);
    return (row?.count ?? 0) <= max;
  } catch {
    return false; // fail-closed: when the limiter cannot reach the store, refuse (F3)
  }
}
```

**Trap**: a `catch` that `return true` is the most common way to neuter a
limiter; the window table gets cleared together with tests/migrations.
**Revised 12-16**: fail-closed only solves "do not admit", not "be visible" —
when the limiter's storage dies every caller gets 429 and the outage's
traffic disappears from the logs. The right behaviour is recipe 24.

## 3. Client IP and proxy trust

`X-Forwarded-For` is trustworthy only when **your platform actually sets
it**: with `TRUST_PROXY=true` take the **last hop** (the one the proxy
appended); otherwise treat every caller as one local identity.
**Revised 12-20**: on any Vercel deployment the `VERCEL` variable is always
set — trust it too (Vercel overwrites the last XFF hop with the real client
IP). Shipped in the reference project after the review found the whole
production limiter collapsed into one shared bucket.
**Trap**: taking the first XFF hop = trivially spoofed (the spoof-immunity
test exists for exactly this); trusting the header without a switch = the
whole limiting system bypassed by headers.

## 4. Contribution keys (identity without accounts)

A key is `ck_` + 24 random bytes, **only the SHA-256 hash is stored** (a
database leak does not harm key holders); the value appears exactly once in
the response ("shown only once"); the browser also gets a bearer cookie
(httpOnly + SameSite + secure in production). A key supplied but not yet
registered must be `INSERT OR IGNORE`-ed — **trap (11-21)**: without the
insert, accepted_words stays 0 and the promotion ladder silently fails for
those users.
**12-16 supplement, fixed 12-20**: this registration also means the
"submissions: 10/h per key" limit can be bypassed infinitely by minting
keys, and each minted key acquires read-gate rights. **Fix: every per-key
limit has a per-address floor beneath it** (submissions 20/h, seeds 60/h,
reads 600/min — env-tunable), checked **before a key is minted**; regression
tests in the reference repo (`tests/api/ip-floors.test.ts`). Found by the
external data-protection review as findings 1+2.

## 5. The keyed read API (readGate)

Rate limiting on writes is not enough — reads can drag a database too. Every
public GET passes one gate:

```ts
export async function readGate(req: Request, limit = 120, windowMs = 60_000): Promise<ReadGate> {
  const keyHash = await validReadKey(req);          // resolveKeyHash + existence check in the DB
  if (!keyHash) return { ok: false, response: ouch401() };   // the 401 body teaches how to get a key
  if (!(await rateLimit(`read-ip:${voterFingerprint(req)}`, ipFloor, 60_000)))   // per-address floor, 12-20
    return { ok: false, response: ouch429() };
  if (!(await rateLimit(`read:${keyHash}`, limit, windowMs)))
    return { ok: false, response: ouch429() };
  return { ok: true, keyHash };
}
```

**Trap ①**: hashing without an existence check = any invented string passes
the gate. **Trap ②**: the 401 body must onboard (`POST /api/key`), otherwise
the ecosystem never cold-starts. **Trap ③**: endpoints like vote that return
only the caller's own state stay open — the site's own components need them
and they have no bulk value.
**Measured 12-16**: this gate held (53 outsider calls in 16 days, zero
successful reads) — but the data left through **public HTML pages**. Keys
protect endpoints, not pages; page cost is guarded by recipes 15, 18, 20.

## 6. Server-authoritative verification

Anything of the form "the client says it verified this" is discarded and
re-run server-side (novelty search, scoring, verdicts).
**Trap**: trusting the client's verdict = anyone POSTs `verdict: "NEW"` and
bypasses the whole trust chain (P4).

## 7. The outbound boundary: toPublic()

Every API outbound path goes through `toPublic()`: strip
`contributor_key_hash` / `contact_email` / `editor_key_hash` etc. Pair it
with a leak-test suite (assert private fields absent on every response
shape).
**Trap**: object spread bypasses TypeScript's excess-property checks —
destructure-and-strip before spreading (measured leak, P series); _admin
endpoints go through it too_ — "only admins see it" is not a boundary.

## 8. Cache discipline (public ISR vs keyed no-store)

Public pages are ISR (durations costed, see recipe 15) and every write calls
`revalidatePath("/", "layout")`; **keyed API responses must be `private,
no-store`**.
**Trap (11-21)**: the Vercel CDN **does not vary the cache on custom request
headers** (Vary whitelist) — adding `s-maxage` to a keyed endpoint hands A's
data to keyless callers. To use the edge against crawlers, only "no identity
difference" GETs may carry s-maxage.
**12-16 supplement**: ISR is not only cost, it is disaster recovery — when
the database is blocked, ISR pages keep serving stale while `force-dynamic`
pages 500.

## 9. Server-side fetching and SSRF

Anything that fetches a URL for a user: scheme allowlist first (http/https),
then **DNS pre-resolution** — `dns.lookup` every address and refuse on any
private/loopback/link-local hit; during the fetch, never follow a redirect
to a private network.
**Trap**: blocking the string "localhost" does nothing — attackers use
`localtest.me` → 127.0.0.1 or DNS rebinding (test vector: mock a domain that
resolves to 127.0.0.1, P5).

## 10. Input sanitisation: disinfect on write, re-check on render

Field limits live in `limits.ts` (a **client-safe module** — see trap ②) and
are declared per field; URLs allow only http(s) (`javascript:` / `data:` are
rejected at write and re-checked at render on the anchor); array fields are
clamped item by item; enum categories are allowlists.
**Trap ①**: limits only in the frontend = limits nowhere. **Trap ②** (hit
twice in the reference project): a client component importing a server
module whose value exports drag the DB into the browser bundle → the whole
site 500s. Constants the client needs live in their own client-safe files
(the limits/categories pattern).

## 11. Admin credentials

Passwords are **hashed and compared constant-time** (not plaintext `===`);
login is rate-limited (10/15min, fingerprint includes UA); the session is an
HMAC-signed httpOnly cookie (7d, secure in production); logout deletes it.
**Trap**: brute-force tests pollute later tests sharing the fingerprint —
use a unique UA per test.

## 12. Transaction argument normalisation (data integrity)

libsql's `Transaction.execute` **silently drops its second `args` argument**:
the local sqlite3 driver accepts both forms, remote Hrana takes one → all
positional parameters unbound. Normalise at the withTx choke point:

```ts
execute: (stmtOrSql, args?) => typeof stmtOrSql === "string"
  ? tx.execute(args === undefined ? stmtOrSql : { sql: stmtOrSql, args })
  : tx.execute(stmtOrSql),
```

**Trap**: green tests locally cannot surface it ("works locally, 404s on
prod" — check here first; 4f33c53, 19 days of silently broken writes);
`db.batch()` is unaffected.

## 13. Secret hygiene

`.env*` fully ignored + a `!.env.example` whitelist template (placeholders
only); environments separated (Vercel dashboard vs local); **pre-publish
audit**: token-format greps (AKIA / sk- / JWT / high-entropy assignments),
git history check, README/example files scanned for real values.
**Revised 12-16**: "stored in a local plaintext file" misses the most common
channel — **pasted into chat** (plus terminal echoes and agent transcripts).
Exposure is registered in this folder's `secrets-registry.json` (name,
place, date, channel — never a value); rule R22 keeps reminding until
`rotated_at` is set; deadline 72 hours.
**Trap**: real values typed into `.env.example` (nearly committed 11-01);
commit identity carrying a real mailbox (noreply before any public push).
**Trap (12-20)**: `vercel link` silently rewrites the repository's `.env.local`
with the project's pulled environment (including `VERCEL_OIDC_TOKEN`) — back
that file up before linking.

## 14. Self-converging schema + file-lock retries (revised 12-16)

`ensureSchema`: IF NOT EXISTS statements one by one + missing-column
self-migration (PRAGMA table_info) + once per process; write-shaped DDL like
`CREATE INDEX` wrapped in retries + `PRAGMA busy_timeout` (SQLITE_BUSY when
build workers share one file database).

**The cost the old version never mentioned**: "once per process" on
serverless is **once per cold start**. The startup path may run only DDL and
PRAGMAs (1 billed row each by default). Any backfill/probe `SELECT` there
must provably hit an index:

```ts
// The backfill probe. Without a matching index it full-scans — ~10k rows,
// paid by every cold start and every route.
const pending = await db.execute("SELECT id, word FROM words WHERE concept_id IS NULL ORDER BY id");
// Fix: a partial index that turns it into an empty lookup (the query's WHERE
// must imply the index's WHERE).
`CREATE INDEX IF NOT EXISTS idx_words_concept_null ON words(concept_id) WHERE concept_id IS NULL`
```

One-shot backfills belong in a migration script run at deploy; keeping them
on the startup path requires a query-plan guard test (recipe 18).
**Trap**: the prerender workers of `next build` run ensureSchema
concurrently — creating an index for the first time deadlocks the build
without busy_timeout + retry.

## 15. ISR and the edge cache (revised 12-16)

Public data pages are always ISR (`export const revalidate = N`) and every
write calls `revalidatePath("/", "layout")`. **Cost the number before
choosing it**:

```
reads/month ≈ rows/render × locales × 86400 ÷ N × 30      should be ≤ 5% of the monthly quota
Homepage: 18,000 rows × 4 × 288/day × 30 ≈ 620M/month (25% of a 2.5B quota)
After the fix: 2,600 × 4 × 24/day × 30 ≈ 7.5M/month
```

**Trap ①**: `force-dynamic` = a database read per visit; when the corpus
doubles, each visit's price doubles (11-21 and 12-16, both in production).
**Trap ②**: pages reading `searchParams` can never be ISR — move the
parameter into the path (`/popularity/trending`), into the client
(`useSearchParams` + Suspense), or accept per-request rendering with nothing
but index lookups.
**Trap ③**: **a query hidden in an imported component counts too**. In the
12-16 outage `/index` was one line of `<IndexPage />` in the page file while
the queries lived in the component — the auditor looked at page files only
and nothing alarmed for a month (now R17).
**Trap ④**: prerender workers race ensureSchema — new indexes need
busy_timeout + retry or the build locks (see recipe 14).
**Trap ⑤ (12-20, extremely stealthy): never name a route directory
`index/`.** `app/page.tsx` ("/") and `app/index/page.tsx` ("/index")
prerender to the **same build-output file** — `.next/server/app/index.html`
(+ index.rsc, index.segments) — last writer wins and the other route
silently serves the wrong page. Local `next build` is green, it reproduces
per deployment, and cache clears/upgrades cannot fix it because the
collision *is* the output. Symptom: one route shows another route's
content. Waking it: /index went from force-dynamic (no output file, collision
asleep) to ISR. Fix: move the URL with a 308 redirect (this project:
/index → /browse). Now R23 in the auditor. **Before adding any route, think
about its output filename.**
**Trap ⑥ (12-20)**: dynamic route segments arrive **percent-encoded** — a
literal Ä in a URL travels as `%C3%84`. Normalisers must
`decodeURIComponent` before matching; caught by an e2e check with a literal
umlaut.

## 16. Composite indexes on hot paths

The design rule: **filter columns first, sort columns last** —
`(language, status, published_at DESC)` serves list pagination, counts and
recency boards at once; an `ORDER BY` that misses the index = a full sort,
billed per row. Indexes live in ensureSchema's `IF NOT EXISTS` list and take
effect on the next cold start (cost: recipe 14).
**Revised 12-16**: the old advice "give COUNT(*) a cache instead of
tanking it" was wrong — aggregates billed by *visited rows* even when
indexed; the real fix is not computing them on the request path at all
(recipe 19). An index built does not mean used: a `badge IN (…)` count that
could walk the language index (2.5k rows) had the optimizer picking the
badge index and reading 10k — confirm with `EXPLAIN QUERY PLAN` (recipe 18).

## 17. Aggregate caching + invalidation on write (revised 12-16)

An in-process `Map<key, {at, value}>` with a TTL, and the **paired rule**:
every cache has an invalidation — successful votes, publishes, unpublishes
and deletes all call the same `bustPublicCache()` (clear aggregates +
revalidatePath).
**It is not the answer to cost** (the old version said it was): on
serverless an in-process cache is an *instance-local* optimisation — one
copy per instance, wiped on cold start (the same thing recipe 2 says about
limiters). Cross-instance, cross-region caching has exactly two forms: the
ISR page cache, or a platform data cache. To make aggregates cheap: merge
them (recipe 19) or move them inside an ISR page.
**Trap ①**: tests must bypass it (NODE_ENV=test → TTL 0) or they read stale
cache. **Trap ②**: `next/cache` needs a **dynamic import + try/catch** —
vitest importing a route handler statically explodes. **Trap ③**: an
invalidation call forgotten on a write path = "approved words appear on the
homepage hours late".

## 18. The read-cost guard test (new 12-16)

Turso bills every row a query *visits*. Record every SQL statement the
public read paths issue and run `EXPLAIN QUERY PLAN` on each — a `SCAN
words` line fails the build, wherever the missing index hides. Reference:
`ai-neologism/tests/lib/read-cost.test.ts`.

```ts
const seen = [];                                   // wrap the client so every execute() is recorded
await alphabetIndex("en");                         // …then call the read paths normally
for (const { sql, args } of seen) {
  const plan = await db.execute({ sql: `EXPLAIN QUERY PLAN ${sql}`, args });
  for (const row of plan.rows) expect(String(row.detail)).not.toMatch(/^SCAN words\b/);
}
```

**Trap ①**: "no full scan" ≠ cheap. `SEARCH … USING INDEX` can still read
10k rows. The final number can only be measured on the real engine — the
remote Turso response carries `rows_read` (local libsql reports 0):

```ts
const r = await db.execute({ sql, args });   // each statement once, ~20k rows total, ignorable
console.log(r.rows_read);
```
**Trap ②**: the guard must cover the startup path (ensureSchema), page
renders, the read API, search, and the literal SQL living inside route
files and private functions (assert those by text so they cannot drift).
**Trap ③**: a seed database of a few rows cannot surface the optimizer's
real-table choices — re-verify with production numbers after launch
(recipe 21's metrics + the Turso usage page).

## 19. One scan, many numbers (new 12-16)

The homepage wanted four numbers and ran four aggregates, each walking the
partition (the `badge IN (…)` one read 10k) ≈ 18k rows per render. Merge
into one conditional-sum GROUP BY:

```sql
SELECT UPPER(SUBSTR(word, 1, 1)) AS letter, COUNT(*) AS n,
       SUM(CASE WHEN badge IN ('new','near_existing') THEN 1 ELSE 0 END) AS verified,
       SUM(CASE WHEN published_at >= datetime('now','-7 days') THEN 1 ELSE 0 END) AS weekly
FROM words WHERE status = 'published' AND language = ? GROUP BY letter
```

Same family:
- **Letter loop → one fetch, group in JS**: /index used to run 1 + 25–30
  partition scans ≈ 70k rows per render; now one.
- **Leaderboard pre-probe**: with no vote in the last seven days, the
  "trending" JOIN equals "newest first", but the query only learns that
  after walking the partition. One indexed point-query first ("any votes in
  the window?") selects the cheap path.
- **OFFSET caps**: OFFSET pagination reads `offset + limit` rows per call;
  an unbounded `page` parameter = one request walks the whole dictionary
  (cap 200).
- **Per-entity pages instead of dumps** (12-20): the 5.7 MB single-page A-Z
  index became a light navigation page plus per-letter pages that prerender
  at build time — visitors download ≤ 312 KB and the runtime reads zero rows.

**Trap**: the merged function needs an equivalence test against the
functions it replaces (same data, same result), or you save money and break
the numbers.

## 20. The quota and outage runbook (new 12-16)

One `docs/RUNBOOK.md` per repository (the auditor's R20 warns when missing).
Template:

```markdown
# Runbook
## Vendors and quotas
| Resource | Unit | Monthly quota | Reset | At 100% | Overages |
| Turso (Developer) | rows read | 2.5B | 1st of the month | BLOCKED on every read | opt-in, ~$1/B rows |
## Exposure surface (what one anonymous visit hands out)
| Route | Records per view | Cache | Cost per view |
| /browse | a whole language edition (2,500) | ISR 1h | ~2,600 rows |
## Database blocked / outage
1. Identify: queries return BLOCKED, word pages 500 → Turso usage page
2. Unblock: Turso console → Billing → enable Overages (or upgrade)
3. If a deploy failed meanwhile: Vercel → Deployments → Redeploy (builds read the DB, recipe 25)
4. Verify: word pages 200; vercel metrics 5xx at zero; usage falls the next day
5. Afterwards: find the burning route (recipe 21), fix it, add a guard test (recipe 18)
## Alerts
50% / 80% usage alerts in every vendor console, each proven to reach a human
```

**Trap ①**: calendar-month vs billing-cycle reset, auto-billing vs blocking
at 100% — different per vendor, and **not knowing is part of the incident**.
**Trap ②**: the exposure table must include **pages**. In 12-16 the data left
through the /index page while the API side stayed at zero.
**Trap ③** (12-20): polling `vercel ls` for a build's status — the table's
rows shift as deployments finish; follow the deployment **URL**, never a
line number (three polls read three different rows). **Trap ④** (12-20):
Turso's SQL-over-HTTP endpoint takes **https://**, not the `libsql://`
connection string the drivers use — handing `libsql://` to urllib/curl
fails with "unknown url type", not with an auth error.

## 21. Who is visiting my site (new 12-16)

API errors **never** appear in `vercel logs` (function logs carry page-render
errors only), so "no API traffic in the logs" proves nothing. Request counts
come from the metrics interface:

```bash
vercel metrics vercel.request.count -p <project> --scope <account> -e production \
  --since 2026-12-01T00:00:00Z --granularity 1d --limit 300 --group-by route --json
# dimensions: route / requestPath / pathType / httpStatus / clientUserAgent /
#             botName / botCategory / asnName / clientIpCountry / edgeNetworkRegion
# filter syntax: --filter 'requestPath = /api*'      (quoted)
```

Always take `--json` and sum the per-day buckets; limit × buckets has a size
cap. Three things, weekly: **who** (botCategory, asnName — cloud datacenters
= scrapers), **which routes** (summed by route), **how many 5xx**. Datacenter
share above twenty percent, or an expensive page spiking, go to recipe 22.

**Trap**: `vercel logs <url> --json --scope … --project …` shows
`requestPath` inside page-render errors — a sample of "which route is
failing", never a full access log.

## 22. The crawler policy (new 12-16)

A public site's default traffic is robots, not readers (12-16: 600k requests
in 16 days — GoogleOther, ClaudeBot, Meta and ElevenLabs about a third, plus
68% from scraping programs on Tencent/Huawei Cloud rotating desktop-Chrome
user agents). Decide first, write it down second:

| Tool | Stops | Does not stop | Price |
|---|---|---|---|
| robots Disallow per crawler | well-behaved AI crawlers | datacenter scrapers | disallowed AIs stop quoting your content |
| Vercel Firewall: botCategory / ASN | datacenter traffic, unknown bots | residential-IP scrapers | rules need maintenance; risks real visitors on clouds |
| Attack Challenge Mode (one click) | nearly all automated traffic | — | humans face a challenge too |
| Making expensive pages ISR (recipe 15) | **the cost** | content still taken | homepage numbers up to an hour late |

**Trade-off**: public content being copied is a property of being public —
unstoppable. What *is* defensible: **cost** and **the server**. Ship ISR and
the guard tests first, then decide about blocking from the usage numbers.
**A route that hands out a whole dataset** (index pages, full exports) gets
pagination, ISR, or a gate — a product decision that must be written down.
**Trap ④ (12-18): an ASN is not an identity.** A 36× invocation spike came
"from Google LLC" addresses, but Vercel's verified bot attribution showed
the real googlebot at 105 requests; the 72k-request bulk was
`botCategory=unknown` with impersonated desktop-Chrome user agents — a
scraper renting Google Cloud VMs inside the one ASN you cannot blanket-block
without losing real Google indexing. Three steps: ① botName/botCategory (an
ASN names the datacenter, not the actor); ② reverse DNS on the source IPs —
a real Google crawler always carries a `*.googlebot.com` PTR, its absence is
an outright no (the official method); ③ single-IP concentration (98.5% of
that traffic was one address). Remedy: `firewall ip-blocks block <ip>` on
the specific addresses (reversible), **never an ASN-wide rule**; the cost
stays safe because of recipe 15 — with ISR, it chews the cache, not the
database.

The firewall itself is CLI-manageable and goes live without a deploy: custom
rules are staged as a draft (`vercel firewall rules add <name> --action deny
--condition '{"type":"geo_as_number","op":"eq","value":<asn>}'`), reviewed with
`vercel firewall diff`, published with `vercel firewall publish -y`; the
managed AI-crawler rule switches with `vercel firewall rules update ai-bots
--action deny`; single addresses with `vercel firewall ip-blocks block <ip>`.
`status` / `rules list` / `traffic` / `bot-management` are read-only.

## 23. Platform environment check (new 12-16)

`process.env.X` in code is an *expectation*; auditor rule R18 lists them and
`platform_env_check.py` compares the names with what the platform actually
defines (names only — values are never requested or printed):

```bash
python platform_env_check.py ../ai-neologism --project ai-neologism
```

The 12-16 run found `TRUST_PROXY` (unset → one shared limiter bucket) and
`CRON_SECRET` (unset → the nightly coining job answered 401 for 15 nights).
**Trap ①**: switches compared with literals (`TRUST_PROXY === "true"`) fail
**silently** when unset — either set them on the platform or make the code
fail loudly at boot. **Trap ③**: setting an environment variable in the
platform dashboard does **not** redeploy — the running deployment keeps the
old values until `vercel redeploy <production-url>` or any new deployment
(measured 12-16: two redeploys to light the guest system).
**Trap ②**: nightly jobs need a **dead man's switch** —
a `cron_runs(job, status, ran_at)` table, an alarm when the last success is
older than 25 hours; plus `/api/health` returning "is each required variable
set" (names and booleans, no values), database reachability and the last job
time for an external probe.

## 24. A visible limiter failure + the secrets registry (new 12-16)

A fail-closed limiter whose storage died should say **"I am down"**, not
"you are over the limit":

```ts
export async function rateLimit(identity: string, max: number, windowMs: number) {
  try { /* … */ return { allowed: count <= max, down: false }; }
  catch (error) {
    console.error("limiter_down", { identity: identity.slice(0, 12) });   // into the error sink
    return { allowed: false, down: true };                                  // the caller answers 503 + Retry-After
  }
}
```

The test injects a storage failure and asserts the 503 and the log line.
On the secrets side: any credential that has been through chat, a terminal
echo or an agent transcript is immediately registered in
`secrets-registry.json` (`{"name","where","how","exposed_at","rotated_at"}`,
never a value); auditor rule R22 reminds on every commit until `rotated_at`
is set. New values go only into the platform console and a local ignored
file.

## 25. Building without the database + degradation pages (new 12-16)

`next build` prerenders ISR pages and reads the database — with the database
blocked, **the fix itself cannot deploy**. Two bottom lines:

1. CI runs `next build` against an empty local SQLite and must pass
   (data-dependent prerender either tolerates the absence or becomes
   on-demand ISR: `generateStaticParams() { return []; }`, first visitor
   renders it).
2. Page behaviour on database failure is designed: ISR keeps serving stale;
   dynamic pages serve a static degradation page ("try again soon") instead
   of a 500. The test makes the database throw and asserts public pages are
   not 500.

**Trap**: database-side outages and "deploying exactly the database fix"
happen together — the runbook must include "redeploy after unblocking"
(recipe 20).
**Trap ⑥ (12-20, Windows)**: `vercel deploy --prebuilt` fails on `[locale]`
bracket directories (the CLI glob-treats them) — do not retry it; fix the
build instead. And when a git-push deploy fails with an adapter
`ENOENT …/.segment.rsc` while `vercel build --prod` succeeds locally, that
is a stale project build cache — a dependency bump (or a Redeploy with the
build cache disabled) retires it.
The clean CLI hammer: `vercel deploy --prod --force` builds from scratch
(force discards the build cache; `--with-cache` retains it) — that is what
retired the poisoned cache on 12-20.

## 26. Share rows: plain links, one source, injected on the way in (new 12-20)

A share button invites the world in — keep the door a plain link. Reference
implementations: `ai-neologism/src/lib/share.ts` (React) and
`neologos-ludens/scripts/share_row.py` (static HTML, injected by the sync
scripts).

1. **Links, never widgets.** Every target is an `<a>` to the platform's own
   compose page (`x.com/intent/tweet?text=…&url=…`, `sharer/sharer.php?u=…`,
   `wa.me/?text=…`, `bsky.app/intent/compose`, `threads.com/intent/post`,
   `share-offsite?url=…`, `t.me/share/url`, `reddit.com/submit`, `mailto:`).
   No third-party script loads, nothing leaves before the click, the CSP does
   not grow a foreign origin. Every parameter value is URL-encoded — a
   definition carrying `&` or `#` must stay inside its own parameter.
2. **Text-first vs card-first.** X/WhatsApp/Bluesky/Threads/Telegram/Reddit/
   Email carry `"word" — definition` in the message; Facebook and LinkedIn
   take the URL alone and draw the card from the Open Graph tags — so OG
   completeness (title, description, `og:image` 1200×630) decides how every
   share looks. Audit those tags before shipping the row, not after.
3. **One source of markup.** The row is generated from one module and injected
   where the page cannot carry it: site-owned pages embed it; lab-built pages
   get it from their sync script on the way in, **idempotently** (a copy that
   already has the row passes through unchanged) — so a lab rebuild plus the
   next sync brings the row back. Regenerate, never hand-edit all pages.
4. **Own script only, and only where it earns its place.** The copy button and
   the phone's share sheet need JS — the site's own, never a platform SDK.
   Coarse pointer + Web Share API → the sheet replaces the per-platform links
   (every installed app is one tap away there); without JavaScript the plain
   links simply stay. Phones that gain their first script this way break every
   "no script in this page" assertion — update those tests in the same change.
5. **Print pages hide the row** (`@media print { display: none }`) — a page
   that exists to be printed must not print a share bar. And a `display: flex`
   class **defeats the `hidden` attribute**: restate `[hidden] { display: none }`
   or the "could not copy" fallback shows on success too (12-20, caught by a
   screenshot).

**Traps**: platforms quietly change their compose URLs and deprecate params
(Facebook's `quote=` is dead; Threads' intent is undocumented — treat it as
expendable and last); a logged-out Facebook sharer serves a login page and
bot-blocks scripted fetches with 400 — test share URLs in a real browser, not
with curl; preview-crawler fetches are a cost channel (ai-neologism's card
images re-rendered per fetch — ISR-cache them, and on param routes
`revalidate` alone is not enough without `generateStaticParams`, recipe 15's
family); tests that rebuild a lab copy must strip exactly the injected
newline — lab files keep `\r\n` while injected content is `\n` (12-20, two
round-trips to get right).

## 27. The edge rate limit: refuse floods at the door (new 12-20)

A database-backed limiter counts **inside** the app: every flood request
costs a function invocation and two counter writes **before** it is refused
— the attacker spends nothing while your quotas burn (the 12-16 outage
shape). Vercel's Firewall can rate-limit at the edge, where the request
dies before it reaches any code or database. Reference: `ai-neologism`
(rule `api-rate-limit-floor`, 300/60s on /api/) and `neologos-ludens`
(the same rule at 100/60s + managed AI Bots deny).

1. **Layering.** The edge rule is a **flood floor, not the policy**: size it
   above every app-layer quota (the app's fine per-guest/per-route limits
   stay authoritative) but below any sustained attack; humans behind one
   shared egress IP (school, office NAT) share the budget, so leave
   headroom.
2. **CLI flow** (no redeploy, live in seconds, reversible): `vercel firewall
   rules update <name> --action rate_limit --rate-limit-requests 100
   --rate-limit-window 60 --rate-limit-keys ip` → staged draft → `vercel
   firewall diff` → `vercel firewall publish -y` (`firewall discard` undoes
   the draft).
3. **Write the rule's provenance into its own `--description`** — which
   review finding, which date. Platform-side rules are invisible to git;
   without a description their reason lives nowhere, and a repo README
   without a dated line gets "corrected" by the next reader (12-20: the
   README claimed the gate was off while it had been live for hours → R24).
4. **robots.txt is a request, the firewall is enforcement.** The managed
   `ai-bots` rule switches with `vercel firewall rules update ai-bots
   --action deny` — turn it on when the site's own terms already tell the
   AI training crawlers to keep out.

**Trap ①**: `vercel firewall rules update` with only the rate-limit flags
answers "No changes detected" and stages nothing — pass `--action
rate_limit` explicitly (12-20, two wasted rounds). **Trap ②**: a polling
loop over `vercel ls` must follow the deployment URL — the table's rows
shift as builds finish, and a line-number poll reads a stale row.
