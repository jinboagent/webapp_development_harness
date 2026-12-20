#!/usr/bin/env python3
"""webdev-harness auditor — static scan for web repositories (Next.js/TypeScript first).

Rules R1-R24 are defined in CHECKLIST.md (same folder): security (R1-R10),
transport/content protection (R6-R8, R11), data integrity and build output
(R23), cost and caching (R15-R17), operations (R18-R24), verification. Heuristic, stdlib-only: this
scans TEXT, it never imports or executes target code, so hostile repo content
cannot run. It knows nothing about the live platform: a clean run means the
known lazy mistakes are absent, not that the site is safe or cheap.

Usage:
  python audit.py [target_repo] [--json]
  python selftest.py        (same folder: every rule against a fixture repo)
Exit codes: 0 = clean/info only, 1 = warnings, 2 = critical findings.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

SKIP_DIRS = {"node_modules", ".next", ".git", "data", "dist", "build", ".vercel",
             "coverage", "out", ".pnp", "wordstoreview", "local"}
CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
DOC_EXTS = {".md", ".mdx", ".txt"}
SRC_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs")
MAX_FILE_BYTES = 1_500_000
# Environment names owned by the framework, the test tooling or the host: not something to set by hand.
PLATFORM_OWNED_ENV = ("NODE_", "NEXT_", "TEST_", "VERCEL_", "CI")

# ---------------------------------------------------------------- findings --
FINDINGS = []
_TEXT_CACHE = {}


def add(rule, severity, file, line, message):
    FINDINGS.append({"rule": rule, "severity": severity, "file": file, "line": line, "message": message})


def rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def read(file: Path) -> str:
    if file not in _TEXT_CACHE:
        try:
            _TEXT_CACHE[file] = file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            _TEXT_CACHE[file] = ""
    return _TEXT_CACHE[file]


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in CODE_EXTS | DOC_EXTS or name in ("next.config.ts", "next.config.mjs", "next.config.js"):
                if p.stat().st_size <= MAX_FILE_BYTES:
                    yield p


def git_files(root: Path, *flags):
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", *flags],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=True).stdout
        return {line.strip() for line in out.splitlines() if line.strip()}
    except Exception:
        return None


def load(root: Path, relpath: str) -> str:
    try:
        return (root / relpath).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


PLACEHOLDER_RE = re.compile(
    r"change.?me|placeholder|example|sample|your[_-]|xxx+|todo|fixme|replace|insert[_-]|"
    r"dream|test|seed|demo|fake|dummy|lorem|abcdef|000000|<[^>]*>", re.I)
SECRET_PATTERNS = [
    ("R2", re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    ("R2", re.compile(r"sk-[A-Za-z0-9]{20,}"), "API key literal (sk-…)"),
    ("R2", re.compile(r"eyJhbGciOi"), "JWT literal"),
    ("R2", re.compile(
        r"(api[_-]?key|secret|token|password|passwd|auth[_-]?token)"
        r"""["']?\s*[:=]\s*["']([A-Za-z0-9+/_\-]{16,})["']""", re.I), "high-entropy credential assignment"),
]
SQL_VERB_RE = re.compile(r"\b(select|insert\s+into|update|delete\s+from)\b", re.I)
SQL_INTERP_REQUEST_RE = re.compile(r"\b(req|request|body|params|searchParams|query|headers|userInput)\b")
PRIVATE_FIELD_RE = re.compile(r"contributor_key_hash|contact_email|editor_key_hash|voter_hash|password_hash|private_key")
GET_GATE_RE = re.compile(r"readGate|rateLimit|isAdmin|requireReviewer|CRON_SECRET|resolveKeyHash|validReadKey")
# A handler is any exported HTTP verb, whichever way it is written.
HANDLER_RE = re.compile(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=")
# A statement that executes when the surrounding code runs (the optional `<…>` is a TypeScript generic).
CALL_DB_RE = re.compile(r"\b(qAll|qGet|qRun|withTx)\b\s*(?:<[^<>]{0,200}>)?\s*\(|\bdrizzle\(|\bprisma\.|\.\s*execute\s*\(")
# A binding that is used: called, or rendered as a JSX tag.
def used(name: str, text: str) -> bool:
    return re.search(r"<\s*" + re.escape(name) + r"\b|\b" + re.escape(name) + r"\s*\(", text) is not None
DYNAMIC_API_RE = re.compile(r"cookies\(\s*\)|searchParams|headers\(\s*\)|draftMode\(\s*\)|connection\(\s*\)|unstable_noStore|noStore\(")
IMPORT_STMT_RE = re.compile(r"""import\s+(type\s+)?([^;]*?)\s*from\s*["']([^"']+)["']""", re.S)
COOKIE_SET_RE = re.compile(r"cookies\(\)\s*\)?\s*\.set\(|\.cookies\.set\(")
BOOTSTRAP_RE = re.compile(r"function\s+(ensureSchema|initSchema|createSchema|ensureTables|migrate|runMigrations)\s*\(")
BOOTSTRAP_SELECT_RE = re.compile(r"\bSELECT\b[^;]*?\bFROM\s+(\w+)")
ENV_RE = re.compile(r"(?:process\.env\.|import\.meta\.env\.|os\.environ\.get\(\s*[\"']|os\.getenv\(\s*[\"'])([A-Z][A-Z0-9_]{2,})")
LITERAL_AFTER_RE = re.compile(r"^\s*(?:===?|!==?)\s*[\"'`]")
LITERAL_BEFORE_RE = re.compile(r"(?:===?|!==?)\s*$")
AI_CRAWLER_RE = re.compile(
    r"GPTBot|ClaudeBot|Claude-Web|CCBot|meta-externalagent|Bytespider|Amazonbot|PerplexityBot|"
    r"Google-Extended|Applebot(?:-Extended)?|cohere-ai|Diffbot|omgili|crawler policy|bot policy|爬虫", re.I)
POLICY_HEADING_RE = re.compile(r"^#{1,6}\s+.*(crawler|bot policy|爬虫)", re.I | re.M)
QUOTA_RE = re.compile(r"\bBLOCKED\b|rows?\s*read|quota|额度|限额", re.I)
RECOVERY_RE = re.compile(r"overage|超额|upgrade|升级|redeploy|重新部署|runbook|手册|recovery|恢复", re.I)
ADMIN_GATE_RE = re.compile(r"isAdmin|ADMIN_REQUIRED")
KEYED_RE = re.compile(r"readGate|KEY_REQUIRED|validReadKey")
EDGE_CACHE_RE = re.compile(r"s-maxage|stale-while-revalidate|[\"']public[ ,]")
PASSWORD_CMP_RE = re.compile(r"\b(password|passwd|secret)\b\s*={2,3}\s*[A-Za-z_]\w*", re.I)
RATE_LIMIT_FILE_RE = re.compile(r"ratelimit|rate_limit|limiter", re.I)
# a document that mentions the platform-side outer gate (R24)
EDGE_GATE_RE = re.compile(r"\bwaf\b|firewall|防火墙|edge rate|边缘限", re.I)
# R24: a platform note only counts as written down when it carries a date — an undated
# "not yet enabled" line is exactly how a live rule gets "corrected" away
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
# `catch {` (no binding) is legal JavaScript; both spellings are checked.
FAIL_OPEN_RE = re.compile(r"catch\s*(?:\([^)]*\))?\s*\{[^}]*return\s+true")
PREF_COOKIE_RE = re.compile(r"locale|theme|consent|prefs", re.I)


def is_test(path_posix: str) -> bool:
    parts = path_posix.lower().split("/")
    return "tests" in parts or "test" in Path(path_posix).stem or "__tests__" in parts


def is_route(path_posix: str) -> bool:
    return "/api/" in path_posix and path_posix.endswith("route.ts")


def is_page(path_posix: str) -> bool:
    return re.search(r"(^|/)page\.(tsx|ts|jsx|js)$", path_posix) is not None and "app/" in path_posix


def on_demand_only(text: str) -> bool:
    """`generateStaticParams() { return []; }`: nothing of this route is rendered at build time."""
    return re.search(r"generateStaticParams\s*\(\s*\)\s*\{\s*return\s*\[\s*\]", text) is not None


# ----------------------------------------------- what a page's render reads --
def resolve_import(spec: str, from_file: Path, root: Path):
    """The local file an import specifier points at, or None (packages, next/*)."""
    if spec.startswith("@/"):
        base = root / "src" / spec[2:]
    elif spec.startswith("."):
        base = from_file.parent / spec
    else:
        return None
    for cand in (base, *(base.with_suffix(ext) for ext in SRC_EXTS), *(base / ("index" + ext) for ext in SRC_EXTS)):
        if cand.is_file():
            return cand
    return None


def import_bindings(clause: str):
    """(default binding, named bindings) of an import clause — local names after `as`; `import type` gives nothing."""
    default, named = None, []
    braced = re.search(r"\{([^}]*)\}", clause)
    if braced:
        for item in braced.group(1).split(","):
            item = item.strip()
            if item and not item.startswith("type "):
                named.append(item.split(" as ")[-1].strip())
        clause = (clause[:braced.start()] + clause[braced.end():]).strip()
    if clause:
        default = clause.replace("*", "").split(" as ")[-1].strip() or None
    return default, [name for name in named if name]


def local_imports(file: Path, root: Path):
    """[(target, default binding, named bindings, type-only)] for the local modules a file imports."""
    out = []
    for m in IMPORT_STMT_RE.finditer(read(file)):
        target = resolve_import(m.group(3), file, root)
        if target:
            default, named = import_bindings(m.group(2))
            out.append((target, default, named, bool(m.group(1))))
    return out


def definition_body(text: str, name: str):
    """The source of one exported function/const, up to the next top-level export."""
    if not name:
        return ""
    m = re.search(r"(?:^|\n)export\s+(?:default\s+)?(?:async\s+)?function\s+" + re.escape(name) + r"\b"
                  r"|(?:^|\n)export\s+(?:default\s+)?const\s+" + re.escape(name) + r"\b", text)
    if not m:
        return ""
    rest = text[m.start():]
    nxt = re.search(r"\nexport\s", rest[10:])
    return rest[:nxt.start() + 10] if nxt else rest


_DATA_CACHE = {}


def chain_matches(file: Path, name: str, root: Path, pattern: re.Pattern, depth: int = 3) -> bool:
    """Does the export `name` of `file`, or anything it calls, match `pattern` when it runs?"""
    key = (file, name, depth, pattern.pattern)
    if key in _DATA_CACHE:
        return _DATA_CACHE[key]
    text = read(file)
    if name == "default":
        m = re.search(r"(?:^|\n)export\s+default\s+(?:async\s+)?function\s+(\w+)|(?:^|\n)export\s+default\s+(\w+)\s*$", text, re.M)
        name = next((g for g in (m.groups() if m else ()) if g), "")
    body = definition_body(text, name)
    result = bool(pattern.search(body))
    if not result and depth > 0:
        for target, default, named, type_only in local_imports(file, root):
            if type_only:
                continue
            for binding, export in ([(default, "default")] if default else []) + [(n, n) for n in named]:
                if binding and used(binding, body) and chain_matches(target, export, root, pattern, depth - 1):
                    result = True
                    break
            if result:
                break
    _DATA_CACHE[key] = result
    return result


def page_render(page: Path, root: Path):
    """(reads the database, reads request-time input, how it reads the database) for what a page renders."""
    text = read(page)
    db = bool(CALL_DB_RE.search(text))
    request_input = bool(DYNAMIC_API_RE.search(text))
    how = "directly" if db else None
    for target, default, named, type_only in local_imports(page, root):
        if type_only:
            continue
        for binding, export in ([(default, "default")] if default else []) + [(n, n) for n in named]:
            if not binding or not used(binding, text):
                continue
            request_input = request_input or chain_matches(target, export, root, DYNAMIC_API_RE)
            if not db and chain_matches(target, export, root, CALL_DB_RE):
                db, how = True, f"through {export}() in {rel(target, root)}"
    return db, request_input, how


# ------------------------------------------------------------------- rules --
def rule_r1_env_tracked(root, tracked):
    if tracked is None:
        return
    for name in sorted(tracked):
        base = name.rsplit("/", 1)[-1]
        if base.startswith(".env") and not base.endswith(".example"):
            add("R1", "CRITICAL", name, 1, "an .env file is tracked in git — untrack it and rotate every value inside")


def rule_r2_secrets(root, scanned):
    if scanned is None:
        return
    for name in sorted(scanned):
        if is_test(name) or name.endswith(".example"):
            continue
        text = load(root, name)
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule, pat, label in SECRET_PATTERNS:
                m = pat.search(line)
                if not m:
                    continue
                value = m.group(2) if m.lastindex and m.lastindex >= 2 else m.group(0)
                if PLACEHOLDER_RE.search(value):
                    continue
                if len(set(value.lower())) <= 6:
                    continue
                add(rule, "CRITICAL", name, lineno, f"{label} — rotate and remove")


def scan_code_rules(root, scanned):
    has_robots = False
    robots_ok = False
    limiter_in_app = False  # R24: the app counts rate limits itself
    edge_gate_doc = False   # R24: some document pins the platform-side gate down with a date
    next_config_seen = False
    next_config_text = ""
    user_url_inputs = False
    env_names = {}          # NAME -> True when compared with a literal
    prerendered = []        # routes rendered at build time from the database
    bootstrap_queries = {}  # file -> [(lineno, statement)]
    guard_tests = []        # test files that run EXPLAIN QUERY PLAN
    bootstrap_names = set() # the bootstrap functions this repo defines
    policy_seen = False

    for path in iter_files(root):
        posix = rel(path, root)
        if scanned is not None and posix not in scanned:
            continue  # only what the repo ships (tracked) or is about to ship (untracked, not ignored)
        text = read(path)
        lines = text.splitlines()
        route = is_route(posix)
        test = is_test(posix)

        # R3 — SQL interpolation. CRITICAL only when the interpolated expression
        # is request-derived; trusted-constant fragments (pre-built filters,
        # column lists) are INFO for manual confirmation. Values must ALWAYS
        # stay ?-parameterized either way.
        if not test:
            for lineno, line in enumerate(lines, 1):
                dollar = line.find("${")
                if dollar == -1:
                    continue
                verb = SQL_VERB_RE.search(line, 0, dollar)
                if not verb:
                    continue
                for m in re.finditer(r"\$\{([^}]*)\}", line):
                    expr = m.group(1)
                    if SQL_INTERP_REQUEST_RE.search(expr):
                        add("R3", "CRITICAL", posix, lineno,
                            f"request-derived value interpolated into SQL: ${{{expr[:40]}}} — use ? placeholders")
                    else:
                        add("R3", "INFO", posix, lineno,
                            f"SQL built with ${{{expr[:40]}}} — confirm the fragment is a trusted constant and values stay parameterized")

        if route:
            # R4 — private fields referenced in a route: flag for manual review,
            # EXCEPT admin-gated routes (intentional visibility, e2e-covered)
            if PRIVATE_FIELD_RE.search(text) and "toPublic" not in text and not ADMIN_GATE_RE.search(text) and not test:
                add("R4", "INFO", posix, 1,
                    "private columns referenced without a toPublic boundary — confirm the response shape strips them (leak tests are the real gate)")
            # R5 — open GET route (any handler spelling)
            handlers = {group for pair in HANDLER_RE.findall(text) for group in pair if group}
            if "GET" in handlers and not GET_GATE_RE.search(text):
                if "api/key/" not in posix.lower():  # open-by-design allowlist
                    add("R5", "WARN", posix, 1,
                        "GET endpoint with no gate/rate-limit marker — intentional? add to the allowlist or gate it")
            # R6 — keyed data with public edge caching
            if KEYED_RE.search(text) and EDGE_CACHE_RE.search(text):
                add("R6", "CRITICAL", posix, 1,
                    "keyed endpoint with public edge-cache header — the CDN will hand keyed data to keyless callers")

        # R8 — cookie set without secure (preference cookies are exempt)
        for lineno, line in enumerate(lines, 1):
            if COOKIE_SET_RE.search(line):
                window = "\n".join(lines[lineno - 1:lineno + 8])
                if "secure" not in window.lower():
                    name_m = re.search(r"\.set\(\s*([A-Za-z_][\w.]*)", line)
                    if name_m and PREF_COOKIE_RE.search(name_m.group(1)):
                        add("R8", "INFO", posix, lineno,
                            "preference cookie without secure — acceptable for non-credential values")
                    else:
                        add("R8", "WARN", posix, lineno, "cookie set without a secure attribute")

        # R9 — plaintext credential comparison (non-test code)
        if not test:
            for lineno, line in enumerate(lines, 1):
                if PASSWORD_CMP_RE.search(line):
                    add("R9", "CRITICAL", posix, lineno, "credential compared in plaintext — compare hashes")

        # R10 — dynamic code execution
        for lineno, line in enumerate(lines, 1):
            if re.search(r"\beval\(|new Function\(", line):
                add("R10", "CRITICAL", posix, lineno, "dynamic code execution (eval / new Function)")
            elif "dangerouslySetInnerHTML" in line:
                if "JSON.stringify" in line:
                    add("R10", "INFO", posix, lineno,
                        "dangerouslySetInnerHTML with JSON.stringify (JSON-LD pattern) — safe while the data is self-produced")
                else:
                    add("R10", "WARN", posix, lineno, "dangerouslySetInnerHTML — verify the content is sanitized")

        # R13 — fail-open rate limiter
        if RATE_LIMIT_FILE_RE.search(path.name) and FAIL_OPEN_RE.search(text):
            add("R13", "CRITICAL", posix, 1, "rate limiter fails OPEN (catch returns true) — a limiter that fails open is not a limiter")

        # R15 / R17 / R21 — what a page costs per request, or per build
        if is_page(posix) and not test:
            data_path, request_time_input = page_render(path, root)[2], page_render(path, root)[1]
            reads_db = data_path is not None
            if "force-dynamic" in text:
                if reads_db and not request_time_input:
                    add("R15" if data_path == "directly" else "R17", "WARN", posix, 1,
                        f"force-dynamic page reads the database {data_path} and uses no request-time input — make it ISR "
                        "(export const revalidate) and bust it with revalidatePath on every write")
                elif reads_db:
                    add("R17", "INFO", posix, 1,
                        f"dynamic page (reads cookies / searchParams / headers) reads the database {data_path} on every request — "
                        "it cannot be ISR, so every query must stay an index lookup (query-plan guard test)")
            elif reads_db and not request_time_input and not on_demand_only(text):
                prerendered.append(posix)
        if posix.endswith("sitemap.ts") and "force-dynamic" not in text and CALL_DB_RE.search(text):
            prerendered.append(posix)

        # R16 — a data query inside the schema bootstrap (runs on every server start)
        boot = BOOTSTRAP_RE.search(text)
        if boot and not test:
            bootstrap_names.update(BOOTSTRAP_RE.findall(text))
            rest = text[boot.start():]
            nxt = re.search(r"\nexport\s", rest[10:])
            body = rest[:nxt.start() + 10] if nxt else rest
            offset = text[:boot.start()].count("\n")
            for m in BOOTSTRAP_SELECT_RE.finditer(body):
                if m.group(1).lower() in ("sqlite_master", "sqlite_schema", "information_schema"):
                    continue
                lineno = offset + body[:m.start()].count("\n") + 1
                bootstrap_queries.setdefault(posix, []).append((lineno, re.sub(r"\s+", " ", m.group(0))[:90]))
        if test and "EXPLAIN QUERY PLAN" in text:
            guard_tests.append(posix)

        # R18 — every environment name the code needs (it cannot see the platform)
        if not test:
            for m in ENV_RE.finditer(text):
                name = m.group(1)
                if name.startswith(PLATFORM_OWNED_ENV) or name == "VERCEL":
                    continue
                after = text[m.end():m.end() + 20]
                before = text[max(0, m.start() - 25):m.start()]
                literal = bool(LITERAL_AFTER_RE.match(after) or LITERAL_BEFORE_RE.search(before))
                env_names[name] = env_names.get(name, False) or literal

        # context collectors for R7 / R11 / R12 / R19 / R20
        if path.name.startswith("next.config"):
            next_config_seen = True
            next_config_text = text
        if path.name in ("robots.ts", "robots.txt", "robots.js"):
            has_robots = True
            if "/api" in text and "disallow" in text.lower():
                robots_ok = True
            if AI_CRAWLER_RE.search(text):
                policy_seen = True
        if path.suffix.lower() in DOC_EXTS and POLICY_HEADING_RE.search(text):
            policy_seen = True
        if path.suffix.lower() in CODE_EXTS and RATE_LIMIT_FILE_RE.search(text):
            limiter_in_app = True
        if re.search(r"\burl\b", text) and ("input" in text or "body" in text or "form" in text):
            user_url_inputs = True

    # R7 — security headers bundle
    if next_config_seen:
        if "Content-Security-Policy" not in next_config_text:
            add("R7", "WARN", "next.config", 1, "no Content-Security-Policy in next.config")
        if "Strict-Transport-Security" not in next_config_text:
            add("R7", "WARN", "next.config", 1, "no Strict-Transport-Security header in next.config")
    # R11 — robots.txt gates /api
    if not has_robots:
        add("R11", "WARN", "robots", 1, "no robots.ts/robots.txt found — crawlers have no instructions")
    elif not robots_ok:
        add("R11", "WARN", "robots", 1, "robots.txt does not disallow /api — bulk endpoints are advertised to crawlers")
    # R12 — URL scheme allowlist
    lib_dir = root / "src" / "lib"
    scheme_guard = False
    if lib_dir.exists():
        for p in lib_dir.glob("*.ts"):
            if "javascript:" in p.read_text(encoding="utf-8", errors="ignore"):
                scheme_guard = True
                break
    if user_url_inputs and not scheme_guard:
        add("R12", "INFO", "src", 1, "project accepts user URLs but no javascript:/scheme guard was found — see RECIPES #10")

    # R16 — judged once the whole repo has been read. A guard only counts when it
    # runs EXPLAIN QUERY PLAN *and* exercises the bootstrap function itself.
    guarding = next((name for name in guard_tests if any(b + "(" in load(root, name) for b in bootstrap_names)), None)
    for posix, queries in bootstrap_queries.items():
        lineno, stmt = queries[0]
        more = f" (+{len(queries) - 1} more)" if len(queries) > 1 else ""
        if guarding:
            add("R16", "INFO", posix, lineno,
                f"schema bootstrap runs a data query on every server start ({stmt}{more}) — covered by the query-plan guard in {guarding}")
        else:
            add("R16", "WARN", posix, lineno,
                f"schema bootstrap runs a data query on every server start ({stmt}{more}) and no test runs EXPLAIN QUERY PLAN — "
                "a missing index here bills on every cold start")

    # R18 — one line: what the platform must provide
    if env_names:
        parts = [f"{n}*" for n in sorted(n for n, lit in env_names.items() if lit)] + sorted(n for n, lit in env_names.items() if not lit)
        add("R18", "INFO", "src", 1,
            "environment the code expects — confirm each name on the platform: " + ", ".join(parts)
            + "  (* compared with a literal: when unset that check is off or that job is rejected; list the platform's names, never its values)")

    # R19 — a written crawler policy
    if not policy_seen:
        add("R19", "INFO", "robots", 1,
            "no written crawler policy — decide which AI crawlers may read the site, state it in robots and (if needed) firewall rules; "
            "crawlers are most of a public site's traffic")
    # R20 — quota and outage runbook: a document that has a section ABOUT it, not a passing mention
    runbook = None
    section_re = re.compile(r"^#{1,6}\s+.*(runbook|手册|recovery|恢复|quota|额度|outage|故障|应急|封)", re.I | re.M)
    if scanned is not None:
        for name in sorted(scanned):
            if Path(name).suffix.lower() in DOC_EXTS:
                text = load(root, name)
                if QUOTA_RE.search(text) and RECOVERY_RE.search(text) and section_re.search(text):
                    runbook = name
                    break
    if not runbook:
        add("R20", "WARN", "docs", 1,
            "no quota/outage runbook — write down each paid resource's limit, what happens at 100% (block or bill), when it resets and the exact recovery steps")
    # R21 — the build needs the database
    if prerendered:
        shown = ", ".join(prerendered[:4]) + ("…" if len(prerendered) > 4 else "")
        add("R21", "INFO", prerendered[0], 1,
            f"{len(prerendered)} routes are rendered at build time from the database ({shown}) — a database outage also blocks every deploy; "
            "the runbook must say how to redeploy")
    # R24 — the in-app limiter's outer gate must be written down where the repo can see it,
    # with a date: an undated platform note ("后台可开，还没开") is how a live rule gets "corrected" away.
    if limiter_in_app and scanned is not None:
        for name in sorted(scanned):
            if Path(name).suffix.lower() not in DOC_EXTS:
                continue
            text = load(root, name)
            for m in EDGE_GATE_RE.finditer(text):
                if DATE_RE.search(text[max(0, m.start() - 200):m.end() + 200]):
                    edge_gate_doc = True
                    break
            if edge_gate_doc:
                break
    if limiter_in_app and not edge_gate_doc:
        add("R24", "WARN", "src", 1,
            "rate limits are counted inside the app but no document pins the edge gate down with a date "
            "(Vercel Firewall rate limit) — floods pay an invocation + database writes before the refusal, and an "
            "undated platform rule gets 'corrected' by the next reader; add the rule and a dated README line (recipe 27)")


def rule_r14_git_identity(root):
    try:
        email = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%ae"],
                               capture_output=True, text=True, timeout=15, check=True).stdout.strip()
        if email and "noreply" not in email and "@" in email:
            # The address itself is deliberately not printed.
            add("R14", "INFO", "git", 1, "commit identity is a real mailbox — switch to a noreply address before any public push")
    except Exception:
        pass



def rule_r23_route_collision(root):
    """`app/page.tsx` ("/") and `app/index/page.tsx` ("/index") both prerender
    to the same build-output file - `.next/server/app/index.html` (+ index.rsc
    and index.segments) - and the last writer wins: one route silently serves
    the other's page (2026-12-20: "/" served a whole 5.7 MB dictionary page
    for four days). The collision survives cache clears, redeployes and
    framework upgrades because it is the build output itself. A route
    directory named `index/` beside a root page is never safe.
    """
    for base in ("src/app", "app"):
        app_dir = root / base
        has_root = (app_dir / "page.tsx").is_file() or (app_dir / "page.jsx").is_file()
        has_index = (app_dir / "index" / "page.tsx").is_file() or (app_dir / "index" / "page.jsx").is_file()
        if has_root and has_index:
            add("R23", "CRITICAL", f"{base}/index/page.tsx", 1,
                "this route and the root page both prerender to app/index.html - the build outputs collide and one route serves the other's page; "
                "rename the route (e.g. /index -> /browse) with a 308 redirect")


def rule_r22_secrets_registry(path):
    """Secrets known to have been exposed must be rotated within days.

    The registry is a JSON list of {name, where, how, exposed_at, rotated_at} next
    to this script — names and dates only, never a value. An entry without
    exposed_at was never exposed; one with rotated_at is settled.
    """
    if path is None or not Path(path).is_file():
        return
    try:
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        add("R22", "WARN", "secrets-registry", 1, "the secrets registry is not readable JSON — fix it (names and dates only, never values)")
        return
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or entry.get("rotated_at"):
            continue
        try:
            exposed = date.fromisoformat(str(entry.get("exposed_at", ""))[:10])
        except ValueError:
            continue
        age = (date.today() - exposed).days
        if age > 2:
            add("R22", "WARN", "secrets-registry", 1,
                f"{entry.get('name', 'a secret')} was exposed {age} days ago ({entry.get('how', 'how unknown')}) and is not marked rotated — "
                f"rotate it where it lives ({entry.get('where', 'see the registry')}), then set rotated_at. "
                "Put the new value only in the platform and the local ignored file — never into chat")


# ------------------------------------------------------------------- main --
def main():
    ap = argparse.ArgumentParser(description="webdev-harness static auditor (rules: CHECKLIST.md)")
    ap.add_argument("target", nargs="?", default=".", help="repo root to audit")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--secrets-registry", default=str(Path(__file__).resolve().parent / "secrets-registry.json"),
                    help="JSON registry of exposed secrets (default: next to this script)")
    ap.add_argument("--no-secrets-registry", action="store_true", help="skip R22")
    args = ap.parse_args()

    root = Path(args.target).resolve()
    if not root.exists():
        print(f"target not found: {root}", file=sys.stderr)
        return 2

    tracked = git_files(root, "--cached")
    untracked = git_files(root, "--others", "--exclude-standard")
    scanned = tracked | untracked if tracked is not None and untracked is not None else None
    rule_r1_env_tracked(root, tracked)
    rule_r2_secrets(root, scanned)
    scan_code_rules(root, scanned)
    rule_r14_git_identity(root)
    rule_r23_route_collision(root)
    if not args.no_secrets_registry:
        rule_r22_secrets_registry(args.secrets_registry)

    order = {"CRITICAL": 0, "WARN": 1, "INFO": 2}
    FINDINGS.sort(key=lambda f: (order[f["severity"]], f["file"], f["rule"]))

    if args.json:
        print(json.dumps({"target": str(root), "findings": FINDINGS}, indent=2))
    else:
        print(f"webdev-harness audit — {root}")
        print(f"rules: CHECKLIST.md | files: {'tracked + untracked' if scanned else 'not a git repo — scanning working tree'}\n")
        if not FINDINGS:
            print("no findings — clean (heuristic; see CHECKLIST human items)")
        for f in FINDINGS:
            print(f"[{f['severity']:8}] {f['rule']}  {f['file']}:{f['line']}  {f['message']}")
        counts = {s: sum(1 for f in FINDINGS if f["severity"] == s) for s in ("CRITICAL", "WARN", "INFO")}
        print(f"\nsummary: {counts['CRITICAL']} critical, {counts['WARN']} warn, {counts['INFO']} info")

    if any(f["severity"] == "CRITICAL" for f in FINDINGS):
        return 2
    if any(f["severity"] == "WARN" for f in FINDINGS):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
