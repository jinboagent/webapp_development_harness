#!/usr/bin/env python3
"""Negative controls for audit.py.

Every rule must fire on a tiny repository that contains exactly that mistake,
and a repository that contains none of them must come back with no critical or
warning finding. A rule that stays silent here is blind; a rule that fires on
the clean repository is noise. Both are what let a real outage pass an audit.

Usage:  python selftest.py        exit 0 = every rule behaves, 1 = blind or noisy rule
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
AUDIT = HERE / "audit.py"

NEXT_CONFIG = """import type { NextConfig } from "next";

const securityHeaders = [
  { key: "Content-Security-Policy", value: "default-src 'self'" },
  { key: "Strict-Transport-Security", value: "max-age=63072000" },
];

const nextConfig: NextConfig = {
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
"""

RATELIMIT = """// Fixed-window limiter backed by the database; fail-closed.
export async function rateLimit(identity: string, limit: number, windowMs: number): Promise<boolean> {
  if (!Number.isFinite(limit) || limit < 1) return false;
  try {
    await limitRow(identity, Math.floor(Date.now() / windowMs) * windowMs);
    return true;
  } catch {
    return false; // fail-closed: a limiter that fails open is not a limiter
  }
}
"""

# A small site with every practice the checklist asks for. It must audit clean.
CLEAN = {
    "package.json": '{"name":"fixture","version":"0.0.0"}\n',
    "next.config.ts": NEXT_CONFIG,
    "src/app/layout.tsx": "export default function RootLayout({ children }: { children: React.ReactNode }) {\n  return <html lang=\"en\"><body>{children}</body></html>;\n}\n",
    "src/app/page.tsx": (
        'import { qAll } from "@/lib/db";\n\n'
        "// The one public data page: ISR, marked stale on every write.\n"
        "export const revalidate = 600;\n\n"
        "export default async function Page() {\n"
        '  const rows = await qAll<{ slug: string }>("SELECT slug FROM words WHERE status = ? LIMIT 50", ["published"]);\n'
        "  return <ul>{rows.map((r) => <li key={r.slug}>{r.slug}</li>)}</ul>;\n}\n"
    ),
    "src/app/robots.ts": (
        'import type { MetadataRoute } from "next";\n\n'
        "export default function robots(): MetadataRoute.Robots {\n  return {\n"
        '    rules: [{ userAgent: "*", allow: "/", disallow: ["/api/", "/admin"] },'
        ' { userAgent: ["GPTBot", "ClaudeBot", "meta-externalagent"], disallow: "/" }],\n'
        '    sitemap: "https://example.com/sitemap.xml",\n  };\n}\n'
    ),
    "src/lib/db.ts": (
        'import { createClient } from "@libsql/client";\n\n'
        'const db = createClient({ url: process.env.DB_URL ?? "file:local.db" });\n\n'
        "// Schema bootstrap: DDL only — it runs on every server start.\n"
        "export async function ensureSchema(): Promise<void> {\n"
        '  await db.execute("CREATE TABLE IF NOT EXISTS words (id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, status TEXT NOT NULL)");\n}\n\n'
        "export async function qAll<T>(sql: string, args: unknown[] = []): Promise<T[]> {\n"
        "  await ensureSchema();\n  return (await db.execute({ sql, args })).rows as T[];\n}\n"
    ),
    "src/lib/ratelimit.ts": RATELIMIT,
    "src/app/api/words/route.ts": (
        'import { NextResponse } from "next/server";\n'
        'import { qAll } from "@/lib/db";\n'
        'import { rateLimit } from "@/lib/ratelimit";\n\n'
        'export const dynamic = "force-dynamic";\n\n'
        "export async function GET(req: Request) {\n"
        '  if (!(await rateLimit("read", 120, 60_000))) return NextResponse.json({ error: "RATE_LIMITED" }, { status: 429 });\n'
        '  const rows = await qAll<{ slug: string }>("SELECT slug FROM words WHERE status = ? LIMIT 50", ["published"]);\n'
        '  return NextResponse.json({ words: rows.map((r) => ({ slug: r.slug })) }, { headers: { "Cache-Control": "private, no-store" } });\n}\n'
    ),
    "tests/read-cost.test.ts": "// Query-plan guard: no public read path may full-scan the words table.\nconst plan = await db.execute({ sql: `EXPLAIN QUERY PLAN ${stmt.sql}`, args: stmt.args });\n",
    "docs/RUNBOOK.md": (
        "# Runbook\n\n## Database quota\n\n"
        "Developer plan: 2.5B rows read per calendar month. At 100% every read fails with BLOCKED; overages are opt-in. "
        "Recovery: enable overages or upgrade in the dashboard, then redeploy if a deploy failed during the outage.\n"
    ),
    "README.md": "# fixture\n\nRate limits are counted in the database; the outer gate is a Vercel Firewall edge rate limit on /api/* (added 2026-12-20).\n",
}

CLEAN_REGISTRY = [
    # names and dates only, never a value
    {"name": "old database token", "where": "platform env + local ignored file", "how": "pasted into chat",
     "exposed_at": "2026-01-02", "rotated_at": "2026-01-03"},
    {"name": "mail key", "where": "platform env", "exposed_at": None, "rotated_at": None},
]
OVERDUE_REGISTRY = [
    {"name": "database token", "where": "platform env + local ignored file", "how": "pasted into chat",
     "exposed_at": "2026-01-02", "rotated_at": None},
]

# name -> (files to add or overwrite, paths to delete, expected (rule, severity))
DEFECTS = {
    "R1": ({".env": "DB_URL=libsql://example\n"}, [], [("R1", "CRITICAL")]),
    "R2": ({"src/lib/notes.ts": 'export const demo = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop";\n'}, [], [("R2", "CRITICAL")]),
    "R3": ({"src/lib/find.ts": 'export const find = (req: Request) => qAll(`SELECT * FROM words WHERE slug = ${req.nextUrl.searchParams.get("slug")}`);\n'}, [], [("R3", "CRITICAL")]),
    "R4": ({"src/app/api/notes/route.ts": 'import { qAll } from "@/lib/db";\nimport { rateLimit } from "@/lib/ratelimit";\n\nexport async function GET(req: Request) {\n  await rateLimit("read", 1, 1000);\n  return Response.json({ rows: await qAll("SELECT contact_email FROM notes") });\n}\n'}, [], [("R4", "INFO")]),
    "R5": ({"src/app/api/open/route.ts": "export async function GET() {\n  return Response.json({ ok: true });\n}\n"}, [], [("R5", "WARN")]),
    "R5 const handler": ({"src/app/api/open/route.ts": "export const GET = async () => Response.json({ ok: true });\n"}, [], [("R5", "WARN")]),
    "R6": ({"src/app/api/keyed/route.ts": 'import { readGate } from "@/lib/keys";\n\nexport async function GET(req: Request) {\n  const gate = await readGate(req);\n  if (!gate.ok) return gate.response;\n  return Response.json({ ok: true }, { headers: { "Cache-Control": "public, s-maxage=60" } });\n}\n'}, [], [("R6", "CRITICAL")]),
    "R7": ({"next.config.ts": 'import type { NextConfig } from "next";\n\nconst nextConfig: NextConfig = {};\n\nexport default nextConfig;\n'}, [], [("R7", "WARN")]),
    "R8": ({"src/lib/session.ts": 'export async function login(token: string) {\n  (await cookies()).set("session", token, { httpOnly: true, sameSite: "lax" });\n}\n'}, [], [("R8", "WARN")]),
    "R9": ({"src/lib/admin.ts": "export function check(password: string) {\n  return password === process.env.ADMIN_PASSWORD;\n}\n"}, [], [("R9", "CRITICAL")]),
    "R10": ({"src/lib/calc.ts": "export const run = (code: string) => eval(code);\n"}, [], [("R10", "CRITICAL")]),
    "R11": ({}, ["src/app/robots.ts"], [("R11", "WARN")]),
    "R12": ({"src/lib/fetch-page.ts": "export async function fetchPage(body: { url: string }) {\n  const res = await fetch(body.url);\n  return res.text();\n}\n"}, [], [("R12", "INFO")]),
    "R13": ({"src/lib/ratelimit.ts": RATELIMIT.replace("return false; // fail-closed: a limiter that fails open is not a limiter", "return true;")}, [], [("R13", "CRITICAL")]),
    "R14": ({}, [], [("R14", "INFO")]),  # committed with a real-looking mailbox
    # bare README: the limiter is there (CLEAN's ratelimit.ts) but no document names the edge gate
    "R24": ({"README.md": "# fixture\n"}, [], [("R24", "WARN")]),
    "R15": ({"src/app/page.tsx": 'import { qAll } from "@/lib/db";\n\nexport const dynamic = "force-dynamic";\n\nexport default async function Page() {\n  const rows = await qAll("SELECT slug FROM words");\n  return <ul>{rows.map((r) => <li key={String(r.slug)}>{String(r.slug)}</li>)}</ul>;\n}\n'}, [], [("R15", "WARN")]),
    "R16": ({"src/lib/db.ts": CLEAN["src/lib/db.ts"].replace(
        '  await db.execute("CREATE TABLE IF NOT EXISTS words (id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, status TEXT NOT NULL)");\n',
        '  await db.execute("CREATE TABLE IF NOT EXISTS words (id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, status TEXT NOT NULL)");\n'
        '  await db.execute("SELECT id, slug FROM words WHERE concept_id IS NULL ORDER BY id");\n')}, ["tests/read-cost.test.ts"], [("R16", "WARN")]),
    "R17": ({"src/app/page.tsx": 'import { Home } from "@/components/pages/home";\n\nexport const dynamic = "force-dynamic";\n\nexport default function Page() {\n  return <Home />;\n}\n',
             "src/components/pages/home.tsx": 'import { qAll } from "@/lib/db";\n\nexport async function Home() {\n  const rows = await qAll<{ slug: string }>("SELECT slug FROM words LIMIT 50");\n  return <ul>{rows.map((r) => <li key={r.slug}>{r.slug}</li>)}</ul>;\n}\n'}, [], [("R17", "WARN")]),
    "R18": ({"src/lib/net.ts": 'export const trusted = process.env.TRUST_PROXY === "true";\n'}, [], [("R18", "INFO")]),
    "R19": ({"src/app/robots.ts": 'import type { MetadataRoute } from "next";\n\nexport default function robots(): MetadataRoute.Robots {\n  return { rules: { userAgent: "*", allow: "/", disallow: ["/api/"] } };\n}\n'}, [], [("R19", "INFO")]),
    "R20": ({}, ["docs/RUNBOOK.md"], [("R20", "WARN")]),
    "R22": ({}, [], [("R22", "WARN")]),  # audited with a registry that holds one overdue secret
    "R23": ({"src/app/index/page.tsx": 'export default function Page() {\n  return <p>index</p>;\n}\n'}, [], [("R23", "CRITICAL")]),
}


def doclint():
    """The four places a rule lives must agree: CHECKLIST, the auditor, its priority table, the fixtures."""
    import re
    problems = []
    checklist = (HERE / "CHECKLIST.md").read_text(encoding="utf-8")
    checklist_zh = (HERE / "CHECKLIST.zh-CN.md").read_text(encoding="utf-8")
    recipes = (HERE / "RECIPES.md").read_text(encoding="utf-8")
    recipes_zh = (HERE / "RECIPES.zh-CN.md").read_text(encoding="utf-8")
    auditor = AUDIT.read_text(encoding="utf-8")
    number = lambda values: sorted(values, key=int)  # noqa: E731
    defined = set(re.findall(r"\[R(\d+)\]", checklist))
    emitted = set(re.findall(r'add\("R(\d+)"', auditor)) | set(re.findall(r'\("R(\d+)",\s*re\.compile', auditor))
    exercised = {name.split()[0][1:] for name in DEFECTS}  # "R16" / "R5 const handler" -> "16"
    zh_defined = set(re.findall(r"\[R(\d+)\]", checklist_zh))
    if defined != zh_defined:
        problems.append(f"CHECKLIST.zh-CN.md defines R{number(zh_defined)} but CHECKLIST.md defines R{number(defined)}")
    if defined != emitted:
        problems.append(f"CHECKLIST defines R{number(defined)} but the auditor emits R{number(emitted)}")
    if emitted - exercised - {"21"}:  # R21 fires on the CLEAN fixture by design (it is an informational reminder)
        problems.append(f"no defect fixture exercises R{number(emitted - exercised - {'21'})}")
    priority = checklist[checklist.index("Priority Quick Table"):] if "Priority Quick Table" in checklist else checklist[checklist.index("优先级速查"):] if "优先级速查" in checklist else ""
    ranked = set(re.findall(r"R(\d+)", priority))
    if defined - ranked:
        problems.append(f"the priority table does not rank R{number(defined - ranked)}")
    heads = re.findall(r"^## (\d+)\. ", recipes, re.M)
    claimed = re.search(r"(\d+) recipes", recipes)
    if claimed and int(claimed.group(1)) != len(heads):
        problems.append(f"RECIPES.md claims {claimed.group(1)} recipes, has {len(heads)}")
    heads_zh = re.findall(r"^## (\d+)\. ", recipes_zh, re.M)
    claimed_zh = re.search(r"(\d+) 个配方", recipes_zh)
    if claimed_zh and int(claimed_zh.group(1)) != len(heads_zh):
        problems.append(f"RECIPES.zh-CN.md claims {claimed_zh.group(1)}, has {len(heads_zh)}")
    if len(heads_zh) != len(heads):
        problems.append(f"RECIPES.md has {len(heads)} recipes but RECIPES.zh-CN.md has {len(heads_zh)}")
    return problems


def build(root: Path, files: dict, deleted: list, commit_mailbox: bool):
    for relpath, content in files.items():
        target = root / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    for relpath in deleted:
        (root / relpath).unlink()
    quiet = {"capture_output": True}
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True, **quiet)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, **quiet)
    if commit_mailbox:
        subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture", "-c", "user.email=owner@example.com",
                        "commit", "-q", "-m", "init"], check=True, **quiet)


def audit(root: Path, registry: Path):
    out = subprocess.run([sys.executable, str(AUDIT), str(root), "--json", "--secrets-registry", str(registry)],
                         capture_output=True, text=True, encoding="utf-8")
    findings = json.loads(out.stdout[out.stdout.index("{"):])["findings"]
    return out.returncode, {(f["rule"], f["severity"]) for f in findings}


def main() -> int:
    failures = doclint()
    with tempfile.TemporaryDirectory() as tmp:
        registries = {"clean": Path(tmp) / "registry-clean.json", "overdue": Path(tmp) / "registry-overdue.json"}
        registries["clean"].write_text(json.dumps(CLEAN_REGISTRY), encoding="utf-8")
        registries["overdue"].write_text(json.dumps(OVERDUE_REGISTRY), encoding="utf-8")
        # Clean control: nothing critical, nothing to warn about.
        clean = Path(tmp) / "clean"
        build(clean, CLEAN, [], commit_mailbox=False)
        code, found = audit(clean, registries["clean"])
        loud = {pair for pair in found if pair[1] != "INFO"}
        if loud:
            failures.append(f"clean repository is reported as noisy: {sorted(loud)}")
        for expected in ("R18", "R21"):
            if not any(rule == expected for rule, _ in found):
                failures.append(f"clean repository should still carry the {expected} reminder")
        # One defect at a time.
        for name, (files, deleted, expected) in DEFECTS.items():
            repo = Path(tmp) / name.replace(" ", "_")
            build(repo, {**CLEAN, **files}, deleted, commit_mailbox=(name == "R14"))
            code, found = audit(repo, registries["overdue"] if name == "R22" else registries["clean"])
            for pair in expected:
                if pair not in found:
                    failures.append(f"{name}: rule did not fire — expected {pair}, got {sorted(found)}")
            # The seeded defect must be the only critical/warning in that repository.
            extra = {pair for pair in found if pair[1] != "INFO"} - set(expected)
            # A seeded R16 removes the guard test, so R16 turns from INFO to WARN only; nothing else may appear.
            if extra:
                failures.append(f"{name}: unexpected findings {sorted(extra)}")
    if failures:
        print("selftest FAILED")
        for line in failures:
            print("  -", line)
        return 1
    print(f"selftest OK — {len(DEFECTS)} defect fixtures each caught their rule; the clean repository audits with 0 critical / 0 warn")
    return 0


if __name__ == "__main__":
    sys.exit(main())
