#!/usr/bin/env python3
"""Compare the environment names the code reads with the names the platform defines.

The auditor (R18) lists what the code expects; only the platform knows what is
actually set. A protection that an unset variable silently switches off — a
proxy-trust flag that turns every per-IP limit into one shared bucket, a cron
secret that makes the nightly job answer 401 for two weeks — looks exactly like
a working one until it is needed.

Usage:
  python platform_env_check.py <repo> --project <vercel-project> [--team <team-id>] [--env production]

Read-only: one GET request; NAMES only — values are never requested or printed.
The Vercel CLI login token is read in-process from the CLI's own auth file and is
never printed. Requires a checkout-free machine login (the `vercel` CLI).
Exit codes: 0 = nothing missing, 1 = the code reads names the platform lacks.
"""

import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit  # noqa: E402  (same folder: the env-name pattern and the file walker live there)

TOKEN_FILES = (
    Path(os.environ.get("APPDATA", "")) / "com.vercel.cli" / "Data" / "auth.json",
    Path.home() / ".vercel" / "auth.json",
    Path.home() / "Library" / "Application Support" / "com.vercel.cli" / "Data" / "auth.json",
    Path.home() / ".config" / "com.vercel.cli" / "auth.json",
)


def cli_token(token_file: Path | None) -> str:
    candidates = [token_file] if token_file else [p for p in TOKEN_FILES if p.is_file()]
    for path in candidates:
        try:
            token = json.loads(path.read_text(encoding="utf-8")).get("token")
            if token:
                return token
        except (OSError, ValueError):
            continue
    sys.exit("no Vercel CLI login found — run `vercel login` once, or pass --token-file")


def platform_names(token: str, project: str, team: str | None, environment: str) -> dict[str, list[str]]:
    query = {"decrypt": "false"}
    if team:
        query["teamId"] = team
    url = f"https://api.vercel.com/v9/projects/{urllib.parse.quote(project)}/env?{urllib.parse.urlencode(query)}"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "User-Agent": "webdev-harness/env-check"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            envs = json.load(response).get("envs", [])
    except urllib.error.HTTPError as error:
        sys.exit(f"Vercel answered {error.code} for project {project!r} — check the project name and scope")
    return {str(e.get("key")): sorted(e.get("target") or []) for e in envs}


def code_names(root: Path) -> dict[str, bool]:
    """Environment names the non-test code reads, True when compared with a literal."""
    names: dict[str, bool] = {}
    for path in audit.iter_files(root):
        posix = audit.rel(path, root)
        if audit.is_test(posix) or posix.startswith("scripts/"):
            continue
        text = audit.read(path)
        for m in audit.ENV_RE.finditer(text):
            name = m.group(1)
            if name.startswith(audit.PLATFORM_OWNED_ENV) or name == "VERCEL":
                continue
            literal = bool(audit.LITERAL_AFTER_RE.match(text[m.end():m.end() + 20])
                           or audit.LITERAL_BEFORE_RE.search(text[max(0, m.start() - 25):m.start()]))
            names[name] = names.get(name, False) or literal
    return names


def main() -> int:
    parser = argparse.ArgumentParser(description="names the code reads vs names the platform defines (values are never touched)")
    parser.add_argument("repo", nargs="?", default=".", help="repository root")
    parser.add_argument("--project", required=True, help="Vercel project name or id")
    parser.add_argument("--team", help="team id when the project lives in a team scope")
    parser.add_argument("--env", default="production", help="target to compare against (default: production)")
    parser.add_argument("--token-file", type=Path, help="path to the Vercel CLI auth.json (found automatically otherwise)")
    args = parser.parse_args()

    root = Path(args.repo).resolve()
    code = code_names(root)
    platform = platform_names(cli_token(args.token_file), args.project, args.team, args.env)

    defined = {name for name, targets in platform.items() if args.env in targets}
    missing = sorted(name for name in code if name not in defined)
    unused = sorted(name for name in defined if name not in code)
    mark = lambda name: name + ("*" if code.get(name) else "")  # noqa: E731

    print(f"project {args.project!r}, target {args.env} — names only")
    print(f"code reads ({len(code)}): " + ", ".join(mark(n) for n in sorted(code)))
    print(f"platform defines for {args.env} ({len(defined)}): " + ", ".join(sorted(defined)))
    print("\nMISSING on the platform (the code reads them, the platform does not set them):")
    for name in missing:
        why = "compared with a literal — unset silently turns it off" if code[name] else "unset gives undefined/null — check whether that path is meant to be optional"
        print(f"  - {name}  ({why})")
    if not missing:
        print("  (none)")
    if unused:
        print("\ndefined but not read by the code: " + ", ".join(unused))
    print("\n* = the code compares it with a literal. Decide for every missing name: set it on the platform, or make it "
          "fail loudly in code. Never paste a value into chat or a file the repo tracks.")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
