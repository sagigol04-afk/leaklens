"""
LeakLens v0.7 - Secret scanner for local folders, remote git repos and live websites
Usage:
    leaklens [folder]
    leaklens https://github.com/user/repo
    leaklens --web https://your-site.com
    leaklens --supabase https://xxxx.supabase.co PUBLIC_KEY
"""

import argparse
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

__version__ = "0.8.0"

PATTERNS = {
    # AI providers
    "Anthropic API Key": re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    "OpenAI API Key": re.compile(r"sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}"),
    # Cloud and dev platforms
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub Token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    "Stripe Live Key": re.compile(r"sk_live_[A-Za-z0-9]{20,}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "Google Service Account": re.compile(r"\"type\"\s*:\s*\"service_account\""),
    "Private Key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    # Supabase
    "Supabase Secret Key": re.compile(r"sb_secret_[A-Za-z0-9_-]{20,}"),
    "JWT": re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    # Bots
    "Telegram Bot Token": re.compile(r"[0-9]{8,10}:AA[A-Za-z0-9_-]{33}"),
    # Databases (only URLs that contain a password)
    "Database URL": re.compile(
        r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
        r"[^\s:@/\"']+:(?P<password>[^\s@/\"']+)@[^\s/\"']+"
    ),
}

# Passwords that are examples, not real secrets
PLACEHOLDER_PASSWORDS = {
    "password", "pass", "passwd", "secret", "changeme", "example",
    "xxx", "xxxx", "your_password", "yourpassword", "123456", "postgres", "root",
}

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", ".next", "dist", "build"}

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".exe",
    ".dll", ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".pyc",
}

ENV_FILE_NAMES = {".env", ".env.local", ".env.production", ".env.development"}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# Never let git stop and wait for a username/password
GIT_ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}


def mask(secret):
    """Hide most of the secret so we never print it in full."""
    if len(secret) <= 12:
        return secret[:3] + "..."
    return secret[:6] + "..." + secret[-4:]


# ---------- detection ----------

def jwt_role(token):
    """Read the 'role' field from inside a JWT, without verifying it."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)  # base64 needs padding
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data.get("role")
    except (ValueError, IndexError):
        return None


def is_placeholder_password(password):
    p = password.lower()
    return p in PLACEHOLDER_PASSWORDS or p.startswith("$") or "<" in p or "{" in p


def find_secrets(line):
    """Return (name, secret) for every real secret in one line of text."""
    results = []
    for name, pattern in PATTERNS.items():
        for match in pattern.finditer(line):
            secret = match.group()

            if name == "JWT":
                # The anon key is public by design. Only service_role is dangerous.
                if jwt_role(secret) != "service_role":
                    continue
                name = "Supabase Service Role Key"

            elif name == "Database URL":
                if is_placeholder_password(match.group("password")):
                    continue

            results.append((name, secret))
    return results


# ---------- git helpers ----------

def run_git(root, args):
    """Run a git command inside root. Returns None if git is not installed."""
    try:
        return subprocess.run(
            ["git", "-C", root] + args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            env=GIT_ENV,
        )
    except FileNotFoundError:
        return None


def is_git_repo(root):
    result = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    return result is not None and result.stdout.strip() == "true"


def is_ignored(root, git_path):
    """True if .gitignore protects this file."""
    result = run_git(root, ["check-ignore", "-q", git_path])
    return result is not None and result.returncode == 0


def was_committed(root, git_path):
    """True if this file appears anywhere in git history."""
    result = run_git(root, ["log", "--all", "--oneline", "--", git_path])
    return result is not None and result.stdout.strip() != ""


def classify(root, rel_path, in_git, cache):
    """Decide how dangerous a file is. Results are cached per file."""
    if rel_path in cache:
        return cache[rel_path]

    is_env = os.path.basename(rel_path) in ENV_FILE_NAMES
    git_path = rel_path.replace("\\", "/")

    if not in_git:
        if is_env:
            status = ("MEDIUM", "Not a git repo - cannot verify this file is protected")
        else:
            status = ("HIGH", "Hardcoded secret in source code - move it to .env")
    elif was_committed(root, git_path):
        status = ("CRITICAL", "Already in git history - rotate this key NOW")
    elif not is_ignored(root, git_path):
        if is_env:
            status = ("CRITICAL", "Not in .gitignore - will be uploaded on next commit")
        else:
            status = ("HIGH", "Hardcoded secret in source code - move it to .env")
    else:
        status = ("LOW", "Ignored by git and never committed - OK")

    cache[rel_path] = status
    return status


# ---------- remote repos ----------

def is_url(target):
    return target.startswith("https://") or target.startswith("http://")


def force_remove(func, path, _error):
    """Windows marks some git files read-only. Make them writable and retry."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


def remove_folder(path):
    """Delete a folder and everything inside it."""
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=force_remove)
    else:
        shutil.rmtree(path, onerror=force_remove)


def clone_repo(url):
    """Clone a repo with full history into a new temporary folder."""
    temp_dir = tempfile.mkdtemp(prefix="leaklens_")
    print(f"Cloning {url} ...")

    try:
        # "--" means: everything after this is a URL/path, never an option.
        result = subprocess.run(
            ["git", "clone", "--quiet", "--", url, temp_dir],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            env=GIT_ENV,
        )
    except FileNotFoundError:
        remove_folder(temp_dir)
        print("Error: git is not installed")
        sys.exit(2)

    if result.returncode != 0:
        remove_folder(temp_dir)
        print("Error: could not clone the repo (wrong URL, or it is private)")
        print(result.stderr.strip())
        sys.exit(2)

    return temp_dir


# ---------- scanning current files ----------

def scan_file(path):
    """Scan one file line by line and return all findings."""
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line_number, line in enumerate(f, start=1):
                for name, secret in find_secrets(line):
                    findings.append((name, line_number, secret))
    except OSError:
        pass
    return findings


def scan_folder(root):
    """Walk through every folder and file under root."""
    findings = []
    env_files = []
    files_scanned = 0

    for current_dir, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for file_name in files:
            path = os.path.join(current_dir, file_name)
            rel_path = os.path.relpath(path, root)

            if file_name in ENV_FILE_NAMES:
                env_files.append(rel_path)

            ext = os.path.splitext(file_name)[1].lower()
            if ext in SKIP_EXTENSIONS:
                continue

            files_scanned += 1
            for name, line_number, secret in scan_file(path):
                findings.append({
                    "file": rel_path,
                    "type": name,
                    "line": line_number,
                    "value": mask(secret),
                    "raw": secret,
                })

    return findings, env_files, files_scanned


# ---------- scanning git history ----------

def scan_git_history(root):
    """Scan every line that was ever ADDED in any commit, on all branches."""
    result = run_git(root, [
        "log", "-p", "--all", "--no-color",
        "--date=short", "--format=COMMIT %h %ad",
    ])
    if result is None or result.returncode != 0:
        return [], 0

    found = {}
    commits_scanned = 0
    commit, date, current_file = "?", "?", "?"

    for line in result.stdout.splitlines():
        if line.startswith("COMMIT "):
            parts = line.split()
            commit = parts[1]
            date = parts[2] if len(parts) > 2 else "?"
            commits_scanned += 1

        elif line.startswith("+++ "):
            current_file = line[6:] if line.startswith("+++ b/") else line[4:]

        elif line.startswith("+"):
            for name, secret in find_secrets(line):
                # git log shows newest first, so the LAST time we see
                # a secret is the commit where it was first added.
                found[secret] = {
                    "file": current_file,
                    "type": name,
                    "commit": commit,
                    "date": date,
                    "value": mask(secret),
                    "raw": secret,
                }

    return list(found.values()), commits_scanned


# ---------- scanning live websites ----------

USER_AGENT = f"LeakLens/{__version__} (+https://github.com/sagigol04-afk/leaklens)"
MAX_DOWNLOAD_BYTES = 5 * 1024 * 1024  # 5 MB per file
MAX_SCRIPTS = 50

# Keys that are meant to be in the browser, IF they are restricted
PUBLIC_BY_DESIGN = {
    "Google API Key": "Often public by design (Firebase, Maps) - make sure it is restricted in Google Cloud",
}


class ScriptCollector(HTMLParser):
    """Collect the address of every JavaScript file that a page loads."""

    def __init__(self):
        super().__init__()
        self.sources = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src"):
            self.sources.append(attrs["src"])
        elif tag == "link" and attrs.get("href"):
            rel = (attrs.get("rel") or "").lower()
            if "modulepreload" in rel or ("preload" in rel and attrs.get("as") == "script"):
                self.sources.append(attrs["href"])


def fetch(url):
    """Download one URL, like a browser would. Returns (text, final_url)."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=15) as response:
        data = response.read(MAX_DOWNLOAD_BYTES)
        return data.decode("utf-8", errors="ignore"), response.geturl()


def site_host(url):
    host = (urlparse(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def is_same_site(url, base_url):
    """True for the site itself and its subdomains, False for CDNs and third parties."""
    host, base = site_host(url), site_host(base_url)
    return host == base or host.endswith("." + base)


def run_web_scan(url):
    """Scan a page's HTML and its own JavaScript files. Returns the exit code."""
    print(f"Scanning website: {url}\n")

    try:
        html, final_url = fetch(url)
    except (urllib.error.URLError, ValueError, OSError) as error:
        print(f"Error: could not load the page ({error})")
        return 2

    collector = ScriptCollector()
    collector.feed(html)

    # Inline <script> blocks are part of the HTML, so scanning the HTML covers them.
    sources = [(final_url, html)]
    external_skipped = 0
    failed = 0
    seen = set()

    for src in collector.sources:
        script_url = urljoin(final_url, src)
        if urlparse(script_url).scheme not in ("http", "https") or script_url in seen:
            continue
        seen.add(script_url)

        if not is_same_site(script_url, final_url):
            external_skipped += 1
            continue
        if len(sources) > MAX_SCRIPTS:
            break

        try:
            code, _ = fetch(script_url)
            sources.append((script_url, code))
        except (urllib.error.URLError, ValueError, OSError):
            failed += 1

    findings = {}
    for source_url, text in sources:
        for line in text.splitlines():
            for name, secret in find_secrets(line):
                if secret in findings:
                    continue
                if name in PUBLIC_BY_DESIGN:
                    severity, reason = "MEDIUM", PUBLIC_BY_DESIGN[name]
                else:
                    severity, reason = "CRITICAL", "Visible to every visitor of the site - rotate this key NOW"
                findings[secret] = {
                    "type": name,
                    "source": source_url,
                    "value": mask(secret),
                    "severity": severity,
                    "reason": reason,
                }

    results = sorted(findings.values(), key=lambda f: SEVERITY_ORDER.index(f["severity"]))
    for f in results:
        print(f"[{f['severity']}] {f['type']}")
        print(f"    Source: {f['source']}")
        print(f"    Value:  {f['value']}")
        print(f"    Reason: {f['reason']}\n")

    counts = {level: 0 for level in SEVERITY_ORDER}
    for f in results:
        counts[f["severity"]] += 1

    print("-" * 40)
    print(f"Scripts scanned:          {len(sources) - 1}")
    print(f"External scripts skipped: {external_skipped}")
    if failed:
        print(f"Scripts failed to load:   {failed}")
    for level in SEVERITY_ORDER:
        print(f"  {level:<9} {counts[level]}")

    return 1 if counts["CRITICAL"] or counts["HIGH"] else 0


# ---------- scanning Supabase (RLS check) ----------

SUPABASE_SYSTEM_DEFS = {"", "rpc"}


def supabase_root(base):
    """Return the Data API root (.../rest/v1/), whether the user gave that or the project URL."""
    base = base.rstrip("/")
    if not base.endswith("/rest/v1"):
        base += "/rest/v1"
    return base + "/"


def supabase_headers(key):
    """Headers for a Supabase request. New sb_publishable_ keys are NOT JWTs,
    so they go only in 'apikey'. Old anon keys (eyJ...) also go in Bearer."""
    headers = {"apikey": key, "User-Agent": USER_AGENT}
    if key.startswith("eyJ"):
        headers["Authorization"] = f"Bearer {key}"
    return headers


def supabase_tables(base, key):
    """Ask the Data API for its OpenAPI spec and return the list of table names."""
    root = supabase_root(base)
    request = urllib.request.Request(root, headers=supabase_headers(key))
    with urllib.request.urlopen(request, timeout=15) as response:
        spec = json.loads(response.read(MAX_DOWNLOAD_BYTES).decode("utf-8", errors="ignore"))
    definitions = spec.get("definitions", {})
    return [name for name in definitions if name not in SUPABASE_SYSTEM_DEFS]


def supabase_probe(base, key, table):
    """Try to read one row from a table with the public key.
    Returns (status, rows_count). status is 'exposed', 'protected' or 'empty'."""
    root = supabase_root(base)
    url = f"{root}{table}?select=*&limit=1"
    request = urllib.request.Request(url, headers=supabase_headers(key))
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            rows = json.loads(response.read(MAX_DOWNLOAD_BYTES).decode("utf-8", errors="ignore"))
        if isinstance(rows, list) and rows:
            return "exposed", len(rows)
        return "empty", 0
    except urllib.error.HTTPError as error:
        # 401/403 (and the RLS 400) mean the row was blocked -> protected
        if error.code in (400, 401, 403):
            return "protected", 0
        raise


def run_supabase_scan(base, key, tables):
    """Check Supabase tables for missing RLS, using only the public key.
    If no tables are given, try to list them from the Data API spec."""
    print(f"Scanning Supabase: {base}\n")

    if key.startswith(("sb_secret_", "service_role")):
        print("Refusing to run: that looks like a SECRET key. Use the public")
        print("(anon / sb_publishable_) key only.")
        return 2
    if not key.startswith(("sb_publishable_", "eyJ")):
        print("Warning: this does not look like a public (anon / publishable) key.\n")

    # Decide which tables to probe
    if not tables:
        try:
            tables = supabase_tables(base, key)
        except urllib.error.HTTPError as error:
            if error.code in (401, 403):
                print("The project does not let the public key list all tables (that part is fine).")
                print("Pass the table names yourself, for example:")
                print(f"  leaklens --supabase {base} {key} customers orders")
                return 2
            print(f"Error: could not reach the Supabase Data API (HTTP {error.code})")
            return 2
        except (urllib.error.URLError, ValueError, OSError) as error:
            print(f"Error: could not reach the Supabase Data API ({error})")
            return 2
        if not tables:
            print("No tables are exposed to the Data API. Nothing to probe.")
            return 0

    exposed = []
    protected = 0
    empty = 0

    for table in sorted(tables):
        try:
            status, _ = supabase_probe(base, key, table)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                print(f"[?] Table '{table}' not found (check the name)")
                continue
            protected += 1
            continue
        except (urllib.error.URLError, OSError) as error:
            print(f"[?] {table}: could not probe ({error})")
            continue
        if status == "exposed":
            exposed.append(table)
        elif status == "protected":
            protected += 1
        else:
            empty += 1

    for table in exposed:
        print(f"[CRITICAL] Table '{table}' is readable with the public key")
        print("    Reason: Row Level Security (RLS) is off - anyone can read this table\n")

    print("-" * 40)
    print(f"Tables checked:  {len(tables)}")
    print(f"  EXPOSED   {len(exposed)}")
    print(f"  protected {protected}")
    print(f"  empty     {empty}")

    return 1 if exposed else 0


# ---------- report ----------

def run_scan(root, label):
    """Scan one folder, print the report, and return the exit code."""
    in_git = is_git_repo(root)
    print(f"Scanning: {label}")
    print(f"Git repo: {'yes' if in_git else 'no'}\n")

    # 1. Current files
    findings, env_files, files_scanned = scan_folder(root)
    cache = {}

    for f in findings:
        f["severity"], f["reason"] = classify(root, f["file"], in_git, cache)

    env_report = []
    for rel_path in env_files:
        severity, reason = classify(root, rel_path, in_git, cache)
        env_report.append({"file": rel_path, "severity": severity, "reason": reason})

    # 2. Git history - only secrets that are NOT in the current files
    history_report = []
    commits_scanned = 0
    if in_git:
        history, commits_scanned = scan_git_history(root)
        current_secrets = {f["raw"] for f in findings}
        for h in history:
            if h["raw"] in current_secrets:
                continue
            h["severity"] = "CRITICAL"
            h["reason"] = "Deleted from code but still in git history - rotate this key NOW"
            history_report.append(h)

    findings.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))
    env_report.sort(key=lambda e: SEVERITY_ORDER.index(e["severity"]))

    # 3. Print
    for h in history_report:
        print(f"[{h['severity']}] {h['type']}  (git history)")
        print(f"    File:   {h['file']}")
        print(f"    Commit: {h['commit']}  ({h['date']})")
        print(f"    Value:  {h['value']}")
        print(f"    Reason: {h['reason']}\n")

    for f in findings:
        print(f"[{f['severity']}] {f['type']}")
        print(f"    File:   {f['file']}  (line {f['line']})")
        print(f"    Value:  {f['value']}")
        print(f"    Reason: {f['reason']}\n")

    for e in env_report:
        print(f"[{e['severity']}] .env file: {e['file']}")
        print(f"    Reason: {e['reason']}\n")

    counts = {level: 0 for level in SEVERITY_ORDER}
    for item in history_report + findings + env_report:
        counts[item["severity"]] += 1

    print("-" * 40)
    print(f"Files scanned:   {files_scanned}")
    print(f"Commits scanned: {commits_scanned}")
    for level in SEVERITY_ORDER:
        print(f"  {level:<9} {counts[level]}")

    # Exit code 1 = problems found (useful later for automation / CI)
    return 1 if counts["CRITICAL"] or counts["HIGH"] else 0


def main():
    parser = argparse.ArgumentParser(
        prog="leaklens",
        description="Find exposed API keys and secrets in code, git history and live websites.",
    )
    parser.add_argument(
        "target", nargs="?", default=".",
        help="a folder, a git repo URL, or a website URL (with --web)",
    )
    parser.add_argument(
        "--web", action="store_true",
        help="scan a live website's HTML and JavaScript instead of a git repo",
    )
    parser.add_argument(
        "--supabase", action="store_true",
        help="check a Supabase project for tables exposed without RLS (needs the public key as 2nd arg)",
    )
    parser.add_argument(
        "key", nargs="?", default=None,
        help="the Supabase public (anon / publishable) key, only with --supabase",
    )
    parser.add_argument(
        "tables", nargs="*", default=[],
        help="table names to check (only with --supabase); if omitted, LeakLens tries to list them",
    )
    parser.add_argument("--version", action="version", version=f"leaklens {__version__}")
    args = parser.parse_args()
    target = args.target

    # Supabase project: probe every exposed table with the public key
    if args.supabase:
        if not is_url(target):
            print("Error: --supabase needs your project URL (https://xxxx.supabase.co)")
            sys.exit(2)
        if not args.key:
            print("Error: pass the public key as the second argument")
            print("Example: leaklens --supabase https://xxxx.supabase.co sb_publishable_...")
            sys.exit(2)
        sys.exit(run_supabase_scan(target, args.key, args.tables))

    # Live website: download the page and its JavaScript, like a browser
    if args.web:
        if not is_url(target):
            print("Error: --web needs a URL that starts with http:// or https://")
            sys.exit(2)
        sys.exit(run_web_scan(target))

    # Remote repo: clone -> scan -> always delete the clone
    if is_url(target):
        temp_dir = clone_repo(target)
        try:
            exit_code = run_scan(temp_dir, label=target)
        finally:
            remove_folder(temp_dir)
            print("Temporary clone deleted.")
        sys.exit(exit_code)

    # Local folder
    if not os.path.isdir(target):
        print(f"Error: '{target}' is not a folder or a URL")
        sys.exit(2)

    sys.exit(run_scan(target, label=os.path.abspath(target)))


if __name__ == "__main__":
    main()
