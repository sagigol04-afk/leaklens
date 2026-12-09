# LeakLens 🔍

A command-line security scanner that finds exposed API keys and secrets in local projects, remote git repos and live websites, including secrets that were deleted but still live in git history.

## Why

Developers building fast (especially with AI coding tools) often leave API keys hardcoded in source files, forget to protect `.env` files, or ship keys inside their website's JavaScript.

Deleting a key from the code is **not enough**. Git keeps every version of every file, so anyone who clones the repo can still find it in old commits. And a key inside a website's JavaScript is visible to every visitor. LeakLens catches all three cases.

## Installation

```bash
pip install git+https://github.com/sagigol04-afk/leaklens
```

For development:

```bash
git clone https://github.com/sagigol04-afk/leaklens
cd leaklens
pip install -e .
```

No dependencies: LeakLens uses only the Python standard library (Python 3.8+). It needs `git` for repo and history scanning.

## Usage

```bash
leaklens                                   # scan the current folder
leaklens path/to/project                   # scan another folder
leaklens https://github.com/user/repo      # scan a remote repo (full history)
leaklens --web https://your-site.com       # scan a live website
leaklens --supabase https://xxxx.supabase.co KEY [tables...]   # check Supabase RLS
leaklens --version
leaklens --help
```

`python -m leaklens` works too, if the `leaklens` command is not on your PATH.

Exit codes:

| Code | Meaning |
|---|---|
| `0` | No CRITICAL or HIGH findings |
| `1` | CRITICAL or HIGH findings exist (useful for CI pipelines) |
| `2` | Error: bad path, bad URL, page not reachable, or git missing |

## Features

- Detects **12 types of secrets** (see the table below)
- Finds `.env` files and checks whether they are protected by `.gitignore`
- **Scans the full git history** on all branches, and reports the exact commit where a secret was first added
- **Scans remote repos by URL**: clones into a temporary folder and always deletes it afterwards
- **Scans live websites**: downloads the page and its JavaScript, like a browser
- **Smart detection** that skips public keys and example values, to keep false positives low
- Ranks every finding by severity
- Masks secrets in the output, so the scanner never leaks what it finds

## Detected secrets

| Category | Secret |
|---|---|
| AI providers | Anthropic API key, OpenAI API key |
| Cloud | AWS access key, Google API key, Google service account JSON |
| Dev platforms | GitHub token, Stripe live key |
| Supabase | `service_role` key (JWT), `sb_secret_` key |
| Bots | Telegram bot token |
| Databases | Postgres / MySQL / MongoDB / Redis / AMQP URLs with a password |
| Crypto | RSA / EC / OpenSSH private keys |

## Smart detection

Not everything that looks like a key is a secret:

- **Supabase JWTs are decoded.** The `anon` key is public by design, so it is skipped. Only a token whose payload says `"role": "service_role"` is reported, because that key bypasses all database permissions.
- **Example database URLs are skipped.** URLs like `postgresql://user:password@localhost` or `postgresql://admin:${DB_PASSWORD}@host` appear in countless tutorials and templates, so placeholder passwords are ignored.

## Severity levels

For code and repos:

| Level | Meaning |
|---|---|
| **CRITICAL** | The secret exists in git history, or a `.env` file is not ignored |
| **HIGH** | A secret is hardcoded in source code |
| **MEDIUM** | Not a git repo, so protection cannot be verified |
| **LOW** | The secret is in an ignored file that was never committed |

## Scanning live websites

```bash
leaklens --web https://your-site.com
```

LeakLens downloads the page the same way a browser does, finds every JavaScript file it loads (`<script src>`, `modulepreload` and `preload` links), downloads those too, and scans everything, including inline `<script>` blocks.

Anything found here is already public: every visitor's browser downloads the same files.

| Decision | Why |
|---|---|
| Only the site's own scripts are downloaded (same host or a subdomain) | CDN and third-party files such as analytics are not the site's code |
| A Google API key is **MEDIUM** | Firebase and Maps keys are meant to be in the browser, as long as they are restricted in Google Cloud |
| Every other secret is **CRITICAL** | It is visible to anyone who opens the site |
| At most 5 MB per file and 50 scripts | Keeps scans fast and polite on large sites |

Limitation: LeakLens scans the files the page loads directly. Chunks that are lazy-loaded later by the JavaScript itself are not followed.

Example output (from a local test site with fake keys):

```
Scanning website: http://localhost:8765

[CRITICAL] Stripe Live Key
    Source: http://localhost:8765
    Value:  sk_liv...efgh
    Reason: Visible to every visitor of the site - rotate this key NOW

[CRITICAL] OpenAI API Key
    Source: http://localhost:8765/assets/app.js
    Value:  sk-pro...fXYZ
    Reason: Visible to every visitor of the site - rotate this key NOW

[MEDIUM] Google API Key
    Source: http://localhost:8765/assets/app.js
    Value:  AIzaFA...mnop
    Reason: Often public by design (Firebase, Maps) - make sure it is restricted in Google Cloud

----------------------------------------
Scripts scanned:          2
External scripts skipped: 1
```

## Checking Supabase for missing RLS

```bash
leaklens --supabase https://xxxx.supabase.co/rest/v1/ <public-key> [table ...]
```

In Supabase, the public (`anon` / `sb_publishable_`) key is meant to live in the browser. The real protection is **Row Level Security (RLS)**: per-table rules that decide who may read what. If a developer forgets to turn RLS on, anyone holding the public key can read the whole table.

LeakLens connects with the **public key only** and tries to read one row from each table:

| Result | Meaning |
|---|---|
| rows come back | **CRITICAL** - RLS is off, the table is readable by anyone |
| empty list `[]` | the table is protected (or empty) |
| permission error | the table is protected |

If you don't name any tables, LeakLens tries to list them from the Data API. Many projects block that listing with the public key (which is fine), so you can pass the table names yourself. LeakLens refuses to run with a `service_role` / `sb_secret_` key.

Only ever run this against a Supabase project you own or are allowed to test.

## Example: catching a deleted key

A developer commits a key, notices the mistake, and deletes it in the next commit. The current code looks clean, but the key is still in history:

```
Scanning: C:\projects\leak-test
Git repo: yes

[CRITICAL] OpenAI API Key  (git history)
    File:   config.py
    Commit: cd949c7  (2026-11-27)
    Value:  sk-pro...0abc
    Reason: Deleted from code but still in git history - rotate this key NOW
```

Version 0.2 missed this case (a **false negative**), because it only read the current files. Version 0.3 fixes it by parsing `git log -p --all` and scanning every line ever added.

## How it works

1. **Clone** (remote repos only): `git clone` into a temporary folder, with full history
2. **Walk** the folder with `os.walk`, skipping folders like `node_modules` and `.git`
3. **Match** each line against regex signatures of known key formats
4. **Validate** matches: decode JWTs, skip placeholder passwords
5. **Mask** every secret before printing it
6. **Ask git** whether each file is ignored or was ever committed
7. **Scan history**: read every added line in every commit
8. **Rank** each finding by severity and print a report
9. **Clean up**: the temporary clone is deleted in a `finally` block, even if the scan fails

For websites (`--web`), steps 1-2 and 6-7 are replaced by: download the page, collect its script URLs with `html.parser`, and download the site's own scripts.

All detection logic lives in one function, `find_secrets()`, which is shared by every kind of scan.

## Security notes

- The repo URL is passed to git after `--`, so a malicious "URL" such as `--upload-pack=...` can never be read as a git option (argument injection).
- Git is run with interactive prompts disabled, so the scanner never hangs waiting for a password.
- Website scans only follow `http` and `https` URLs, and never download third-party scripts.
- Secrets are masked in every line of output.

## Roadmap

- [x] Local folder scanning
- [x] Git-aware severity levels
- [x] Full git history scanning
- [x] Scan remote repos by URL
- [x] More secret types (Supabase, Telegram bots, database URLs, service accounts)
- [x] Install with `pip install` and run as `leaklens`
- [x] Scan live websites' JavaScript
- [x] Check Supabase projects for tables exposed without RLS
- [ ] Web dashboard (FastAPI + Next.js) with AI-generated fix explanations

## Ethical use

Only scan code and websites you own or have explicit permission to test. If you find someone else's exposed key, report it to them privately (responsible disclosure).
