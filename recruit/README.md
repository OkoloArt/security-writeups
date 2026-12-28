# Recruit: From a Leaked Log File to Database Admin

*A walkthrough of chaining an information disclosure, a local file inclusion bypass, and a SQL injection into full administrative access on a TryHackMe web application lab.*

### Overview

Recruit is a TryHackMe room simulating a recruitment portal where HR staff manage candidate applications and admins oversee hiring decisions. The task: assess it like a real attacker and work from zero access to administrator.

The eventual chain:

```
Public log file → file inclusion bypass → HR credential → SQL injection → admin credential
```

No single step here is exotic. What made the box interesting is how three small, individually "medium severity" issues compounded into full compromise — a pattern that shows up constantly in real-world engagements.

### Recon

```
nmap -sC -sV -p 22,53,80 10.112.160.174
```

Three open ports: SSH (OpenSSH 8.2p1), DNS (BIND 9.16.1), and Apache 2.4.41 on Ubuntu. Nmap also flagged the `PHPSESSID` cookie as missing the `HttpOnly` flag — noted for later.

The app's own `sitemap.xml` was more useful than brute-forcing. It listed:

- `/api.php` — API docs
- `/file.php` — described in a comment as a "CV Retrieval Service"
- `/mail/` — listed with no further description
- `/dashboard.php`, `/logout.php` — authenticated pages

Gobuster, extended with `.php`, `.js`, and `.bak`, confirmed these plus `/config.php` (200, empty body) and `/phpmyadmin/`.

A Nikto scan run in parallel corroborated the manual findings independently: directory indexing on `/mail/`, `/config.php` flagged as a potential credential-bearing file, and five separate cookies (`PHPSESSID`, `phpMyAdmin`, `goto`, `back`, `pma_lang`) missing `HttpOnly`.

### Finding 1 — Information disclosure via exposed mail log

*CVSS 3.1: 5.3 (Medium) — AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N*

`/mail/` had directory indexing enabled, exposing a Postfix log and a plaintext email:

```
From: HR Team <hr@recruit.thm>
To: IT Support <it-support@recruit.thm>
Subject: Recruitment Portal Deployment Confirmation

...
- HR login credentials (username: hr) are currently stored in the application
  configuration file (config.php) for ease of access during
  the initial rollout phase.
- Administrator credentials are NOT stored in the application
  files and are securely maintained within the backend database.
```

This didn't hand over a password, but it did two things an attacker values: it confirmed an exploitable pattern (credentials sitting in a config file) and it pointed directly at the next target.

**Remediation:** disable directory indexing (`Options -Indexes` in Apache), and never route operational logs or internal email through a web-accessible path.

### Finding 2 — LFI via unvalidated URI scheme

*CVSS 3.1: 7.5 (High) — AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N*

`/file.php?cv=` is meant to serve candidate CVs by filename. Requesting `config.php` directly was blocked:

```
GET /file.php?cv=config.php
→ "Only local files are allowed"
```

That response implies the endpoint is specifically trying to restrict access to local files — but it's checking the wrong thing. It validates that the input isn't a remote URL, without validating the URI *scheme* itself. Wrapping the same filename as a `file://` URI slipped past the check:

```
GET /file.php?cv=file://config.php
```

This returned the raw PHP source of `config.php`:

```php
$HR_PASSWORD = '[REDACTED]';
```

This is a classic allow-list failure: the filter checked for "is this trying to reach outside the local filesystem," not "is this one of the files we intend to serve." A `file://` wrapper satisfies the first check while still resolving to an arbitrary local path.

**Remediation:** never pass user input into a file-path or URI resolver. Map CV requests to an opaque server-side ID (`cv=103`) that's looked up server-side, never a filename or path fragment.

With the HR password in hand, logging in confirmed working HR-level access to the portal.

### Finding 3 — SQL injection in dashboard search

*CVSS 3.1: 8.8 (High) — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N*

Authenticated as HR, the dashboard's candidate search was reachable at:

```
GET /dashboard.php?search=
```

Standard UNION-based testing confirmed the injection:

```sql
' ORDER BY 4;-- -
```
returned normally; `ORDER BY 5` broke the query, confirming the underlying SELECT returns exactly 4 columns.

```sql
' UNION SELECT 1,2,version(),group_concat(table_name)
  FROM information_schema.tables WHERE table_schema='recruit_db';-- -
```

This confirmed MySQL 8.0.33 and enumerated the database's tables. A follow-up query against `information_schema.columns` for the `users` table confirmed `username` and `password` fields, and the final payload dumped them directly:

```sql
' UNION SELECT 1,2,3,group_concat('username:',username,':','password:',password SEPARATOR '<br>')
  FROM users;-- -
```

Result: `admin:[REDACTED]`. Logging in with that credential provided full administrator access to the portal.

**Remediation:** parameterized queries / prepared statements, full stop. No amount of input sanitization substitutes for not concatenating user input into SQL. Least-privilege database accounts would also have limited how much `information_schema` exposure was available even if the injection existed.

### Finding 4 — Missing HttpOnly on session cookies

*CVSS 3.1: 4.3 (Medium) — AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N*

Flagged by both nmap and Nikto: `PHPSESSID` and four phpMyAdmin-related cookies are set without `HttpOnly`, meaning they're readable by client-side JavaScript. Low severity on its own (requires a separate XSS to matter), but it removes a layer of defense-in-depth that costs nothing to add.

**Remediation:** `Set-Cookie: PHPSESSID=...; HttpOnly; Secure; SameSite=Lax`.

### The chain, end to end

| Step | Finding | Access gained |
|---|---|---|
| 1 | Directory indexing on `/mail/` | Internal context, no credential yet |
| 2 | `file://` bypass on `/file.php?cv=` | HR credential (normal user) |
| 3 | SQL injection in dashboard search | Admin credential |
| 4 | Missing `HttpOnly` | Defense-in-depth gap (not directly chained) |

What stands out isn't any single vulnerability — none of these would make a CVSS 9+ on their own except the SQLi. It's that a low-severity misconfiguration (indexing) led straight to a medium one (the `file://` filter bypass), which led to a high one (SQLi with full data access). Attackers don't need one critical bug; they need a path.

### Takeaways

- **Allow-lists need to validate the thing you actually care about.** "Not a remote URL" and "a safe local filename" are different checks — Recruit's `file.php` only enforced the first.
- **Directory indexing is cheap to overlook and expensive when forgotten.** A single `Options -Indexes` line would have closed Finding 1 entirely.
- **Defense-in-depth matters even when it doesn't look exploitable in isolation.** `HttpOnly` wasn't part of this chain, but in a slightly different app it would have been.
