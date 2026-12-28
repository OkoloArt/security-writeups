# Support Operations Panel: Chaining a Weak Password, a Forgeable Cookie, an IDOR, an LFI, and Command Injection to RCE

*A full attack-chain walkthrough from a TryHackMe web application lab — login page to arbitrary command execution.*

### Overview

Support Operations Panel simulates an internal IT helpdesk tool. The objective: compromise the application and achieve remote code execution.

The final chain:

```
Weak password + no rate limiting
  → forgeable role cookie (Helpdesk → IT)
  → IDOR identifies the admin account
  → LFI source disclosure leaks the admin credential
  → command injection in admin feature → RCE
```

What makes this box worth writing up isn't any single bug — the most severe one (command injection) was only reachable *because* four other, individually unremarkable issues lined up first.

### Recon

```
nmap -sC -sV -p 22,53,80 10.114.129.240
```

Apache 2.4.58, PHP 8.3.6, OpenSSH 9.6p1. Nikto and gobuster both flagged `PHPSESSID` missing `HttpOnly`, an exposed `/config.php` (200 response, empty body on direct request), directory indexing on `/includes/` and `/skins/`, and a publicly accessible `/info.php` running `phpinfo()`.

The `phpinfo()` page was worth reading in full rather than skimming past:

| Setting | Value | Why it matters |
|---|---|---|
| `allow_url_include` | Off | Classic RFI is dead on arrival |
| `disable_functions` | *(empty)* | Nothing stops `exec`/`system`/`shell_exec` if code execution is ever reached |
| `open_basedir` | Not set | No filesystem jail if LFI is achieved |
| `session.use_strict_mode` | Off | Server accepts attacker-supplied session IDs |

None of this is exploitable by itself. But `disable_functions` being empty is a detail worth remembering — it's the difference between "command injection" and "command injection that actually works."

`/config.php` returning a 200 with an empty body also stood out during this initial pass: it executes silently on direct request, giving no indication of its contents, but it was flagged as a file worth revisiting once a disclosure vector turned up.

### Finding 1 — No rate limiting, exposed corporate email

*CWE-307 / CWE-521 / CWE-200 — High*

The login page displayed a valid corporate email address (`help@support.thm`) in plaintext, and the login endpoint had no throttling, lockout, or CAPTCHA:

```
hydra -l help@support.thm -P rockyou.txt 10.114.129.240 http-post-form \
  "/index.php:email=^USER^&password=^PASS^:Invalid credentials" -t 20
```

A dictionary password was found in roughly 14 seconds, logging in with a "Helpdesk User" role.

**Fix:** rate-limit authentication attempts, lock accounts after repeated failures, and don't expose valid account identifiers — corporate email addresses included — on an unauthenticated page.

### Finding 2 — Authorization bypass via a client-trusted cookie

*CWE-565 / CWE-798 — Critical*

Successful login set two cookies: `PHPSESSID` and `isITUser`. The latter held an MD5 hash the server trusted at face value:

```php
if ($_COOKIE['isITUser'] === md5("true")) {
    // grant IT/admin access
}
```

Since the comparison value is a known, reversible hash, swapping the cookie manually escalated a Helpdesk session to IT-level access — no credential needed, just editing a header:

```
curl -s -b cookies.txt -b "isITUser=<md5('true')>" "http://10.114.129.240/api.php"
```

**Fix:** never use client-supplied values as the sole source of an authorization decision. Role and privilege should be derived server-side from the authenticated session, not read back from the client.

### Finding 3 — IDOR confirms the target account

*CWE-639 — High*

With forged IT access, `/api.php` exposed a `/user/<id>`-style endpoint with no ownership check:

```json
{
  "email": "specialadmin@support.thm",
  "2FA": false,
  "admin": true
}
```

This didn't yield a password — a dictionary attack against this account separately failed — but it confirmed exactly which account was worth targeting, ahead of actually having a way in as them. A useful reminder that recon value isn't limited to vulnerabilities that directly hand over a payload.

**Fix:** authorize every object access against the requesting user's actual permissions, not just whether they're authenticated.

### Finding 4 — LFI via `?skin=` discloses a hardcoded credential

*CWE-98 chained with CWE-540 / CWE-798 — Critical*

`config.php` had already surfaced during initial directory enumeration (gobuster) as a file of interest — a 200 response with an empty body, meaning it executes silently on direct request but gives no indication of its contents. It was a known target going into this phase, not a fallback.

The dashboard's theme selector took a `skin` parameter, included server-side as:

```php
include("skins/" . $_GET['skin'] . ".php");
```

Path traversal worked (`../` wasn't filtered), and pointing it at the already-identified target file returned source instead of silent execution:

```
?skin=../config
```

```php
$MASTER_PASSWORD = '[REDACTED]';
$SITE_NAME = 'support_portal';
```

That credential logged in directly as `specialadmin@support.thm` — the account already identified via the IDOR in Finding 3 — with full admin privileges. First flag captured.

**Fix:** never build an `include()` or file-read path from unsanitized user input. A file that "executes silently" on direct request can still disclose its source through an unrelated traversal sink elsewhere in the app.

### Finding 5 — OS command injection in an admin feature → RCE

*CWE-78 — Critical*

Logged in as admin, Burp traffic showed a background request:

```
sys=date+%2B%22%25H%3A%25M%3A%25S%22
```

Decoded: `date +"%H:%M:%S"`, passed straight into a shell call server-side. No filtering of shell metacharacters meant command chaining worked immediately:

```
sys=date;+cat+/home/ubuntu/user.txt
```

Both commands executed in sequence, returning the flag content in the response — full arbitrary command execution as the web server user, and the engagement's second objective.

This is exactly why the empty `disable_functions` setting from recon mattered: there was nothing server-side stopping the shell call from working once the injection point was found.

**Fix:** never concatenate user input into a shell command. Use language-level APIs instead of shelling out wherever possible; where a shell call is unavoidable, use strict allow-listing and pass arguments via an array/exec-family function that doesn't invoke a shell interpreter.

### The full chain

| Step | Finding | Severity | Access gained |
|---|---|---|---|
| 1 | No rate limiting + exposed corporate email | High | Helpdesk credential |
| 2 | Forgeable `isITUser` cookie | Critical | IT-level access |
| 3 | IDOR on `/api.php` | High | Confirmed admin target |
| 4 | LFI via `?skin=../config` | Critical (chained) | Admin credential |
| 5 | Command injection via `sys=` | Critical | RCE |

### Takeaways

- **Recon findings aren't one-and-done.** `config.php` showing up empty during initial enumeration wasn't a dead end — it was a target to come back to once a disclosure vector (`?skin=`) was found later.
- **Client-side trust is still the easiest privilege escalation there is.** A role flag the server doesn't re-validate is functionally the same as no access control at all.
- **Enumerate again after every privilege gain.** The RCE sink was invisible pre-admin — it only showed up in traffic once admin access was reached.
- **Severity ratings describe a bug in isolation; they don't describe a chain.** The command injection was the technically worst bug, but it was unreachable without everything before it.
