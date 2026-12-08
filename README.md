<div align="center">

# ParamPhantom

**Hidden parameter discovery and JSON mass-assignment testing with batch guessing and bisection.**

[![build](https://github.com/BegdeBekir/ParamPhantom/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ParamPhantom/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ParamPhantom?label=release&color=orange)](https://github.com/BegdeBekir/ParamPhantom/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

ParamPhantom finds **parameters the application accepts but never shows you** — debug switches, legacy options,
model fields — by sending them in large batches with unique values and bisecting any behaviour change down to the responsible
name. It also tests **JSON mass assignment** (`isAdmin`, `role`, `price`, `owner_id` …).

## Features

- **Batch guessing**: up to hundreds of names per request; 369 names typically need ~25 requests.
- **Unique values** per parameter (`<prefix>0001z`, `…0002z`) — a reflection identifies the parameter instantly.
- **Bisection** for non-reflected behaviour changes (status, length, body similarity vs a two-sample stable baseline).
- Locations: **query string**, **form body**, **JSON body**.
- **Mass assignment** test with 28 privileged fields (`role`, `isAdmin`, `admin`, `verified`, `balance`, `price`, `owner_id`, `tenant_id` …) — flagged when the
  response **adopts the injected value** (e.g. `"role":"user"` → `"role":"admin"`, even in nested objects), when a new field is echoed back, or when the behaviour changes.
- Built-in wordlist + **custom wordlist** loader; per-run request budget.
- **Server-side parameter pollution** (new in 1.4): for every query / body parameter, the value is sent with `&zp…=1` and with `#junk` appended (URL-encoded, so the front-end decodes them into the *internal* API call). It is reported when the injected name shows up in the response (the internal API complained about it) or when `#` truncates the internal request (`value#junk` behaves like `value` while `valuejunk` does not). All three requests are attached as evidence.
- **Hidden request header discovery** (new in 1.2): 83 built-in headers (`X-Debug`, `X-Api-Version`, `X-Original-URL`, `X-Forwarded-*`, `X-Internal`, …) plus your own wordlist, guessed in batches with the same binary-search engine as parameters.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

Param Miner is the reference tool for hidden parameters and cache keys. ParamPhantom is a lighter, interactive alternative with a different emphasis:

- **Mass assignment testing** of privileged JSON / form fields (`role`, `isAdmin`, `price`, `owner_id` …), which Param Miner does not do.
- **Unique value per guessed name**, so a reflected parameter is identified without bisection; bisection for behaviour changes.
- **Server-side parameter pollution** (`#` truncation and injected `&` parameters reaching an internal API).
- **Hidden request headers** with your own wordlists, results in a table with reports.

## How it works

Two identical baseline requests establish what "normal" looks like (and whether the endpoint is stable). Each batch is
compared with the baseline: reflections of a unique value name the parameter directly; other differences cause the batch to be split
in half recursively until single parameters remain.

## Installation

### Prebuilt JAR (recommended)

1. Download **`ParamPhantom.jar`** from the [latest release](https://github.com/BegdeBekir/ParamPhantom/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ParamPhantom** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

Right-click a request → **ParamPhantom: guess hidden query / body / JSON parameters**, **ParamPhantom: test JSON mass assignment** or **ParamPhantom: test server-side parameter pollution (# and & in values)**. Results appear in the **ParamPhantom** tab.

## Settings

| Setting | Description |
|---|---|
| Params per request | Batch size (query strings are capped at 60 to avoid URL limits) |
| Max requests per run | Budget per run |
| Load custom wordlist | Adds your names to the built-in list |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Hidden parameter discovered: *name* | Low |
| Possible mass assignment: *field* | Medium (Tentative) |
| Hidden header discovered | Information–Low |
| Server-side parameter pollution: *name* | Medium (Firm) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ParamPhantom tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/ParamPhantom.jar`.

```bash
git clone https://github.com/BegdeBekir/ParamPhantom.git
cd ParamPhantom
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ParamPhantom.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.paramphantom` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ParamPhantom/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/paramphantom/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| **ParamPhantom** (this one) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
