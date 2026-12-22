# 🛡️ SAST Vulnerability Assessment: OWASP Juice Shop with Snyk Code

> **Lab 2 Assignment Report** — Static Application Security Testing (SAST), Severity Triage, True Positive Verification, and Source Code Remediation Analysis of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop).

![SAST](https://img.shields.io/badge/SAST-Snyk%20Code-4C4A73?style=flat-square&logo=snyk&logoColor=white)
![Target](https://img.shields.io/badge/Target-OWASP%20Juice%20Shop-E03C31?style=flat-square&logo=owasp&logoColor=white)
![Issues Found](https://img.shields.io/badge/Open%20Issues-336-orange?style=flat-square)
![High Severity](https://img.shields.io/badge/High%20Severity-27-red?style=flat-square)

## 👨‍💻 Author & Lab Details

| Attribute | Details |
| :--- | :--- |
| **Submitted By** | Shoeb Mahfuz |
| **Student ID** | 60046 |
| **Institution** | University of Dhaka — PMICS |
| **Course** | CSE 803: Software Security |
| **SAST Engine** | Snyk Code (`v1.1309.0`) |
| **Snyk Organization** | `arnobshoeb` |
| **Date** | 26 November 2026 |

---

## 📌 Project Overview

Rather than sending live traffic to a running server (DAST), **Static Application Security Testing (SAST)** inspects source code directly to trace how untrusted user input flows into sensitive sinks. In this lab, I cloned OWASP Juice Shop locally, ran a comprehensive Snyk Code scan, triaged the findings, verified a genuine **True Positive**, and implemented a secure code fix for a high-severity **SQL Injection** vulnerability.

---

## 📊 Executive Summary & Severity Breakdown

Running `snyk code test --json-file-output=snyk_code.json` identified **336 open issues** (0 ignored):

| Severity | Count | Share (%) | Triage Meaning |
| :--- | :---: | :---: | :--- |
| **Critical** | `0` | `0.0%` | No issues flagged at the Critical threshold. |
| **High** | `27` | `8.0%` | **Top Priority** — Exploitable SQLi, SSRF, XSS, and hardcoded JWT secrets. |
| **Medium** | `31` | `9.2%` | Missing rate limiting, DOM XSS via browser storage, hardcoded model passwords. |
| **Low** | `278` | `82.7%` | Primarily test-suite findings (cleartext HTTP test servers, dummy passwords). |
| **Total** | **`336`** | **`100.0%`** | All findings open (`0` ignored). |

---

## 🔥 Top 5 High-Severity Vulnerabilities Identified

1. **SQL Injection** — `routes/login.ts` (Line 34)
   - *Flaw:* Raw interpolation of `req.body.email` and `req.body.password` into a SQL query string.
   - *Impact:* Full authentication bypass and administrative account takeover.

2. **SQL Injection** — `routes/search.ts` (Line 23)
   - *Flaw:* Unsanitized `req.query.q` embedded directly into a SQL `LIKE` clause.
   - *Impact:* UNION-based SQLi to exfiltrate sensitive database tables and credentials.

3. **Server-Side Request Forgery (SSRF)** — `routes/profileImageUrlUpload.ts` (Line 24)
   - *Flaw:* Unvalidated `req.body.imageUrl` passed straight into Node's `fetch()`.
   - *Impact:* Internal network pivoting, port scanning, and cloud metadata access (`169.254.169.254`).

4. **Cross-Site Scripting (XSS)** — `routes/userProfile.ts` (Line 101)
   - *Flaw:* Unsanitized cookie input rendered into HTML via `res.send()` without encoding.
   - *Impact:* Session hijacking, token theft, and arbitrary script execution in victims' browsers.

5. **Hardcoded Non-Cryptographic Secret** — `lib/insecurity.ts` (Line 52)
   - *Flaw:* Static secret string hardcoded for `express-jwt` token verification.
   - *Impact:* Token forgery for arbitrary user roles and privilege escalation.

---

## 🔍 True Positive Verification: SSRF

To confirm the scan results represent real, exploitable bugs rather than test noise, I manually traced the **SSRF** finding (`95574c06-5cca-47da-bad3-6df7e3e28c54`):

- **Location:** `routes/profileImageUrlUpload.ts` (Line 24)
- **Taint Flow:** `req.body.imageUrl` (user POST input) $\rightarrow$ `fetch(url)` (server-side request)
- **Verification:** Active Express route handler for logged-in users updating avatars. Performs **zero** protocol validation, domain allowlisting, or private IP blocking (e.g., `127.0.0.1`, `localhost`, `169.254.169.254`).

```typescript
const url = req.body.imageUrl
// ...
const response = await fetch(url) // Line 24: Unvalidated user URL executed by server
```

---

## 🛠️ Remediation Case Study: SQL Injection (`routes/login.ts`)

### 💥 Exploitation Scenario
Submitting `{"email": "admin@juice-sh.op'--", "password": "test"}` to `/rest/user/login` closes the SQL string literal early and comments out the password check, returning the admin record and a valid JWT session token.

### ❌ Before Fix (Vulnerable)
```typescript
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
  { model: UserModel, plain: true }
)
```

### ✅ After Fix (Parameterized Query)
```typescript
import { QueryTypes } from 'sequelize'

const email = typeof req.body.email === 'string' ? req.body.email.trim() : ''
const passwordHash = security.hash(typeof req.body.password === 'string' ? req.body.password : '')

models.sequelize.query(
  'SELECT * FROM Users WHERE email = :email AND password = :password AND deletedAt IS NULL',
  {
    replacements: { email, password: passwordHash },
    model: UserModel,
    plain: true,
    type: QueryTypes.SELECT
  }
)
```

> **Why it works:** Named placeholders (`:email`, `:password`) ensure the database driver treats user input strictly as literal data, neutralizing quotes and SQL comment syntax. Pair this with upgrading password hashing from unsalted MD5 to **bcrypt** or **Argon2id**.

---

## 📸 Screenshots & Evidence Log

Below are the captured screenshots documenting the setup, Snyk Code configuration, scan execution, and HTML report generation. *(Place your screenshot files inside an `images/` folder matching the filenames below.)*

### 1. Repository Setup & Dependency Installation
Cloning OWASP Juice Shop into the local workspace and installing dependencies via `npm install` (`npm v11.20.0`, `git v2.56.1`).
![Figure 1: Repository Setup and Dependency Installation](images/fig1-repo-setup.png)

### 2. Snyk CLI Installation & Authentication
Installing `snyk` (`v1.1309.0`) and `snyk-to-html` globally and authenticating the terminal session via `snyk auth`.
![Figure 2: Snyk CLI Installation and Account Authentication](images/fig2-snyk-cli-auth.png)

### 3. Enabling Snyk Code in Organization Settings
Activating Snyk Code static analysis for organization **`arnobshoeb`** in the Snyk web dashboard.
![Figure 3: Enabling Snyk Code in Snyk Organization Settings](images/fig3-enable-snyk-code.png)

### 4. Snyk Code Scan Execution & Summary Results
Running `snyk code test --json-file-output=snyk_code.json`, detecting **336 open issues** (`27 High`, `31 Medium`, `278 Low`).
![Figure 4: Snyk Code Scan Execution and Summary Results](images/fig4-snyk-scan-results.png)

### 5. Exporting Findings & Viewing HTML Report
Converting JSON results with `snyk-to-html` and opening `snyk_report.html` in the browser to inspect data flows and fix analysis.
![Figure 5: Exporting Scan Findings to HTML Report](images/fig5-snyk-html-report.png)

---

## 🚀 How to Reproduce This Scan

```bash
# 1. Clone OWASP Juice Shop
git clone https://github.com/juice-shop/juice-shop.git --depth 1
cd juice-shop
npm install

# 2. Install Snyk CLI & HTML Reporter globally
npm install -g snyk snyk-to-html
snyk auth

# 3. Run Snyk Code (Ensure Snyk Code is enabled in your Snyk Org settings)
snyk code test --json-file-output=snyk_code.json

# 4. Generate standalone HTML report
snyk-to-html -i snyk_code.json -o snyk_report.html
```

---

## 📂 Repository Contents

```text
├── images/
│   ├── fig1-repo-setup.png                 # Figure 1: Repo clone & npm install
│   ├── fig2-snyk-cli-auth.png              # Figure 2: Snyk CLI & authentication
│   ├── fig3-enable-snyk-code.png           # Figure 3: Snyk Code org setting
│   ├── fig4-snyk-scan-results.png          # Figure 4: Snyk Code scan summary
│   └── fig5-snyk-html-report.png           # Figure 5: HTML report output
├── SAST_Report_Shoeb_Mahfuz_60046-v2.pdf   # Full academic lab report
├── snyk_code.json                          # Raw JSON output from Snyk Code CLI
├── snyk_report.html                        # Standalone HTML vulnerability snapshot
└── README.md                               # Project documentation
```

---

## ⚠️ Disclaimer

This assessment was performed strictly for educational purposes as part of the **CSE 803: Software Security** course at the University of Dhaka, using the intentionally vulnerable **OWASP Juice Shop** application in an isolated local environment.
