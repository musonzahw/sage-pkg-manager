# Legal & Compliance Policies — Sage Package Manager

**Owner:** Witness Musonza (Creative Sage)  
**Repository:** `https://github.com/musonzahw/sage`  
**Contact:** `sagetechzw@gmail.com`  
**Effective Date:** December 3, 2026

---

## Cookie & Local Storage Policy

### 1. Overview
Sage Package Manager ("Sage") follows strict data-minimization practices. The Web Workbench does **not** set third-party advertising cookies, behavioral tracking scripts, or cross-site marketing analytics cookies.

Registry authentication tokens (`_authToken`) are **never** written to browser cookies or `localStorage`.

### 2. Storage & Cookie Inventory

| Identifier | Mechanism | Category | Retention | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `sage.storage.consent` | `localStorage` | Strictly Necessary | Until cleared | Records whether optional functional CLI history persistence is enabled. |
| `sage.cli.history` | `localStorage` | Functional (Optional) | Up to 100 entries | Stores recent commands typed in the Web Workbench terminal for arrow-key recall. |
| Host / Proxy Session | HTTP Cookie | Strictly Necessary | Session | Set only by hosting edge infrastructure/proxies (if deployed remotely) for transport routing and security. |

### 3. Managing Preferences & Your Rights
Users may disable functional storage or clear stored command history at any time from the **Cookie Policy** view in the Web Workbench footer, or via browser site-data controls. No personal data is sold or shared with third-party advertisers (GDPR / ePrivacy / CCPA).

---

## Terms and Conditions

### 1. Acceptance & Ownership
By using the Sage Package Manager CLI (`sage-pm`), GitHub Actions gate, or Web Workbench, you agree to these Terms. Sage is the property of **Witness Musonza (Creative Sage)**.

### 2. Open-Source License
The Sage source code is licensed under the **MIT License** (`LICENSE`). Redistribution and modification are permitted under MIT terms provided copyright and permission notices are preserved.

### 3. Acceptable Use & Package Security
- You are responsible for reviewing package licenses, provenance, and lifecycle build scripts (`trustedDependencies` / `sage approve-builds`) before executing third-party code.
- You are responsible for safeguarding private `.npmrc` credentials and registry 2FA tokens.
- You agree to comply with upstream registry terms (including `registry.npmjs.org`) and not use Sage for abusive automated traffic or distributing malicious packages.

### 4. Supply-Chain Tools Disclaimer
`sage gate`, `sage audit`, and `sage verify-provenance` provide engineering checks over lockfiles, SPDX metadata, and upstream advisory/provenance data, and do not constitute formal legal certification.

### 5. Limitation of Liability
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. IN NO EVENT SHALL WITNESS MUSONZA (CREATIVE SAGE) OR CONTRIBUTORS BE LIABLE FOR ANY DAMAGES OR CLAIMS ARISING FROM USE OF THE SOFTWARE.

### 6. Contact
For legal, compliance, or privacy inquiries, contact `sagetechzw@gmail.com`.
