# Case Study CS-01: Microsoft Entra ID Cross-Signal Account Takeover (Impossible Travel + Inbox Persistence)

> **Lab Scope & Sanitization Notice:** All tenant domains (`contoso.example`), user accounts (`victim@contoso.example`, `finance@contoso.example`), and sample IPs (`1.1.1.1`, `2.2.2.2` test fixture strings) originate strictly from sanitized synthetic fixtures in `tests/data/`.

---

## 1. Executive Summary

This case study reproduces a multi-signal Microsoft Entra ID compromise where an attacker authenticates successfully from an anomalous geography (`SI004` Impossible Travel / `MITRE ATT&CK T1078`) and immediately establishes covert persistence using external email forwarding (`IR001` / `T1114.003`) and invoice-hiding deletion rules (`IR003` / `T1564.008`). By correlating sign-in detections (`SI*`) with mailbox rule detections (`IR*`), `EntraHunt` automatically escalates the incident to **Critical (`COR001`)**, whereas single-signal alerts often drown in travel noise.

---

## 2. Lab & Architecture Flow

```mermaid
flowchart LR
    FIX["Sanitized Fixtures\ntests/data/signins.json & inboxrules.json"] -->|Normalize| NORM["EntraHunt/Private/Normalize.ps1"]
    NORM -->|Pure Functions| DET["EntraHunt/Private/Detect.ps1\nSI003, SI004, IR001, IR003"]
    DET -->|Principal Match SI* + IR*| COR["Cross-Signal Engine COR001\nCritical Severity"]
    COR -->|Regex PII Masking| TRIAGE["Optional AI Triage\nClaude / Local Ollama"]
    COR -->|Markdown / HTML / JSON| REP["Export-EntraReport"]
```

---

## 3. Emulation & Synthetic Telemetry

Executed in Pester unit test scope without live tenant calls (`tests/EntraHunt.Tests.ps1`):

**Sign-in events (`tests/data/signins.json`):**

```json
[
  { "id": "4", "createdDateTime": "2026-10-04T02:50:58Z", "userPrincipalName": "victim@contoso.example", "ipAddress": "1.1.1.1", "status": { "errorCode": 0 }, "location": { "countryOrRegion": "US" } },
  { "id": "5", "createdDateTime": "2026-10-04T02:52:58Z", "userPrincipalName": "victim@contoso.example", "ipAddress": "2.2.2.2", "status": { "errorCode": 0 }, "location": { "countryOrRegion": "RU" } }
]
```

**Mailbox persistence rules (`tests/data/inboxrules.json`):**

```json
[
  {
    "id": "u1",
    "userPrincipalName": "victim@contoso.example",
    "rules": [
      {
        "id": "r1", "displayName": "ForwardingRule", "isEnabled": true,
        "actions": { "forwardTo": [{ "emailAddress": { "address": "attacker@gmail.com" } }] }
      }
    ]
  },
  {
    "id": "u3",
    "userPrincipalName": "finance@contoso.example",
    "rules": [
      {
        "id": "r2", "displayName": "HideInvoices", "isEnabled": true,
        "conditions": { "subjectContains": ["invoice"] },
        "actions": { "delete": true }
      }
    ]
  }
]
```

---

## 4. Detection Logic & False-Positive Tuning

Thresholds are externalized in `EntraHunt/Data/detections.psd1` and evaluated by pure functions in `EntraHunt/Private/Detect.ps1`:

1. **`SI003` (`Test-SuccessAfterFailure`) & `SI006` (`Test-MFAFatigue`):**
   * Explicitly decouples error code `500121` (MFA denied push) from generic sign-in failures so MFA fatigue campaigns (`>= 5` denials within `30m` followed by approval within `30m` lookahead) trigger **Critical** (`T1621`) instead of getting diluted inside password-guess counters.
2. **`SI004` (`Test-ImpossibleTravel`):**
   * Flags distinct countries inside `WindowHours = 2`. By itself, impossible travel often triggers false positives on corporate VPN split-tunnels or mobile roaming; therefore standalone travel logs remain `High` unless paired via **`COR001` (`Test-CrossSignalCorrelation`)** with suspicious inbox/OAuth activity.
3. **`IR001` (`Test-ExternalForwarding`) & `IR003` (`Test-FinancialRule`):**
   * Evaluates enabled rules forwarding outside `-OrgDomain`, excluding whitelisted partner domains in `AllowedForwardDomains`.
   * Checks destructive rules (`DeleteForever`, `DeleteTemp`, or `MoveToFolder` + `MarkAsRead`) targeting `FinancialKeywords` (`invoice`, `payment`, `transfer`, `wire`, `bank`, `payroll`, `remittance`), or blind conditionless deletion rules.

---

## 5. Remediation & Privacy Controls

1. **Identity Containment:** Revoke Entra ID refresh tokens (`Revoke-MgUserSignInSession`), disable compromised `victim@contoso.example` session, and remove malicious forwarding rule `r1`.
2. **PII Protection Before External Triage (`Private/AIHelpers.ps1`):** Email addresses, UPNs, and IP addresses are pseudonymized via regex tokens before optional LLM triage so raw PII is never transmitted outside the analyst boundary (**ISO/IEC 27001:2022 A.8.11** / **LOPDP Art. 40**).
3. **Audit Verification:** Run `Invoke-Pester tests/EntraHunt.Tests.ps1` (executed automatically in `.github/workflows/ci.yml`) after any threshold edit to prevent regression.
