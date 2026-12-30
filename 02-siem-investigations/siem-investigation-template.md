# [Investigation Title] — SIEM Investigation Report

> **Status:** Draft template — replace all bracketed sections with verified findings and sanitized evidence from your completed lab before publishing. Do not claim unverified results.

## 1. Executive Summary

- **Scenario:** [Brief summary of the alert, investigation trigger, or lab objective.]
- **SIEM Platform:** [e.g., Splunk / Wazuh / Microsoft Sentinel / Elastic]
- **Key Findings:** [High-level verified summary distinguishing observed facts from assessments.]
- **Outcome / Disposition:** [True Positive / False Positive / Benign True Positive / Inconclusive — with brief justification.]

## 2. Scope and Environment

- **Source / Lab:** [e.g., TryHackMe / LetsDefend / Home Lab — clarify this is a training lab, not a production incident.]
- **Investigation Date:** [YYYY-MM-DD]
- **SIEM & Log Sources Reviewed:** [e.g., Windows Security Events, Sysmon, Firewall, Proxy, DNS, Auth logs.]
- **In-Scope Assets / Accounts:** [Hosts, users, IP ranges reviewed.]
- **Time Window Investigated:** [Start timestamp – End timestamp (UTC/local).]

### Dataset Separation

[State clearly if multiple datasets, scenarios, or date ranges are reviewed separately. Do not merge unrelated events into a single incident narrative.]

## 3. Methodology

1. [Alert triage and initial hypothesis formulation.]
2. [Scoped SIEM searches and query refinement.]
3. [Pivot and correlation using shared identifiers (e.g., `Logon ID`, `ProcessGuid`, `src_ip`, `user`, `session_id`).]
4. [Timeline reconstruction and evidence verification.]
5. [Assessment separating observed logs from analyst interpretation.]
6. [MITRE ATT&CK mapping, detection ideas, and gap analysis.]

## 4. Evidence

### 4.1 Alert Triage and Initial Signal

[Document the triggering alert/rule, severity, timestamp, affected host/user, and raw key fields.]

### 4.2 Authentication and Account Activity

[Document failed/successful logons, privilege changes, group membership updates, or anomalous auth sources.]

### 4.3 Endpoint and Process Activity

[Document suspicious process execution, command lines, parent-child chains, file writes, or persistence checks.]

### 4.4 Network, DNS, and Outbound Activity

[Document DNS queries, outbound connections, external IPs/domains, ports, protocols, and any enrichment results.]

### 4.5 Cross-Source Correlation

[Show how events from different log sources connect via shared fields—or clearly note where correlation is missing.]

## 5. SIEM Query Review

| # | Goal / Question | Platform & Query | Key Result Summary | Limitations / Notes |
| :- | :--- | :--- | :--- | :--- |
| 1 | [e.g., Filter failed logons] | `[SPL / KQL / Wazuh query]` | [Count / key values observed] | [e.g., time filter, missing fields] |
| 2 | [e.g., Pivot on source IP] | `[SPL / KQL / Wazuh query]` | [Count / key values observed] | [e.g., NAT or sampling limits] |
| 3 | [e.g., Trace process tree] | `[SPL / KQL / Wazuh query]` | [Count / key values observed] | [e.g., Sysmon coverage gap] |

## 6. Timeline

### [Scenario / Date — e.g., YYYY-MM-DD (UTC)]

| Timestamp | Log Source | Host / User | Event / Action | Evidence Ref |
| :--- | :--- | :--- | :--- | :--- |
| `[YYYY-MM-DD HH:MM:SS]` | `[Source]` | `[Host / User]` | `[Observed action]` | `[Img # / Query #]` |

## 7. Observed Evidence vs. Interpretation

| Observed Evidence (Directly in Logs) | Analyst Interpretation / Hypothesis | Confidence & Reasoning |
| :--- | :--- | :--- |
| [Exact log fact without speculation] | [What this may indicate] | [Low / Medium / High — why] |

## 8. MITRE ATT&CK Mapping

| Tactic | Technique ID & Name | Observed Behavior / Evidence | Notes |
| :--- | :--- | :--- | :--- |
| [e.g., Credential Access] | [e.g., T1110 — Brute Force] | [Behavior grounded in logs] | [Behavioral mapping only unless confirmed] |

## 9. SOC Detection Opportunities

1. **[Detection Idea 1]:** [Logic, target fields, threshold, and expected false-positive considerations.]
2. **[Detection Idea 2]:** [Logic, target fields, threshold, and expected false-positive considerations.]
3. **[Detection Idea 3]:** [Logic, target fields, threshold, and expected false-positive considerations.]

*Note: Clearly mark whether any proposed rule/query (SPL, KQL, Sigma, or Wazuh) was tested in a lab or remains an untested proposal.*

### Logging Prerequisites and Detection Gaps

- [Required log sources, Event IDs, audit policies, or field parsing needed for reliable detection.]
- [Observed blind spots or missing telemetry.]

## 10. Recommendations for a Real SOC Investigation

- **Containment / Triage:** [Immediate practical verification or containment steps.]
- **Scoping:** [Additional hosts, accounts, or time windows to check.]
- **Hardening / Monitoring:** [Preventive controls and telemetry improvements.]

## 11. Limitations

### Environment and Scope
- [Lab/training constraints, synthetic data, or lack of live production context.]

### Log Source and SIEM Limitations
- [Retention, missing fields, clock skew, or disabled audit categories.]

### Query and Correlation Limitations
- [Unindexed fields, incomplete joins, or missing identifiers.]

### Detection Limitations
- [Untested rule proposals or potential false positives.]

## 12. Conclusion

[Concise closing summary restating verified findings, remaining uncertainties, and key learning takeaways.]

## 13. Evidence Index

| File | Description | Notes |
| :--- | :--- | :--- |
| `images/01-[name].png` | [What the screenshot shows] | [Sanitized; no flags or sensitive data] |
