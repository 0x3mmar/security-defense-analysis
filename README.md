# Security Defense & Analysis Portfolio

A hands-on cybersecurity portfolio documenting evidence-based investigations in **Security Operations (SOC)**, Windows endpoint telemetry, and SIEM analysis.

> **Status:** Active portfolio with **2 published investigations** (`01-windows-endpoint-analysis` and `02-siem-investigations`). All published reports distinguish observed log evidence from analyst interpretation and rely strictly on reviewed, sanitized artifacts.

## Published Investigations

| Folder | Investigation | Dataset / Source | Focus |
| :--- | :--- | :--- | :--- |
| [`01-windows-endpoint-analysis`](01-windows-endpoint-analysis) | [`windows-logging-for-soc-investigation.md`](01-windows-endpoint-analysis/windows-logging-for-soc-investigation.md) | TryHackMe guided lab (separate Security & Sysmon datasets) | Windows Security logs, `Logon ID` correlation, Sysmon (`1`, `3`, `11`, `15`, `22`), PowerShell history |
| [`02-siem-investigations`](02-siem-investigations) | [`botsv3-aws-s3-public-bucket-investigation.md`](02-siem-investigations/botsv3-aws-s3-public-bucket-investigation.md) | Splunk **BOTS v3** (`index=botsv3`) | AWS CloudTrail (`PutBucketAcl`), S3 access logs, `AllUsers` exposure, anonymous `REST.PUT.OBJECT` uploads |

*A reusable 13-section blank report template is also maintained in [`02-siem-investigations/siem-investigation-template.md`](02-siem-investigations/siem-investigation-template.md).*

## Tools & Telemetry Used in Published Work

- **SIEM & Querying:** Splunk Enterprise (`SPL`: `stats`, `spath`, `rex`, `eval`)
- **Endpoint Telemetry:** Windows Security Event Log, Sysmon, PowerShell history
- **Cloud Telemetry:** AWS CloudTrail, AWS S3 Server Access Logs
- **Analysis Frameworks:** MITRE ATT&CK behavioral mapping, Sentinel KQL & Splunk SPL detection proposals (clearly marked as untested)

## Documentation Standard

Published investigations follow a consistent 13-section, evidence-first structure:
1. Executive Summary
2. Scope and Environment (including explicit dataset separation where applicable)
3. Methodology
4. Evidence (with sanitized screenshots)
5. Query / Artifact Review
6. Timeline
7. Observed Evidence vs. Interpretation
8. MITRE ATT&CK Mapping
9. SOC Detection Opportunities & Logging Prerequisites
10. Recommendations for a Real SOC Investigation
11. Limitations
12. Conclusion
13. Evidence Index

## Evidence & Safety

- No passwords, API keys, access tokens, or personal data.
- No confidential employer, client, or third-party information.
- Screenshots and logs are sanitized before publication (no challenge flags or sensitive identifiers).
- Findings clearly separate directly observed events from hypotheses and unverified indicators.

## License

This repository is licensed under the [MIT License](LICENSE).

## About

Maintained as a practical SOC and blue-team portfolio by **Ammar Alharbi** (`0x3mmar`, Cybersecurity graduate) to demonstrate documented, reproducible hands-on investigation work.
