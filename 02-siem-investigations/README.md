# SIEM Investigations

This section documents practical alert triage, log searches, query writing, event correlation, and investigation notes using SIEM platforms from a SOC analyst perspective.

## Published investigation

- **AWS S3 Public Bucket Exposure & Unauthenticated Uploads (Splunk BOTS v3):** [`botsv3-aws-s3-public-bucket-investigation.md`](botsv3-aws-s3-public-bucket-investigation.md) — verified investigation against `index=botsv3` analyzing `frothlywebcode` ACL exposure and anonymous `REST.PUT.OBJECT` uploads, supported by **7 real Splunk screenshots** and verified SPL queries.

## Reusable template

- [`siem-investigation-template.md`](siem-investigation-template.md) — blank 13-section report template matching the structure of `01-windows-endpoint-analysis` for upcoming investigations.

## Key investigation outcomes

- Inventoried `263,400` AWS events across 11 sourcetypes in `index=botsv3` and profiled `912` S3 CloudTrail API calls.
- Identified two `PutBucketAcl` changes by `bstoll` on `frothlywebcode`, quantifying a **56-minute 8-second** public `READ`/`WRITE` exposure via `AllUsers`.
- Correlated CloudTrail ACL changes with S3 access logs confirming two anonymous uploads (`200`) during exposure and one denied anonymous attempt (`403`) after remediation.
- Documented verified SPL queries, observed-vs-interpretation separation, MITRE ATT&CK mapping, untested detection proposals, and investigation limitations.

## Skills demonstrated

Splunk SPL (`stats`, `spath`, `rex`, `eval`) · AWS CloudTrail & S3 access log triage · ACL misconfiguration analysis · Timeline reconstruction · Evidence vs. interpretation · MITRE ATT&CK mapping · Detection logic & gap analysis

## Investigation approach

1. Explain what log sources and queries were examined and how triage was scoped.
2. Separate directly observed events from analyst interpretation.
3. Correlate activity using appropriate identifiers where available.
4. State uncertainty, telemetry gaps, and investigation limitations clearly.
5. Propose practical detection ideas and follow-up steps without presenting untested rules as deployed controls.

## Scope

Only completed investigations with reviewed, sanitized evidence are published here. Screenshots containing challenge flags or sensitive information are excluded.
