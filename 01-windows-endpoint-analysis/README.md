# Windows Endpoint Analysis

This section contains practical investigations of Windows endpoint activity from a SOC analyst perspective.

## Published investigation

### [Windows Logging for SOC Investigation](windows-logging-for-soc-investigation.md)

A TryHackMe guided lab report covering:

- **Windows Security logs:** failed and successful logons, Remote Desktop activity, local account creation, and group membership changes.
- **Sysmon:** process creation, Zone.Identifier metadata, Startup-folder file creation, DNS queries, and outbound network activity.
- **PowerShell history:** recorded commands reviewed as supporting context, with execution and intent limitations clearly stated.
- **SOC analysis:** evidence-based interpretation, MITRE ATT&CK behavioural mapping, detection opportunities, investigation recommendations, and limitations.

**Evidence:** [Open the screenshots folder](images/).

> **Important scope note:** The Security and Sysmon datasets have different dates and user contexts. The report treats them as separate scenarios and does not claim they are one incident. This was a guided training lab using sample data, not a production incident response.

## Key investigation outcomes

- Correlated a RemoteInteractive Administrator logon with subsequent local account creation and three local group additions using the shared **Logon ID**.
- Examined a separate Sysmon process sequence involving executable launch, Startup-folder file creation, DNS activity, WMIC domain discovery, and an outbound TCP connection.
- Distinguished confirmed event records from hypotheses; malware, successful persistence, and command-and-control activity were **not** claimed as proven.
- Documented practical SOC follow-up actions and example Sentinel KQL detection logic. The proposed detections were not deployed or tested in a live environment.

## Skills demonstrated

Windows Event Log analysis · Sysmon investigation · Logon ID and ProcessGuid correlation · Authentication and account-management review · MITRE ATT&CK mapping · Detection logic development · Evidence handling and limitations.

## Investigation approach

Reports in this section aim to:

1. Explain what was examined and how.
2. Separate directly observed events from analyst interpretation.
3. Correlate activity using relevant identifiers such as Logon ID and Sysmon ProcessGuid where available.
4. State uncertainty, data gaps, and investigation limitations.
5. Suggest practical SOC detections and follow-up steps without presenting untested ideas as implemented controls.

## Scope

Only completed work with reviewed evidence is listed here. Screenshots that contain challenge flags or other sensitive information are excluded from published reports.
