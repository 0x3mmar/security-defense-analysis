# Windows Logging for SOC Investigation

**Platform:** TryHackMe — [Windows Logging for SOC](https://tryhackme.com/room/windowsloggingforsoc)  
**Type:** Guided training lab with sample data  
**Focus:** Windows Security Event Log, Sysmon, and PowerShell history analysis from a SOC analyst perspective

## Executive Summary

This investigation reviewed Windows Security events, Sysmon telemetry, and PowerShell console history from the lab environment. The Security log contained a short burst of failed network logons against multiple accounts, a successful Type 3 Administrator logon record displaying the same timestamp as the final failed attempt, and a separate Remote Desktop logon. The Remote Desktop logon ID was associated with the creation of a local account named `svc_sysrestore` and its addition to three local groups, including Backup Operators and Remote Desktop Users.

A separate Sysmon dataset recorded a browser-associated file stream for `ckjg.exe`, execution of that file by `explorer.exe`, creation of a `.url` file in the user's Startup folder, DNS queries, a WMIC domain query, and an outbound connection to port `7777`. These events are suspicious when considered together, but the available evidence does not establish the file's true purpose, successful persistence, command-and-control activity, or compromise.

The Security and Sysmon datasets have different dates and user contexts. They are treated as separate scenarios and are not presented as one incident. PowerShell history provides additional command context, but it has no per-command timestamps or execution results.

**Overall assessment:** The lab contains several behaviours that warrant investigation in a real SOC environment. The evidence supports identifying suspicious activity and proposing follow-up checks; it does not support a definitive attribution or a confirmed-malware conclusion.

## Scope and Environment

- Reviewed sources:
  - `Practice-Security.evtx`
  - `Practice-Sysmon.evtx`
  - PowerShell `ConsoleHost_history.txt` files shown in the lab
- Analysis platform: Windows Event Viewer and PowerShell in the provided Windows lab VM.
- Access method: Kali Linux was used to connect to the TryHackMe environment; event review was performed inside the Windows VM.
- Scope was limited to the records and user histories examined during the guided room.

### Dataset separation

The Security dataset is dated **17 May 2025** and uses the time displayed by Event Viewer. The Sysmon dataset is dated **18 May 2025** and records `UtcTime` values. The datasets also contain different account and process contexts. No evidence was identified that links them to the same host activity or incident timeline. They are therefore analysed independently.

## Methodology

I followed the room's task sequence and used event fields to pivot between related records.

| Area | Method |
|---|---|
| Security logons | Filtered Event ID `4625` for failed logons and `4624` for successful logons. Reviewed Logon Type, target account, workstation, source address, and Logon ID. |
| Account management | Reviewed Event IDs `4720` and `4732`. Compared the Subject Logon ID in account-change events with the relevant successful logon session. |
| Sysmon process activity | Reviewed Event ID `1` to identify process creation, image path, user, parent process, command line, and available hashes. |
| Download-related metadata | Reviewed Event ID `15` for the `Zone.Identifier` alternate data stream and its recorded zone and source metadata. |
| File and network activity | Used Event IDs `11`, `3`, and `22` to examine file creation, network connections, and DNS queries associated with the process. |
| PowerShell history | Read the available `ConsoleHost_history.txt` content to identify recorded commands. Treated history as command context, not proof of successful execution or intent. |

For Security events, the Logon ID was used to associate actions with a logon session. For Sysmon events, ProcessId and ParentProcessId were used as pivots where the records supported that relationship. Process IDs can be reused; a ProcessGuid is preferable for robust Sysmon correlation when available.

## Evidence

### 1. Security log: failed and successful logons

The Security log contained **14 failed Type 3 logon events** from the same source workstation (`b1465f`) between **10:53:26 PM and 10:53:30 PM on 17 May 2025**. The attempts targeted five accounts, with two or three attempts per account. The reviewed records included attempts against `thmadmin` and `Administrator`.

The screenshots show individual records, not the complete set of 14 events. The total count and account distribution came from the wider filtering and review performed in the lab.

- **Figure 1 — Failed logon for `thmadmin`:** Event ID `4625`, Logon Type `3`, recorded at 10:53:26 PM. The failure status indicates an unknown user name or bad password.

![Figure 1 — Failed Type 3 logon for thmadmin](images/01-failed-logons.png)
- **Figure 2 — Failed network logon:** Event ID `4625`, Logon Type `3`, for `Administrator`, recorded at 10:53:30 PM.

![Figure 2 — Failed Type 3 Administrator logon](images/02-failed-logons.png)
- **Figure 3 — Successful network logon:** Event ID `4624`, Logon Type `3`, for `Administrator`, displaying 10:53:30 PM in Event Viewer. This is a separate successful network logon record.

![Figure 3 — Successful Type 3 Administrator logon](images/03-successful-network-logon.png)
- **Figure 4 — Successful Remote Desktop logon:** Event ID `4624`, Logon Type `10`, for `Administrator`, recorded at 10:53:41 PM. Its Logon ID is `0x183C36D`.

![Figure 4 — Successful Type 10 Remote Desktop logon](images/04-rdp-logon-type10.png)

Figures 1 and 2 show separate failed Type 3 logon records. Figure 3 shows a successful Type 3 network logon with the same displayed timestamp as the final failed attempt in Figure 2 (10:53:30 PM). The available screenshot does not establish the order of those two records or prove a causal relationship. The Type 3 and Type 10 events also have different Logon IDs and must not be treated as the same logon session.

Logon Type `3` represents a network logon and does not, by itself, prove that the connection used RDP. The Type `10` event is the record that identifies a RemoteInteractive logon.

### 2. Security log: account creation and group changes

At **10:54:58 PM**, Event ID `4720` recorded the creation of a local account named `svc_sysrestore`. The event's Subject Logon ID was `0x183C36D`, matching the Type 10 Remote Desktop logon in Figure 4.

The same Subject Logon ID appeared in three Event ID `4732` records:

| Time | Event | Group |
|---|---|---|
| 10:54:59 PM | `4732` | Users |
| 10:55:12 PM | `4732` | Backup Operators |
| 10:55:24 PM | `4732` | Remote Desktop Users |

- **Figure 5 — Event 4720:** Creation of `svc_sysrestore`.

![Figure 5 — Event 4720 local account creation](images/05-account-changes-4720.png)
- **Figure 6 — Event 4732:** Addition to the local Users group.

![Figure 6 — Event 4732 addition to Users](images/06-account-changes-4732.png)
- **Figure 7 — Event 4732:** Addition to Backup Operators.

![Figure 7 — Event 4732 addition to Backup Operators](images/07-account-changes-4732.png)
- **Figure 8 — Event 4732:** Addition to Remote Desktop Users.

![Figure 8 — Event 4732 addition to Remote Desktop Users](images/08-account-changes-4732.png)

The matching Subject Logon ID provides evidence that these account-management events were performed in the context of the same logon session represented by the Type 10 event. It does not identify the human operator or establish whether the actions were authorised. The account's later use was not established in the reviewed Security records.

### 3. Sysmon: file metadata and process execution

The Sysmon dataset recorded a browser-associated file stream for:

`C:\Users\sarah.miller\Downloads\ckjg.exe`

At **16:07:38 UTC on 18 May 2025**, Event ID `15` recorded creation of the `Zone.Identifier` alternate data stream associated with that path. The event's `Image` field identifies `chrome.exe` as the process associated with stream creation. It included `ZoneId=3` and recorded the HostUrl `hxxp://gettsveriff[.]com/bgj3/ckjg.exe` (defanged). This metadata is consistent with a file carrying Mark-of-the-Web information from an Internet zone.

**Important interpretation:** Event ID `15` records creation of a named data stream; it is not, by itself, proof that the executable was downloaded successfully, is malicious, or was executed. The HostUrl is an observed event value, not an independently validated download source or a verified reputation finding.

At **16:08:43 UTC**, Event ID `1` recorded `ckjg.exe` starting under the `sarah.miller` account. The parent process was `explorer.exe` (PID `4228`), and the process ran at Medium integrity. The event also contained MD5 and SHA-256 hash values. Those hashes were not independently checked against a reputation service or malware-analysis result.

- **Figure 9 — Sysmon Event 1:** Process creation for `ckjg.exe`, including its image path, user, parent process, and available hash fields.

![Figure 9 — Sysmon process creation for ckjg.exe](images/09-sysmon-process.png)
- **Figure 12 — Sysmon Event 15:** `Zone.Identifier` stream creation, including `ZoneId=3` and the recorded HostUrl.

![Figure 12 — Sysmon Zone.Identifier stream](images/12-sysmon-download-zone-identifier.png)

### 4. Sysmon: Startup-folder file creation

At **16:08:46 UTC**, Event ID `11` recorded `ckjg.exe` creating:

`C:\Users\sarah.miller\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\DeleteApp.url`

- **Figure 13 — Sysmon Event 11:** Creation of `DeleteApp.url` in the user's Startup folder.

![Figure 13 — Startup-folder file creation](images/13-sysmon-startup-file-created.png)

A file placed in a Startup folder may be intended to run or open during a later logon, depending on its contents and file type. However, the `.url` file's contents were not available for review, and no event demonstrating that it was subsequently opened or executed was identified. The evidence therefore supports Startup-folder placement, not confirmed persistence or execution.

### 5. Sysmon: DNS and network activity

The same `ckjg.exe` process (PID `1460`) generated three DNS queries for `.click` domains between approximately **16:08:46 and 16:08:57 UTC**. Two queries returned status `9003` (name does not exist), while one returned status `0` and resolved to `193[.]46[.]217[.]4`.

- **Figure 10 — Sysmon Event 22:** A successful DNS query associated with `ckjg.exe`. The destination address is defanged in this report.

![Figure 10 — Sysmon DNS query](images/10-sysmon-dns-query.png)

At **16:08:58 UTC**, `ckjg.exe` started `WMIC.exe` with the command:

`wmic computersystem get domain`

At **16:09:01 UTC**, Sysmon Event ID `3` recorded an outbound TCP connection from the same process to destination port `7777`. The network event's destination IP is obscured in the screenshot; the DNS result above provides a related address in the reviewed dataset, but the evidence available here is not sufficient to claim that the network event independently confirms the destination IP.

- **Figure 11 — Sysmon Event 3:** Network connection associated with `ckjg.exe` to destination port `7777`.

![Figure 11 — Sysmon outbound network connection](images/11-sysmon-network.png)

The sequence of DNS activity, a domain-discovery command, and an outbound connection is suspicious and merits investigation. A connection to an uncommon port is not proof of command and control. No packet capture, application protocol, transferred content, or server-side evidence was available to confirm the connection's purpose.

## PowerShell History Review

PowerShell history files were reviewed for the available user contexts. The history records commands entered into the console, but it does not provide a reliable timestamp for each command, prove that a command completed successfully, or establish who physically entered it.

### `thm.bob`

The recorded commands included:

- Listing local users.
- Listing SMB shares with `Get-SmbShare`.
- Collecting network configuration with `ipconfig /all`.
- Reviewing Microsoft Defender preferences with `Get-MpPreference`.
- Clearing the Recycle Bin with `Clear-RecycleBin`.
- Writing command output to local text files.

These commands are consistent with system and security discovery. Clearing the Recycle Bin could be routine maintenance or cleanup, but the history alone does not establish intent. A recorded command is not proof that its output was collected successfully or that data was removed.

### `thm.alex`

The recorded commands included connectivity and DNS checks, an SSH connection attempt as `root` to an internal host, and a ping command. These actions may reflect troubleshooting or administration. The available history does not establish whether the SSH connection succeeded, whether the activity was authorised, or what occurred on the remote host.

### Administrator history

The Administrator history included environment/setup activity and was not used as evidence of suspicious behaviour in this investigation.

A screenshot containing a flag-related history line is intentionally not embedded in this report. No flag value or challenge secret is reproduced.

## Timeline

### Security timeline — 17 May 2025

*Times below are the times displayed by Event Viewer. The time-zone basis was not independently verified.*

| Time | Event | Interpretation |
|---|---|---|
| 10:41:13–10:41:15 PM | Successful Type 3 Administrator logons from Source B | Network logons; protocol and purpose not established. |
| 10:41:17 PM | Successful Type 10 Administrator logon from Source B, Logon ID `0x1803AF2` | RemoteInteractive logon. No related account-management activity was identified in the reviewed records. |
| 10:53:26–10:53:30 PM | 14 failed Type 3 logons from Source A, workstation `b1465f`, targeting five accounts | Short burst of authentication failures. |
| 10:53:30 PM | Failed Type 3 Administrator logon from Source A | Event ID `4625`; this is one of the failed attempts in the burst. |
| 10:53:30 PM | Successful Type 3 Administrator logon from Source A | Successful network logon; the screenshot displays the same timestamp as the final failed attempt, so event ordering cannot be established from the displayed time alone. |
| 10:53:41 PM | Successful Type 10 Administrator logon from Source A, Logon ID `0x183C36D` | RemoteInteractive logon. |
| 10:54:58 PM | Event `4720`: `svc_sysrestore` created | Subject Logon ID matches the Type 10 session above. |
| 10:54:59 PM | Event `4732`: account added to Users | Same Subject Logon ID. |
| 10:55:12 PM | Event `4732`: account added to Backup Operators | Same Subject Logon ID. |
| 10:55:24 PM | Event `4732`: account added to Remote Desktop Users | Same Subject Logon ID. |

The failed-logon count of 14 refers to Source A only. System-account logons were excluded from the summary. The earlier Type 10 session from Source B was not linked to the later account changes in the reviewed records.

### Sysmon timeline — 18 May 2025

*Times below are the `UtcTime` values recorded by Sysmon.*

| UTC time | Event | Observation |
|---|---|---|
| 16:07:38 | Event `15` | `Zone.Identifier` stream recorded for `ckjg.exe`; `ZoneId=3` and HostUrl were present. |
| 16:08:43 | Event `1` | `ckjg.exe` started by `explorer.exe` under `sarah.miller`, Medium integrity. |
| 16:08:46 | Event `11` | `ckjg.exe` created `DeleteApp.url` in the user's Startup folder. |
| 16:08:46–16:08:57 | Event `22` | Three DNS queries to `.click` domains; two failed and one succeeded. |
| 16:08:58 | Event `1` | `ckjg.exe` started WMIC to query the computer's domain. |
| 16:09:01 | Event `3` | `ckjg.exe` initiated a TCP connection to destination port `7777`. |

The Sysmon sequence is internally associated with the same process context in the reviewed events. It is not linked to the separate Security timeline.

## Observed Evidence vs. Interpretation

| Finding | Observed evidence | Interpretation and confidence |
|---|---|---|
| Authentication failures | 14 failed Type 3 logons from Source A against five accounts in approximately four seconds. | Consistent with password guessing or password spraying. The pattern alone cannot distinguish the technique or prove a successful compromise. **Medium confidence in the observed pattern; low confidence in attacker intent.** |
| Administrator logons | A successful Type 3 Administrator logon record and a Type 10 logon from Source A were recorded in the same short period. | Shows successful network and RemoteInteractive logons. The timing is consistent with access following the failure burst, but the records do not prove causality or credential source. **Medium confidence in the sequence; low confidence in the explanation.** |
| Earlier Remote Desktop session | A Type 10 Administrator logon from Source B with Logon ID `0x1803AF2`. | A RemoteInteractive logon was recorded, but no related activity was identified in the reviewed records. **High confidence in the event; low confidence in its purpose.** |
| New local account and group changes | `svc_sysrestore` was created and added to Users, Backup Operators, and Remote Desktop Users. All four account-management events share Subject Logon ID `0x183C36D`. | Strong session-level association with the Type 10 logon. The sequence could support persistence or expanded access, but authorisation and later account use are unknown. **High confidence in the event correlation; low confidence in malicious intent.** |
| File metadata and process execution | Event `15` recorded a Zone.Identifier stream with `ZoneId=3`; Event `1` recorded `ckjg.exe` running from Downloads under `sarah.miller`. | The records support Internet-zone metadata and subsequent execution. They do not prove malware, user awareness, or the file's delivery method. **Medium confidence.** |
| Startup-folder file | Event `11` recorded `DeleteApp.url` created in the Startup folder by `ckjg.exe`. | Possible persistence-related placement. File contents and later execution were not verified. **Medium confidence in file creation; low confidence in persistence.** |
| DNS activity | Three `.click` queries from `ckjg.exe`; two returned `9003`, one returned `0`. | The successful resolution is an indicator for further review. Three queries are insufficient to establish domain-generation behaviour or malicious DNS use. **Medium confidence in the observed DNS activity; low confidence in malicious interpretation.** |
| WMIC and outbound connection | The process started a WMIC domain query and later made a TCP connection to port `7777`. | Could represent host discovery followed by external communication. No payload or protocol evidence confirms command and control. **Medium confidence in the process/network events; low confidence in C2 interpretation.** |
| PowerShell activity | History includes local-user, SMB-share, network-configuration, Defender-preference, connectivity, and SSH-related commands. | Some commands are discovery-like; they may also be legitimate administration or troubleshooting. History cannot prove execution outcome or intent. **Medium confidence in recorded command text; low confidence in intent.** |

## MITRE ATT&CK Mapping

These mappings describe behavioural similarities. They are not proof that an adversary used the techniques.

| Technique | Mapping | Evidence and qualification |
|---|---|---|
| [T1110.003 — Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | Possible | Multiple accounts were targeted by a short burst of failed logons. Password reuse or guessing cannot be excluded. |
| [T1078.003 — Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/) | Possible | Successful Administrator logons were recorded. The source and legitimacy of the credentials are unknown. |
| [T1021.001 — Remote Services: Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) | Behavioural match | A Type 10 RemoteInteractive logon was recorded. The logon alone does not prove lateral movement. |
| [T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/) | Behavioural match | Event `4720` recorded creation of the local account `svc_sysrestore`. |
| [T1098.007 — Account Manipulation: Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | Behavioural match | Event `4732` records added the new account to local groups, including Backup Operators and Remote Desktop Users. |
| [T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | Possible | A `.url` file was created in the Startup folder. Its contents and execution were not verified. |
| [T1087.001 — Account Discovery: Local Account](https://attack.mitre.org/techniques/T1087/001/) | Possible | PowerShell history includes a local-user listing command. |
| [T1016 — System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/) | Possible | PowerShell history includes `ipconfig /all`. |
| [T1518.001 — Software Discovery: Security Software Discovery](https://attack.mitre.org/techniques/T1518/001/) | Possible | PowerShell history includes `Get-MpPreference`, which can reveal Defender configuration. |
| [T1135 — Network Share Discovery](https://attack.mitre.org/techniques/T1135/) | Possible | PowerShell history includes `Get-SmbShare`, which lists SMB shares on the local system. MITRE describes `net share` as a way to query local shared drives and directories. |

No mapping is made for confirmed command and control, data exfiltration, credential dumping, or lateral movement because the reviewed evidence does not establish those behaviours. The Startup-folder mapping is deliberately marked possible because file creation alone does not establish execution.

## SOC Detection Opportunities

The following are proposed detection ideas, not detections implemented or tested during this lab. Thresholds are starting points and should be tuned to the environment.

### 1. Multiple failed network logons against multiple accounts

**Goal:** Identify a single source generating failures against several accounts in a short period.

Example KQL for a Microsoft Sentinel environment:

```kql
SecurityEvent
| where EventID == 4625
| where tostring(LogonType) == "3"
| where isnotempty(IpAddress)
| summarize
    Attempts = count(),
    Accounts = dcount(TargetUserName)
    by IpAddress, bin(TimeGenerated, 5m)
| where Accounts >= 5 and Attempts >= 10
```

Validate field names and data availability in the target workspace before deployment. The example threshold is not a universal rule.

### 2. Successful logon after a failure burst

Correlate a successful `4624` event with recent `4625` events from the same source, account, or host. Keep Logon Type in the logic and avoid treating Type 3 as proof of RDP. Use a time window and account for timestamp precision and normal authentication patterns.

### 3. New account followed by privileged group membership

Alert when Event `4720` is followed by Event `4732` for the same account, especially when the destination group is sensitive (for example, Backup Operators or Remote Desktop Users). Enrich the alert with the Subject Logon ID, initiating account, source host, and whether the change matches an approved request.

### 4. Suspicious process and Startup-folder activity

Correlate process creation, file creation in user Startup locations, and subsequent process execution. Where possible, use Sysmon ProcessGuid rather than PID alone. An Event `11` file-creation record should not be treated as proof that the file later executed.

### 5. Unusual DNS and outbound network behaviour

Correlate DNS queries and network connections by process identity. Investigate unusual destination ports in combination with process reputation, destination prevalence, DNS history, and network telemetry. Do not alert solely because a port is uncommon.

### 6. PowerShell visibility

Enable and centrally collect appropriate PowerShell logging, including Script Block Logging (Event `4104`) where justified by policy. Protect the resulting logs because command content can contain sensitive information. Script Block Logging improves visibility but does not guarantee a complete record of all activity.

### Logging prerequisites and detection gaps

- Enable the relevant Windows audit policies for logon and account-management events.
- Deploy and maintain a documented Sysmon configuration that collects process, file, DNS, and network events required by the detections.
- Synchronise system clocks and retain time-zone context.
- Ensure process identifiers can be correlated reliably; prefer ProcessGuid where available.
- A slow password-spraying pattern may evade short time windows.
- Legitimate administration can create accounts, change groups, query shares, or use WMIC and PowerShell.
- Missing or incomplete telemetry can prevent detection; absence of an event is not proof that an action did not occur.

## Recommendations for a Real SOC Investigation

If these behaviours were observed in a production environment, the next steps would be to:

1. **Validate the authentication activity:** Confirm the source host and address, review surrounding logons, compare with approved administration activity, and establish whether the successful logons were expected.
2. **Validate account changes:** Confirm the business owner and change approval for `svc_sysrestore`, review its configuration and group memberships, and check for later logons or use. If unauthorised, follow the organisation's account-containment and credential-response procedures.
3. **Acquire and analyse the executable safely:** Preserve the file and relevant metadata, verify its hashes with approved reputation sources, and perform static or sandbox analysis in an isolated environment.
4. **Inspect the Startup file:** Retrieve the contents of `DeleteApp.url`, determine its target, and check whether it was opened or triggered at a later logon.
5. **Investigate network activity:** Review DNS, proxy, firewall, and packet-capture data for the destination and port. Establish whether any data was transferred and whether the destination is known or approved.
6. **Preserve relevant evidence:** Retain original event logs, file metadata, and collection notes with timestamps and chain-of-custody details where required.

Do not disable accounts, block destinations, or reset passwords solely on the basis of these isolated lab indicators. In a real environment, validate the evidence and follow the incident-response process before taking disruptive action.

## Limitations

### Environment and scope

- This was a guided training lab using sample data, not a real organisation. The scenarios were scripted.
- The Security and Sysmon datasets have different dates and user contexts. No evidence was found linking them, so they are treated as separate scenarios.
- The review covered the events and user histories followed during the room. It was not a complete forensic examination of the host.

### Security log limitations

- The 14 failed logons summarised here refer only to Source A and the reviewed time window.
- Passwords are not visible in these events. The failed attempts do not prove password spraying, and the successful logons do not reveal how credentials were obtained.
- Type 3 indicates a network logon, not a specific protocol such as RDP.
- The failed Administrator logon shown at 10:53:30 PM is Event ID `4625`. Figure 3 shows a separate successful Type 3 Event ID `4624` with the same displayed timestamp; the available screenshot does not establish which record occurred first.
- A Logon ID links events to a logon session; it does not identify the human operator.
- The account's authorisation and subsequent use were not established.
- The time-zone basis of the Event Viewer timestamps was not independently verified.

### Sysmon limitations

- The presence of `Zone.Identifier` metadata does not prove that a file is malicious or that its download completed. The HostUrl was not independently validated.
- Hash values appear in the Sysmon process/file-stream records, but they were not independently checked against threat-intelligence sources.
- The Startup `.url` file contents were unavailable, and no subsequent execution was confirmed.
- The network connection record does not provide the application protocol, payload, or purpose. No packet capture or server-side evidence was reviewed.
- Correlation relied on the available ProcessId and ParentProcessId fields. ProcessGuid is preferable for robust correlation across Sysmon events.
- The destination IP in the network screenshot was obscured; the DNS result should not be treated as independent confirmation of the network event's destination.

### PowerShell history limitations

- Console history has no reliable per-command timestamps or command output.
- A history entry does not prove that the command completed successfully, who entered it, or why it was entered.
- History can be edited or deleted and does not capture all execution methods.
- Administrator setup commands were not treated as investigative evidence.
- The flag-related line is not reproduced, and the PowerShell history screenshot is intentionally omitted from this report.

### Detection limitations

- Detection ideas and KQL were not deployed or tested against a live SIEM.
- Field names and schema may differ between workspaces.
- Recommended logging settings and thresholds require environment-specific validation.

## Conclusion

The lab demonstrated how a SOC analyst can combine Windows Security events, Sysmon telemetry, and PowerShell history to build an evidence-based view of activity. The strongest Security finding was the association between a Type 10 Administrator logon and the subsequent creation of `svc_sysrestore` and its addition to local groups. The separate Sysmon dataset showed a suspicious sequence involving `ckjg.exe`, Startup-folder file creation, DNS activity, WMIC execution, and an outbound connection.

These findings justify further investigation, but they do not independently prove malicious intent, successful persistence, or command and control. The main lesson is to distinguish recorded facts from interpretation, correlate events using reliable identifiers, preserve dataset boundaries, and state clearly what the available telemetry cannot establish.

## Evidence Index

Images are stored in [`images/`](images/).

| Figure | File | Evidence |
|---|---|---|
| 1 | `01-failed-logons.png` | Failed Type 3 logon for `thmadmin` |
| 2 | `02-failed-logons.png` | Failed Type 3 Administrator logon (Event ID `4625`) |
| 3 | `03-successful-network-logon.png` | Successful Type 3 Administrator logon |
| 4 | `04-rdp-logon-type10.png` | Successful Type 10 Administrator logon |
| 5 | `05-account-changes-4720.png` | Local account creation |
| 6 | `06-account-changes-4732.png` | Addition to Users |
| 7 | `07-account-changes-4732.png` | Addition to Backup Operators |
| 8 | `08-account-changes-4732.png` | Addition to Remote Desktop Users |
| 9 | `09-sysmon-process.png` | `ckjg.exe` process creation |
| 10 | `10-sysmon-dns-query.png` | DNS query by `ckjg.exe` |
| 11 | `11-sysmon-network.png` | Outbound TCP connection |
| 12 | `12-sysmon-download-zone-identifier.png` | `Zone.Identifier` stream metadata |
| 13 | `13-sysmon-startup-file-created.png` | Startup-folder `.url` file creation |

*The PowerShell history screenshot is intentionally excluded because it contains a flag-related command line. The relevant command categories are summarised in the report without reproducing the flag or challenge secret.*