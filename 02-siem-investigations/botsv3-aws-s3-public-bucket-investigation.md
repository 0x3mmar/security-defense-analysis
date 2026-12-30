# AWS S3 Public Bucket Exposure & Unauthenticated Uploads — Splunk BOTS v3 Investigation

> **Investigation Notice:** This is a **real Splunk investigation** performed against the **BOTS v3 (`index=botsv3`)** training dataset. All SPL queries, counts, timestamps, event IDs, and screenshots below come directly from verified Splunk search results.

## 1. Executive Summary

- **Platform & Dataset:** Splunk Enterprise · `index=botsv3` (AWS telemetry: `263,400` total `aws*` events across 11 sourcetypes).
- **Primary Finding:** On **2018-08-20**, user `bstoll` modified the ACL of S3 bucket **`frothlywebcode`** (`PutBucketAcl`, `09:01:46`), granting `READ` and `WRITE` permissions to **`AllUsers`** (public internet). **58 seconds later** (`09:02:44`), an anonymous requester uploaded `OPEN_BUCKET_PLEASE_FIX.txt` (`200`), followed at `09:04:17` by an anonymous `REST.PUT.OBJECT` of `frothly_html_memcached.tar.gz` (`200`).
- **Remediation Window:** At `09:57:54` (**56 minutes 8 seconds** later), a second `PutBucketAcl` removed the `AllUsers` grants. A subsequent anonymous upload attempt at `10:15:05` was denied (`403`), while an authenticated upload at `10:19:19` succeeded (`200`).

## 2. Scope and Environment

- **Source / Dataset:** Splunk Boss of the SOC v3 (`index=botsv3`, `Time range: All time`, `No Event Sampling`, `Smart Mode`).
- **AWS Sourcetypes Reviewed:** `aws:cloudtrail` (`6,571` events) and `aws:s3:accesslogs` (`1,274` events) within `263,400` total `aws*` events.
- **In-Scope Entities:** User `bstoll`, S3 bucket `frothlywebcode`, bucket objects `OPEN_BUCKET_PLEASE_FIX.txt` and `frothly_html_memcached.tar.gz`.
- **Dataset Separation:** Training dataset investigation (`botsv3`), distinct from production incidents.

## 3. Methodology

1. Inventory all `aws*` sourcetypes in `index=botsv3` to confirm log coverage.
2. Profile S3 API calls (`eventSource="s3.amazonaws.com"`) in CloudTrail to surface ACL/policy modifications.
3. Inspect `PutBucketAcl` events and expand `AccessControlList.Grant{}` using `spath` to verify grantee URIs and permissions.
4. Pivot to `aws:s3:accesslogs` for `frothlywebcode` and extract `operation` + HTTP `status` via `rex`.
5. Filter `REST.PUT.OBJECT` requests and classify requesters as `anonymous` vs. `authenticated` to measure impact before and after ACL remediation.

## 4. Evidence

### 4.1 AWS Log Coverage (`index=botsv3`)
Out of **263,400** `aws*` events (11 sourcetypes), the highest-volume sources are `aws:cloudwatchlogs` (`115,145`), `aws:cloudwatchlogs:vpcflow` (`97,448`), `aws:rds:audit` (`35,192`), `aws:cloudtrail` (`6,571`), `aws:cloudwatch` (`4,936`), `aws:elb:accesslogs` (`2,051`), and `aws:s3:accesslogs` (`1,274`). Smaller sources include `aws:description` (`522`), `aws:config:rule` (`255`), `aws:rds:error` (`5`), and `aws:cloudwatch:guardduty` (`1`).

![AWS Sourcetypes in BOTS v3](images/C01-01-aws-sources.png)

### 4.2 S3 CloudTrail API Activity
Filtering `aws:cloudtrail` to `eventSource="s3.amazonaws.com"` returned **912 events** across 15 API actions. Read/inspection calls dominated (`GetBucketLocation`: 169, `GetBucketCors`: 151, `GetBucketLifecycle`/`Logging`/`Tagging`: 147 each, `GetBucketAcl`/`Policy`: 57 each), with **2 `PutBucketAcl` events**.

![S3 CloudTrail API Calls](images/C01-02-s3-api-calls.png)

### 4.3 `PutBucketAcl` Changes on `frothlywebcode`
Both `PutBucketAcl` calls succeeded (blank `errorCode`) and were executed by **`bstoll`** on **`frothlywebcode`**:
- **`2018-08-20 09:01:46`** — `eventID`: `ab45689d-69cd-41e7-8705-5350402cf7ac`
- **`2018-08-20 09:57:54`** — `eventID`: `9a33d8df-1e16-4d58-b36d-8e80ce68f8a3`

![PutBucketAcl Events](images/C01-03-putbucketacl.png)

### 4.4 Expanded ACL Grants (`spath`)
- At **`09:01:46`**, the ACL included `http://acs.amazonaws.com/groups/global/AllUsers` with both **`READ`** and **`WRITE`** permissions (alongside `bstoll` `FULL_CONTROL` and `LogDelivery` grants).
- At **`09:57:54`**, the `AllUsers` grants were removed, retaining only `bstoll` (`FULL_CONTROL`) and `LogDelivery` (`WRITE`, `READ_ACP`, `READ`).

![Expanded PutBucketAcl Grants](images/C01-04-acl-grants.jpg)

### 4.5 S3 Access Log Operations (`frothlywebcode`)
**158 events** across 32 operation/status combinations showed heavy enumeration/metadata activity (e.g., `REST.GET.CORS` `404`: 13, `REST.GET.ACL` `200`: 12, `REST.GET.BUCKETPOLICY` `404`: 12, `REST.GET.OBJECT` `200`: 9, `REST.GET.BUCKET` `200`: 8) alongside **`REST.PUT.ACL` (`200`: 2)**, **`REST.PUT.OBJECT` (`200`: 3)**, and **`REST.PUT.OBJECT` (`403`: 1)**.

![S3 Access Operations Page 1](images/C01-05a-s3-access-ops.png)
![S3 Access Operations Page 2](images/C01-05b-s3-access-ops.png)

### 4.6 Unauthenticated vs. Authenticated `REST.PUT.OBJECT` Uploads
All **4** `REST.PUT.OBJECT` events for `frothlywebcode`:
1. **`2018-08-20 09:02:44`** | `anonymous` | `OPEN_BUCKET_PLEASE_FIX.txt` | **`200`**
2. **`2018-08-20 09:04:17`** | `anonymous` | `frothly_html_memcached.tar.gz` | **`200`**
3. **`2018-08-20 10:15:05`** | `anonymous` | `%25E2%2580%2598%25E2%2580%2599frothly_html_memcached.tar.gz` | **`403`**
4. **`2018-08-20 10:19:19`** | `authenticated` | `frothly_html_memcached.tar.gz` | **`200`**

![S3 PutObject Anonymous vs Authenticated](images/C01-06-put-object.png)

## 5. Verified SPL Query Review

| # | Goal | Verified SPL Query | Observed Result |
| :- | :--- | :--- | :--- |
| 1 | Inventory AWS sourcetypes | ``index=botsv3 sourcetype=aws* \| stats count by sourcetype \| sort - count`` | `263,400` events across 11 sourcetypes |
| 2 | Profile S3 CloudTrail APIs | ``index=botsv3 sourcetype=aws:cloudtrail eventSource="s3.amazonaws.com" \| stats count by eventName \| sort - count`` | `912` events; 2 `PutBucketAcl` |
| 3 | Extract `PutBucketAcl` details | ``index=botsv3 sourcetype=aws:cloudtrail eventName=PutBucketAcl \| table _time eventID userIdentity.userName requestParameters.bucketName errorCode \| sort _time`` | 2 events by `bstoll` on `frothlywebcode` |
| 4 | Expand ACL grants | ``index=botsv3 sourcetype=aws:cloudtrail eventName=PutBucketAcl \| spath path=requestParameters.AccessControlPolicy.AccessControlList.Grant{} output=grant \| table _time eventID grant \| sort _time`` | `AllUsers` `READ`+`WRITE` added `09:01:46`, removed `09:57:54` |
| 5 | Summarize S3 access operations | ``index=botsv3 sourcetype=aws:s3:accesslogs frothlywebcode \| rex "\] \S+ \S+ \S+ (?<operation>\S+) (?<object>\S+) \"[^\"]*\" (?<status>\d{3})" \| stats count by operation status \| sort - count`` | `158` events (32 op/status pairs) |
| 6 | Classify `REST.PUT.OBJECT` | ``index=botsv3 sourcetype=aws:s3:accesslogs frothlywebcode "REST.PUT.OBJECT" \| rex "\] \S+ (?<requester>\S+) \S+ (?<operation>\S+) (?<object>\S+) \"[^\"]*\" (?<status>\d{3})" \| eval requester_type=if(requester="-" OR requester="Anonymous", "anonymous", "authenticated") \| table _time requester_type object status \| sort _time`` | 2 anonymous `200`, 1 anonymous `403`, 1 authenticated `200` |

## 6. Timeline (2018-08-20)

| Time | Source | Event | Status / Ref |
| :--- | :--- | :--- | :--- |
| `09:01:46` | CloudTrail | `bstoll` runs `PutBucketAcl` granting `AllUsers` `READ` & `WRITE` on `frothlywebcode` | Succeeded (`C01-03`, `C01-04`) |
| `09:02:44` | S3 Access Logs | `anonymous` uploads `OPEN_BUCKET_PLEASE_FIX.txt` | HTTP `200` (`C01-06`) |
| `09:04:17` | S3 Access Logs | `anonymous` uploads `frothly_html_memcached.tar.gz` | HTTP `200` (`C01-06`) |
| `09:57:54` | CloudTrail | `bstoll` runs `PutBucketAcl` removing `AllUsers` grants (`56m 08s` exposure) | Succeeded (`C01-03`, `C01-04`) |
| `10:15:05` | S3 Access Logs | `anonymous` attempts upload of URL-encoded filename `%25E2%2580%2598%25E2%2580%2599frothly_html_memcached.tar.gz` | HTTP `403` (`C01-06`) |
| `10:19:19` | S3 Access Logs | `authenticated` user uploads `frothly_html_memcached.tar.gz` | HTTP `200` (`C01-06`) |

## 7. Observed Evidence vs. Interpretation

| Observed Evidence | Analyst Interpretation | Confidence |
| :--- | :--- | :--- |
| `PutBucketAcl` at `09:01:46` granted `AllUsers` `READ` & `WRITE` | Bucket became publicly readable and writable | **High** (directly in CloudTrail ACL payload) |
| Anonymous upload of `OPEN_BUCKET_PLEASE_FIX.txt` 58s later | Likely third-party warning/notification of open bucket (not necessarily destructive) | **Medium** (filename suggests notice; file content not inspected) |
| Anonymous `REST.PUT.OBJECT` of `frothly_html_memcached.tar.gz` (`200`) | Potential unauthorized overwrite/tampering of application archive | **Medium–High** (content/hash not inspected in these screenshots) |
| Anonymous attempt at `10:15:05` returned `403` | Confirms `09:57:54` ACL remediation blocked anonymous writes | **High** (directly observed in S3 access logs) |

## 8. MITRE ATT&CK Mapping

| Tactic | Technique | Observed Behavior | Mapping Basis |
| :--- | :--- | :--- | :--- |
| Collection | `T1530` — Data from Cloud Storage | `PutBucketAcl` granted `AllUsers` `READ` & `WRITE` on `frothlywebcode` (exposing objects to unauthenticated access) | Confirmed exposure (actual data exfiltration not verified in these logs) |
| Discovery | `T1580` — Cloud Infrastructure Discovery | S3 bucket enumeration & metadata calls (`GetBucket*`, `ListBuckets`, `REST.GET.*`) | Behavioral mapping (requires identity/baseline check to distinguish admin scanners) |
| Impact | `T1565.001` — Stored Data Manipulation | Anonymous `REST.PUT.OBJECT` of `frothly_html_memcached.tar.gz` (`HTTP 200`) during public window | Potential / unconfirmed (object content and hashes were not inspected) |

## 9. SOC Detection Opportunities (Untested Proposals)

- **Public S3 ACL Alert (SPL):**
  ```spl
  index=botsv3 sourcetype=aws:cloudtrail eventName=PutBucketAcl
  | spath path=requestParameters.AccessControlPolicy.AccessControlList.Grant{} output=grant
  | search grant="*global/AllUsers*" OR grant="*AuthenticatedUsers*"
  | table _time userIdentity.userName requestParameters.bucketName eventID
  ```
- **Anonymous S3 Write Alert (SPL):** Alert on `aws:s3:accesslogs` where `operation="REST.PUT.OBJECT"` and `requester="-"` or `"Anonymous"` with `status=200`.
- **Logging Prerequisites:** Ensure CloudTrail data events, S3 server access logging, and AWS Config public-access checks remain enabled.

## 10. Recommendations for a Real SOC Investigation

- **Contain & Verify Integrity:** Quarantine and inspect `frothly_html_memcached.tar.gz` (compare checksums/versions) and verify whether the uploaded archive was deployed to any host.
- **Scope:** Review `sourceIPAddress`, user agents, and any downstream EC2/ELB/CloudWatch events referencing `frothlywebcode` between `09:01:46` and `10:20:00`.
- **Harden:** Enable **S3 Block Public Access** at account and bucket levels, enforce least-privilege IAM policies restricting `s3:PutBucketAcl`, and enable S3 Versioning + Object Lock where appropriate.

## 11. Limitations

- Analysis is grounded strictly in the 7 attached Splunk screenshots; `sourceIPAddress`, user-agent strings, request bytes, and object hashes/contents are not shown here.
- `rex` extraction assumes standard S3 server access log spacing.
- Timezone displayed in `_time` reflects the Splunk user profile setting (`All time` search run on `12/30/26`).

## 12. Conclusion

Correlating AWS CloudTrail (`PutBucketAcl`) with S3 server access logs (`REST.PUT.OBJECT`) confirmed a **56-minute 8-second** public `READ`/`WRITE` exposure on `frothlywebcode` by `bstoll`, two successful anonymous uploads during the exposure window, and effective blocking (`403`) after ACL remediation at `09:57:54`.

## 13. Evidence Index

| File | Section | Description |
| :--- | :--- | :--- |
| `images/C01-01-aws-sources.png` | `4.1` | Inventory of 11 `aws*` sourcetypes (`263,400` events) |
| `images/C01-02-s3-api-calls.png` | `4.2` | S3 CloudTrail API distribution (`912` events) |
| `images/C01-03-putbucketacl.png` | `4.3` | Both `PutBucketAcl` events on `frothlywebcode` |
| `images/C01-04-acl-grants.jpg` | `4.4` | Expanded ACL grants showing `AllUsers` `READ`/`WRITE` added then removed |
| `images/C01-05a-s3-access-ops.png` | `4.5` | S3 access operations & HTTP statuses (page 1 of 2) |
| `images/C01-05b-s3-access-ops.png` | `4.5` | S3 access operations & HTTP statuses (page 2 of 2) |
| `images/C01-06-put-object.png` | `4.6` | All 4 `REST.PUT.OBJECT` events classified `anonymous` vs. `authenticated` |
