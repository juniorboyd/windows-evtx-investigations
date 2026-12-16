# EVTX-003: Persistence: Built-in Guest (RID 501) and NETWORK SERVICE (S-1-5-20) Added to Local Administrators

## 1. Metadata

| Field | Value |
|---|---|
| Report ID | `EVTX-003` |
| Analyst | juniorboyd (analysis performed with AI assistance: Claude) |
| Date of analysis | 2026-12-16 |
| Sample source repo | https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES |
| Sample path in repo | `Persistence/Network_Service_Guest_added_to_admins_4732.evtx` |
| Local file path | `/home/claude/work/evtx-src/Persistence/Network_Service_Guest_added_to_admins_4732.evtx` (Linux analysis workspace) |
| SHA-256 of sample | `9619b9d9d7bb8a277080167ff639fd9162e3d88d61d674cf1606beadce17ea5a` (`sha256sum`) |
| Log channel(s) | `Security` (2 records, RecordID 191029-191030) |
| Host name(s) in log | `MSEDGEWIN10` |
| Event time range (UTC) | `2019-09-22 11:22:05.201` to `2019-09-22 11:23:19.251` |
| MITRE ATT&CK tactic | Persistence (TA0003); also Privilege Escalation (TA0004) |
| MITRE ATT&CK technique | T1098.007 Account Manipulation: Additional Local or Domain Groups (Hayabusa tags the rule as T1098) |
| Severity (your assessment) | **High** - two accounts that should never be administrators were given full local admin rights within 74 seconds. |
| Status | Complete |

## 2. Executive Summary

On host `MSEDGEWIN10` on 2019-09-22 between 11:22 and 11:23 UTC, the user account `IEUser` added two special built-in accounts to the local **Administrators** group: the built-in **Guest** account and the **NETWORK SERVICE** service account. Neither account should ever have administrator rights. Giving Guest admin rights creates a hidden back door (if the Guest account is enabled, anyone who can log on as Guest gets full control), and giving NETWORK SERVICE admin rights means any service or exploited process running as NETWORK SERVICE becomes an administrator. This is a persistence and privilege-escalation trick. Both accounts should be removed from Administrators, the Guest account checked to make sure it is disabled, and the `IEUser` session investigated.

## 3. Scope & Tools

**In scope:** the single EVTX file listed above. No live host, no other log channels.

| Tool | Version | Purpose |
|---|---|---|
| Hayabusa | 4.5.2 ("December Release"), built from source (git commit `d89b3ad`) on Linux with cargo/rustc 1.97 | Sigma-based detection and timeline generation |
| Hayabusa rules | hayabusa-rules git commit `f7f5fa9` (2026-12-15), cloned 2026-12-16 | Detection rules |
| python-evtx (Python) | installed package | Parsing every record of the EVTX to raw XML for manual verification |
| Python `csv` module | - | Reviewing the Hayabusa CSV (Timeline Explorer was **not** used) |
| `sha256sum` | coreutils | Hashing the sample |

**Hayabusa command used:**

```bash
./hayabusa dfir-timeline -f "/home/claude/work/evtx-src/Persistence/Network_Service_Guest_added_to_admins_4732.evtx" -o out/EVTX-003.csv -w -p verbose -U -C -s -K -H out/EVTX-003.html
```

**Limitations:**
- The file contains only the two 4732 events. There is no 4624 for logon session `0x27a10f`, no 4688/Sysmon 1 (so the tool used, e.g. `net localgroup` or PowerShell, is unknown), and no 4722/4738 (so it is unknown whether the Guest account was enabled).
- `MemberName` is `-` in both events (normal for local/well-known SIDs in 4732), so the accounts were identified from their SIDs: RID 501 is the built-in Guest account and `S-1-5-20` is the well-known SID of NT AUTHORITY\NETWORK SERVICE. Account names were not resolved on the original host.
- Windows Event Viewer was not used; verification was done on raw XML from python-evtx.
- Hayabusa build note (same as EVTX-001): a local one-line compatibility patch in the E01-image dependency `ys-e01-parser` and `--ignore-rust-version`; rules and detection logic were not modified.

## 4. Hayabusa Findings Summary

Total detections: **2** (high 2), one per record.

| Level | Rule Title | Count | RecordID(s) | Rule file |
|---|---|---|---|---|
| high | User Added To Local Admin Grp | 2 | 191029, 191030 | `hayabusa/builtin/Security/AccountManagement/SecurityGroupManagement/Sec_4732_High_MemberAddedToLocalGrp_Administrators.yml` |

Hayabusa `Details` for the two alerts: `SrcSID: S-1-5-21-3461203602-4096304019-2269080069-501 ¦ TgtGrp: Administrators ¦ LID: 0x27a10f` and `SrcSID: S-1-5-20 ¦ TgtGrp: Administrators ¦ LID: 0x27a10f`.

Notes on noisy / irrelevant alerts: none were noise. The equivalent SigmaHQ rule `sigma/builtin/security/win_security_user_added_to_local_administrators.yml` (medium) did not produce alerts because its rule ID is listed in the hayabusa-rules `config/exclude_rules.txt` (it is replaced by the Hayabusa rule above). The alert itself does not say *which* account was added in readable form; recognising that the SIDs are Guest and NETWORK SERVICE is what raises this from "admin change" to "clearly malicious".

## 5. Timeline of Events

All timestamps in **UTC** (`TimeCreated SystemTime`).

| # | Timestamp (UTC) | Event ID | Host | Description |
|---|---|---|---|---|
| 1 | 2019-09-22 11:22:05.201 | Security 4732 (Rec 191029) | MSEDGEWIN10 | `MSEDGEWIN10\IEUser` (LogonId `0x27a10f`) adds SID `S-1-5-21-3461203602-4096304019-2269080069-501` (built-in **Guest**) to `Builtin\Administrators` (`S-1-5-32-544`) |
| 2 | 2019-09-22 11:23:19.251 | Security 4732 (Rec 191030) | MSEDGEWIN10 | Same user and LogonId adds SID `S-1-5-20` (**NT AUTHORITY\NETWORK SERVICE**) to `Builtin\Administrators` |

74 seconds between the two changes, from the same logon session.

## 6. Key Evidence

| Field | Value | Source (Event ID / RecordID) |
|---|---|---|
| Process (Image) | N/A (not in this log) | - |
| Command line | N/A (not in this log) | - |
| Parent process | N/A (not in this log) | - |
| Parent command line | N/A (not in this log) | - |
| User / Account | Subject: `MSEDGEWIN10\IEUser`, SID `S-1-5-21-3461203602-4096304019-2269080069-1000`, LogonId `0x000000000027a10f` | 4732 / 191029, 191030 |
| Logon type | N/A (no 4624 for LogonId `0x27a10f` in this log) | - |
| Source IP / workstation | N/A (not in this log) | - |
| Destination IP / port | N/A | - |
| Target process / object | Group `Builtin\Administrators` (`TargetSid` `S-1-5-32-544`) | 4732 / 191029, 191030 |
| Other (members added) | `MemberSid` `S-1-5-21-3461203602-4096304019-2269080069-501` (RID 501 = built-in Guest); `MemberSid` `S-1-5-20` (NETWORK SERVICE); `MemberName` `-`; `PrivilegeList` `-` | 4732 / 191029; 4732 / 191030 |

## 7. Analysis: Why Is This Malicious (or Benign)?

- **What normal looks like:** 4732 for Administrators is expected when IT adds a named admin or helpdesk account, usually during build or through a change ticket. The added member is a real person or a managed admin group.
- **What is different here:**
  - The members are the built-in Guest account (RID 501, normally disabled) and NETWORK SERVICE (a low-privilege identity for services). There is no legitimate admin task that requires either one in Administrators.
  - Both changes come from the same interactive user session (`IEUser`, LogonId `0x27a10f`) 74 seconds apart, which looks like a deliberate sequence rather than an installer.
- **Attacker goal:**
  - Guest in Administrators: a low-visibility back door. Defenders rarely watch the Guest account; if it is (or is later) enabled, it gives an admin logon that survives a password reset of the compromised user.
  - NETWORK SERVICE in Administrators: any service or web application pool running as NETWORK SERVICE (or an attacker who compromises one) silently becomes a local administrator; it is a privilege-escalation path that is hard to notice because no "user" changes.
- **Benign explanations considered:** a misguided troubleshooting step (e.g. "give the service admin rights to fix a permission error") is possible for NETWORK SERVICE, but not for Guest, and doing both together is a known persistence pattern. Software installers do not add Guest to Administrators. Lab/test activity is likely (public dataset), but the behaviour itself is malicious.
- **Verdict:** True Positive.
- **Confidence:** High that the group changes happened and are unauthorised-looking; Medium on impact, because this log cannot show whether Guest was enabled or whether NETWORK SERVICE was later abused.

## 8. Verification Steps Performed

Windows Event Viewer was **not** used (analysis was done on Linux). Equivalent checks were done on the raw event XML produced by python-evtx.

| # | Step | Result |
|---|---|---|
| 1 | Parsed every record of the EVTX with python-evtx, printing System fields and all EventData fields | 2 records, RecordID 191029 and 191030, channel `Security`, provider `Microsoft-Windows-Security-Auditing`, Computer `MSEDGEWIN10` |
| 2 | Counted Event IDs | EID 4732 x2 |
| 3 | Matched Hayabusa `RecordID` 191029 and 191030 with `EventRecordID` in the raw XML | Matched |
| 4 | Confirmed key fields in raw XML: `MemberSid`, `MemberName`, `TargetUserName`, `TargetSid`, `SubjectUserName`, `SubjectLogonId` | Present, values as in section 6 |
| 5 | Interpreted SIDs: RID 501 of the machine SID = built-in Guest; `S-1-5-20` = NETWORK SERVICE; `S-1-5-32-544` = BUILTIN\Administrators (Microsoft well-known SIDs) | Identified as above |
| 6 | Time check: Hayabusa was run with `-U` (UTC); compared with `TimeCreated SystemTime` in raw XML | Consistent (UTC) |

Screenshots: none (command-line analysis only).

## 9. Detection Opportunities

| Log source | Event ID | Field(s) to watch | Alert logic (plain words) |
|---|---|---|---|
| Security | 4732 | `TargetSid`, `MemberSid` | Any member added to `S-1-5-32-544` (Administrators); raise to high/critical when `MemberSid` ends with `-501` (Guest), or is `S-1-5-20` (NETWORK SERVICE), `S-1-5-19` (LOCAL SERVICE), `S-1-1-0` (Everyone) or similar well-known SIDs |
| Security | 4722 / 4738 | `TargetSid` | Guest account (RID 501) enabled or modified |
| Security | 4624 | `TargetUserSid` | Any logon by the Guest account |
| Security / Sysmon | 4688 / 1 | `CommandLine` | `net localgroup administrators` / `Add-LocalGroupMember` referencing guest or "network service" |

**Optional, detection idea in Sigma style (plain words, not a tested rule):**

```text
title:     Built-in or service account added to local Administrators
log source: Windows Security
select:    EventID = 4732 AND TargetSid = "S-1-5-32-544" AND (MemberSid ends with "-501" OR MemberSid in ["S-1-5-20", "S-1-5-19", "S-1-5-18", "S-1-1-0", "S-1-5-7"])
filter:    none expected
condition: select
level:     high
false positives: very rare; misguided troubleshooting
```

## 10. Recommended Response

1. **Contain:** remove Guest and NETWORK SERVICE from Administrators on `MSEDGEWIN10`; confirm the Guest account is disabled.
2. **Scope:** review what else `IEUser` did in logon session `0x27a10f` (4624/4688/Sysmon for the same time); search all hosts for 4732 events adding RID 501 or well-known service SIDs to Administrators; check for any Guest logons (4624) after 2019-09-22 11:22 UTC.
3. **Eradicate:** find and remove any other persistence created in the same session (new services, scheduled tasks, new accounts).
4. **Recover:** reset the `IEUser` password and review whether `IEUser` needs local admin rights at all.
5. **Escalate / notify:** escalate to tier 2 / IR as a confirmed unauthorised privilege change; notify the system owner.

## 11. Lessons Learned

- **Technical:** 4732 does not show the account name for local/well-known SIDs (`MemberName` = `-`), so the analyst must read `MemberSid`; knowing well-known SIDs/RIDs (500, 501, S-1-5-18/19/20) turns a generic alert into a clear finding.
- **Tooling:** Hayabusa raised the right high-level alert for both events; the SigmaHQ duplicate rule is excluded by Hayabusa's config, so there is no double counting.
- **Visibility gaps:** no process creation or logon events, so the tool and logon source are unknown.
- **Next time I would:** collect the full Security log for the day (4624/4688/4722) to see how `IEUser` logged on and which command made the change.

## References

- MITRE ATT&CK: https://attack.mitre.org/techniques/T1098/007/
- Microsoft well-known SIDs: https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids
- Sample repo: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- Hayabusa: https://github.com/Yamato-Security/hayabusa
- Hayabusa rules: https://github.com/Yamato-Security/hayabusa-rules
