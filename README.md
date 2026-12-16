# Windows Event Log Investigations

Three investigations of recorded Windows attack logs (EVTX), each covering a different MITRE ATT&CK tactic. For each one I ran an automated scan, built a timeline, checked the key events by hand in the raw log, and wrote an incident-style report.

> Thai step-by-step guide: [GUIDE-TH.md](GUIDE-TH.md) | Report template: [TEMPLATE.md](TEMPLATE.md)

## Purpose

- Practise the core tier-1 SOC workflow: **alert -> triage -> verify -> timeline -> report**.
- Show that I can explain **why** an event is malicious and **how** I verified it, rather than just repeating what a tool reported.
- Become familiar with the Windows Security, System and Sysmon Event IDs used in real detections.

## Data Source

Public, pre-recorded attack logs from [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (organised by ATT&CK tactic). No live malware was run; the files are only event logs. Host and user names in the logs come from the sample author's lab environment.

## Tools

| Tool | Purpose |
|---|---|
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato Security) | Scans EVTX with Sigma-based rules and produces a CSV timeline (`dfir-timeline`) plus an HTML summary |
| [Timeline Explorer](https://ericzimmerman.github.io/) (Eric Zimmerman) | Sorting, filtering by level, and grouping by rule title in the Hayabusa CSV |
| Windows Event Viewer | Manually checking raw events (Open Saved Log, Filter by Event ID, XML view) |
| PowerShell | Running tools and hashing evidence files (`Get-FileHash`) |

## Methodology

1. **Acquire:** download one sample per case and record its SHA-256 hash.
2. **Scan:** `hayabusa.exe update-rules`, then
   `hayabusa.exe dfir-timeline -f <sample.evtx> -o <case>.csv -w -p verbose -U -s -H <case>.html`
3. **Triage:** in Timeline Explorer, sort by `Timestamp`, filter `Level` (crit/high first), group by `RuleTitle`, and read `Details`.
4. **Verify:** open the same EVTX in Event Viewer, filter by Event ID, match Hayabusa `RecordID` to `EventRecordID` in XML view, and confirm the key fields.
5. **Reconstruct:** build a UTC timeline that links process, network, registry and account events.
6. **Analyse:** compare against normal behaviour, consider benign explanations, and record a verdict and confidence level.
7. **Report:** add detection opportunities, a recommended response, and lessons learned using [TEMPLATE.md](TEMPLATE.md).

## Case Summary

| ID | Tactic | Technique | Sample (repo path) | Verdict | Severity | Report |
|---|---|---|---|---|---|---|
| EVTX-001 | Credential Access | T1003.001 LSASS Memory | `Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx` | `<fill in>` | `<fill in>` | [EVTX-001.md](EVTX-001.md) |
| EVTX-002 | Lateral Movement | T1021.002 SMB/Windows Admin Shares | `Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx` | `<fill in>` | `<fill in>` | [EVTX-002.md](EVTX-002.md) |
| EVTX-003 | Persistence | T1098.007 Additional Local or Domain Groups | `Persistence/Network_Service_Guest_added_to_admins_4732.evtx` | `<fill in>` | `<fill in>` | [EVTX-003.md](EVTX-003.md) |

Key takeaway per case (one line each, after finishing):

- EVTX-001: `<fill in>`
- EVTX-002: `<fill in>`
- EVTX-003: `<fill in>`

## Skills Demonstrated

- Windows event log analysis (Security 4624/4625/4672/4688/4697/4698/4720/4732/1102, System 7045, Sysmon 1/3/8/10/11/13)
- Sigma-based detection with Hayabusa and triaging its output (separating true positives from noise)
- Timeline reconstruction in UTC and event correlation (ProcessGuid, LogonId, RecordID)
- Manual verification of tool output against raw logs
- Mapping activity to MITRE ATT&CK tactics and techniques
- Writing detection ideas (Event ID + field logic, Sigma-style)
- Incident reporting for technical and non-technical readers, including response recommendations
- Safe lab practice: an isolated lab folder on a separate drive, a narrowly scoped Defender exclusion that was removed after use, and hash-recorded evidence

## Folder Contents

```
evtx-investigations/
  README.md        <- this file
  GUIDE-TH.md      <- Thai step-by-step guide (setup, commands, Event ID cheat sheet, checklist)
  TEMPLATE.md      <- blank report template
  EVTX-001.md      <- Credential Access report
  EVTX-002.md      <- Lateral Movement report
  EVTX-003.md      <- Persistence report
  screenshots/     <- (add) Event Viewer and Timeline Explorer screenshots
```

## Disclaimer

The samples are public research data recorded in a lab. All findings in these reports come from my own analysis of those files.
