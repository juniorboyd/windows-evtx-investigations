# Windows Event Log Investigations

Three investigations of recorded Windows attack logs (EVTX), each covering a different MITRE ATT&CK tactic. For each one I ran an automated Sigma-based scan (Hayabusa), parsed every raw event, built a UTC timeline, checked the key events against the raw XML, and wrote an incident-style report.

> Analysis performed with AI assistance (Claude), reviewed by the repository owner.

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
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato Security) v4.5.2, rules from [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) (commit `f7f5fa9`, 2026-12-15) | Scans EVTX with Sigma-based rules and produces a CSV timeline (`dfir-timeline`) plus an HTML summary |
| [python-evtx](https://github.com/williballenthin/python-evtx) | Parsing every record of each EVTX to raw XML to verify Hayabusa alerts and build the timeline |
| Python (`csv`, `base64`, `gzip`) | Reviewing the Hayabusa CSV; statically decoding an encoded PowerShell payload (never executed) |
| `sha256sum` | Hashing evidence files |

For the cases in this repo the analysis was done on Linux: Hayabusa 4.5.2 was built from source (`cargo build --release`) because the release binary could not be downloaded in that environment. The local toolchain was rustc 1.97 (the project declares 1.99), so the build used `--ignore-rust-version` and a one-line compatibility change in the `ys-e01-parser` dependency (E01 disk-image support, not used for EVTX). Rules and detection logic were not modified. [Timeline Explorer](https://ericzimmerman.github.io/) and Windows Event Viewer (the Windows workflow described in [GUIDE-TH.md](GUIDE-TH.md)) were **not** used for these reports; the equivalent checks were done on the raw XML from python-evtx.

## Methodology

1. **Acquire:** download one sample per case and record its SHA-256 hash (`sha256sum`).
2. **Scan:** clone the latest hayabusa-rules, then
   `hayabusa dfir-timeline -f <sample.evtx> -o <case>.csv -w -p verbose -U -C -s -K -H <case>.html`
3. **Triage:** review the CSV sorted by `Timestamp`, high/medium levels first, grouped by `RuleTitle`, reading `Details` and `RuleFile`.
4. **Verify:** parse every record of the same EVTX with python-evtx, match Hayabusa `RecordID` to `EventRecordID`, and confirm the key fields in the raw XML (on Windows, the same check can be done in Event Viewer XML view, see GUIDE-TH.md).
5. **Reconstruct:** build a UTC timeline (Sysmon `UtcTime` / `TimeCreated`) that links process, network, registry and account events.
6. **Analyse:** compare against normal behaviour, consider benign explanations, and record a verdict and confidence level.
7. **Report:** add detection opportunities, a recommended response, and lessons learned using [TEMPLATE.md](TEMPLATE.md).

## Case Summary

| ID | Tactic | Technique | Sample (repo path) | Verdict | Severity | Report |
|---|---|---|---|---|---|---|
| EVTX-001 | Credential Access | T1003.001 LSASS Memory | `Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx` | True Positive (technique executed; dump target was `notepad.exe`, not LSASS) | High | [EVTX-001.md](EVTX-001.md) |
| EVTX-002 | Lateral Movement | T1021.002 SMB/Windows Admin Shares | `Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx` | True Positive | Critical | [EVTX-002.md](EVTX-002.md) |
| EVTX-003 | Persistence | T1098.007 Additional Local or Domain Groups | `Persistence/Network_Service_Guest_added_to_admins_4732.evtx` | True Positive | High | [EVTX-003.md](EVTX-003.md) |

Key takeaway per case:

- EVTX-001: `IEUser` ran `c:\ProgramData\memdump.vbs`, which via WMI launched `rundll32 comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full`; Sysmon 10 shows `GrantedAccess 0x001fffff` on `notepad.exe` with comsvcs/dbgcore in the CallTrace. Hayabusa: 11 detections (3 high, incl. "Process Memory Dump Via Comsvcs.DLL"). Always read `TargetImage`: the LSASS-specific rule correctly stayed silent.
- EVTX-002: SMB from `10.0.2.19` -> service `hello` with an encoded PowerShell `ImagePath` -> `services.exe` -> `cmd.exe` -> `powershell.exe` as SYSTEM -> outbound `10.0.2.19:4444`; the decoded shellcode embeds the same IP/port, and the service was disabled ~1.2 s later. Hayabusa: 36 detections (11 high); the decisive C2 connection was only informational.
- EVTX-003: `IEUser` (LogonId `0x27a10f`) added the built-in Guest (RID 501) and NETWORK SERVICE (`S-1-5-20`) to Administrators 74 s apart (4732). Hayabusa: 2 high "User Added To Local Admin Grp". Reading `MemberSid` is what makes it clearly malicious.

## Skills Demonstrated

- Windows event log analysis (Security 4624/4625/4672/4688/4697/4698/4720/4732/1102, System 7045, Sysmon 1/3/8/10/11/13)
- Sigma-based detection with Hayabusa (built from source) and triaging its output (separating true positives from noise)
- Timeline reconstruction in UTC and event correlation (ProcessGuid, LogonId, RecordID)
- Manual verification of tool output against raw logs (python-evtx XML)
- Static decoding of an obfuscated PowerShell payload without executing it
- Mapping activity to MITRE ATT&CK tactics and techniques
- Writing detection ideas (Event ID + field logic, Sigma-style)
- Incident reporting for technical and non-technical readers, including response recommendations
- Safe handling: samples are event logs only (no malware executed), payloads decoded statically, evidence hashed with SHA-256, and sample/tool files kept out of the repository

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
