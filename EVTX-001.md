# EVTX-001: Credential Access: Process Memory Dump via comsvcs.dll MiniDump (target: notepad.exe, not LSASS)

## 1. Metadata

| Field | Value |
|---|---|
| Report ID | `EVTX-001` |
| Analyst | juniorboyd (analysis performed with AI assistance: Claude) |
| Date of analysis | 2026-12-16 |
| Sample source repo | https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES |
| Sample path in repo | `Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx` |
| Local file path | `/home/claude/work/evtx-src/Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx` (Linux analysis workspace) |
| SHA-256 of sample | `d1bf591cabf7d21f49936150bfaf433da7665211ba3fd00bc806f4912a6f96b4` (`sha256sum`) |
| Log channel(s) | `Microsoft-Windows-Sysmon/Operational` (6 records, RecordID 32151-32156) |
| Host name(s) in log | `MSEDGEWIN10` |
| Event time range (UTC) | `2019-08-30 12:54:07.873` to `2019-08-30 12:54:08.439` |
| MITRE ATT&CK tactic | Credential Access (TA0006); supporting: Execution (TA0002), Defense Evasion (TA0005) |
| MITRE ATT&CK technique | T1003.001 OS Credential Dumping: LSASS Memory (procedure: `comsvcs.dll` `MiniDump`). Note: in this recording the dump target was `notepad.exe`, not `lsass.exe`. Supporting: T1047 Windows Management Instrumentation, T1218.011 Rundll32, T1059.005 Visual Basic |
| Severity (your assessment) | **High** - a known credential-dumping procedure was executed through a script and WMI; the only thing missing for credential theft is the LSASS PID as the argument. |
| Status | Complete |

## 2. Executive Summary

On host `MSEDGEWIN10` on 2019-08-30 at 12:54 UTC, the user account `IEUser` ran a script (`c:\ProgramData\memdump.vbs`) that used a built-in Windows component (`comsvcs.dll`, launched through `rundll32.exe`) to copy the full memory of another running program into a file (`C:\Windows\System32\notepad.bin`). Attackers use exactly this method to copy the memory of `lsass.exe`, the Windows process that holds passwords and password hashes. In this recording the target was Notepad, so the log does **not** show credentials being stolen, but it does show the attacker technique working end-to-end with administrator-level (High integrity) rights. In a real environment this would be treated as a hands-on-keyboard intrusion attempt: the host should be isolated, the script and dump file collected, and the account `IEUser` investigated.

## 3. Scope & Tools

**In scope:** the single EVTX file listed above. No live host, no memory image, no network capture, and no copy of `memdump.vbs` or the dump file.

| Tool | Version | Purpose |
|---|---|---|
| Hayabusa | 4.5.2 ("December Release"), built from source (git commit `d89b3ad`) on Linux with cargo/rustc 1.97 | Sigma-based detection and timeline generation |
| Hayabusa rules | hayabusa-rules git commit `f7f5fa9` (2026-12-15), cloned 2026-12-16 | Detection rules |
| python-evtx (Python) | installed package | Parsing every record of the EVTX to raw XML for manual verification |
| Python `csv` module | - | Reviewing the Hayabusa CSV (Timeline Explorer was **not** used) |
| `sha256sum` | coreutils | Hashing the sample |

**Hayabusa command used** (run from a folder containing the binary, `config/` and `rules/` -> hayabusa-rules clone):

```bash
./hayabusa dfir-timeline -f "/home/claude/work/evtx-src/Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx" -o out/EVTX-001.csv -w -p verbose -U -C -s -K -H out/EVTX-001.html
```

**Limitations:**
- Only the Sysmon channel is available (no Security 4624/4688, no WMI-Activity log), so how `IEUser` logged on and the exact WMI call cannot be confirmed.
- The content of `memdump.vbs` is not in the log; its behaviour is inferred from the events it caused.
- Windows Event Viewer was not used; manual verification was done on the raw XML produced by python-evtx (see section 8).
- The Hayabusa build needed a small local compatibility patch: the dependency `ys-e01-parser` (E01 disk-image parsing, not used for EVTX) called `Option::map_or_default`, which is unstable on rustc 1.97; it was rewritten as `.map(..).unwrap_or_default()`. The build was done with `--ignore-rust-version` (the project declares rustc 1.99). Detection logic and rules were not modified.
- The sample is a lab recording; host and user names come from the dataset author's lab.

## 4. Hayabusa Findings Summary

Total detections: **11** (high 3, medium 3, low 2, informational 3) on 5 of the 6 records (counted from the Results Summary and the CSV rows; RecordID 32152 had no hit).

| Level | Rule Title | Count | RecordID | Rule file |
|---|---|---|---|---|
| high | Process Memory Dump Via Comsvcs.DLL | 1 | 32154 | `proc_creation_win_rundll32_process_dump_via_comsvcs.yml` |
| high | Suspicious WmiPrvSE Child Process | 1 | 32154 | `proc_creation_win_wmiprvse_susp_child_processes.yml` |
| high | Proc Access (Sysmon Alert) | 1 | 32156 | `Sysmon_10_High_ProcessAccess_RuleAlert.yml` |
| med | Potentially Suspicious Rundll32 Activity | 1 | 32154 | `proc_creation_win_rundll32_susp_activity.yml` |
| med | WmiPrvSE Spawned A Process | 1 | 32154 | `proc_creation_win_wmiprvse_spawning_process.yml` |
| med | WSF/JSE/JS/VBA/VBE File Execution Via Cscript/Wscript | 1 | 32151 | `proc_creation_win_wscript_cscript_script_exec.yml` |
| low | Uncommon Process Access Rights For Target Image | 1 | 32156 | `proc_access_win_susp_all_access_uncommon_target.yml` |
| low | DLL Loaded (Sysmon Alert) | 1 | 32153 | `Sysmon_7_Low_ImgLoaded_RuleAlert.yml` |
| info | Proc Exec | 2 | 32151, 32154 | `Sysmon_1_Info_ProcExec.yml` |
| info | File Created | 1 | 32155 | `Sysmon_11_Info_FileCreated.yml` |

Notes on noisy / irrelevant alerts:
- "Proc Access (Sysmon Alert)" and "DLL Loaded (Sysmon Alert)" fire because the lab's Sysmon config already tagged those events (`RuleName` = `CredAccess - Memdump` and `Execution - Suspicious WMI module load`). They are only as good as that Sysmon config.
- The SigmaHQ rule `proc_access_win_lsass_dump_comsvcs_dll.yml` (rundll32 + comsvcs in CallTrace + `TargetImage` ending in `\lsass.exe`) is in the rule set but did **not** fire, which is correct: the target here was `notepad.exe`. The command-line rule (RecordID 32154) is what caught the technique, because it does not depend on the target.
- No alert was judged a false positive: every alert points at the same chain (script -> WMI -> rundll32/comsvcs -> dump).

## 5. Timeline of Events

All timestamps in **UTC** (Sysmon `UtcTime` field).

| # | Timestamp (UTC) | Event ID | Host | Description |
|---|---|---|---|---|
| 1 | 2019-08-30 12:54:07.823 | Sysmon 1 (Rec 32151) | MSEDGEWIN10 | `cmd.exe` (PID 2128) starts `cscript  c:\ProgramData\memdump.vbs notepad.exe` (PID 2576) as `MSEDGEWIN10\IEUser`, High integrity |
| 2 | 2019-08-30 12:54:08.079 | Sysmon 7 (Rec 32152) | MSEDGEWIN10 | `cscript.exe` loads `scrobj.dll` (Script Component Runtime) |
| 3 | 2019-08-30 12:54:08.127 | Sysmon 7 (Rec 32153) | MSEDGEWIN10 | `cscript.exe` loads `C:\Windows\System32\wbem\wmiutils.dll` (Sysmon rule tag `Execution - Suspicious WMI module load`): the script is using WMI |
| 4 | 2019-08-30 12:54:08.331 | Sysmon 1 (Rec 32154) | MSEDGEWIN10 | `WmiPrvSE.exe` (PID 1144) starts `rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full` (PID 2888) as `IEUser`, High integrity |
| 5 | 2019-08-30 12:54:08.392 | Sysmon 11 (Rec 32155) | MSEDGEWIN10 | `rundll32.exe` (PID 2888) creates `C:\Windows\System32\notepad.bin` (the dump file) |
| 6 | 2019-08-30 12:54:08.424 | Sysmon 10 (Rec 32156) | MSEDGEWIN10 | `rundll32.exe` (PID 2888) opens `C:\Windows\system32\notepad.exe` (PID 4868) with `GrantedAccess 0x001fffff`; CallTrace goes through `dbgcore.DLL` and `comsvcs.dll+3c3d4` (Sysmon rule tag `CredAccess - Memdump`) |

The whole chain took about 0.6 seconds, which suggests automation (a script), not manual typing.

## 6. Key Evidence

| Field | Value | Source (Event ID / RecordID) |
|---|---|---|
| Process (Image) | `C:\Windows\System32\rundll32.exe` (PID 2888, ProcessGuid `{747f3d96-1c70-5d69-0000-0010c9661f00}`) | Sysmon 1 / 32154 |
| Command line | `rundll32 C:\windows\system32\comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full` | Sysmon 1 / 32154 |
| Parent process | `C:\Windows\System32\wbem\WmiPrvSE.exe` (PID 1144) | Sysmon 1 / 32154 |
| Parent command line | `C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding` | Sysmon 1 / 32154 |
| Initiating script | `cscript  c:\ProgramData\memdump.vbs notepad.exe` (PID 2576), parent `C:\Windows\System32\cmd.exe` (PID 2128) | Sysmon 1 / 32151 |
| User / Account | `MSEDGEWIN10\IEUser`, LogonId `0x00000000000e81e5`, TerminalSessionId 1, IntegrityLevel High | Sysmon 1 / 32151, 32154 |
| Logon type | N/A (not in this log; no Security 4624) | - |
| Source IP / workstation | N/A (not in this log) | - |
| Destination IP / port | N/A (no Sysmon 3 in this log) | - |
| Target process / object | TargetImage `C:\Windows\system32\notepad.exe` (PID 4868); dump file `C:\Windows\System32\notepad.bin` | Sysmon 10 / 32156; Sysmon 11 / 32155 |
| Other | GrantedAccess `0x001fffff` (PROCESS_ALL_ACCESS); CallTrace includes `dbgcore.DLL` and `comsvcs.dll+3c3d4`; rundll32 SHA256 `01B407AF0200B66A34D9B1FA6D9EAAB758EFA36A36BB99B554384F59F8690B1A` | Sysmon 10 / 32156; Sysmon 1 / 32154 |

## 7. Analysis: Why Is This Malicious (or Benign)?

- **What normal looks like:** `comsvcs.dll` is the COM+ Services library. Normal software does not call its exported `MiniDump` function through `rundll32.exe`, and `rundll32.exe` is rarely a child of `WmiPrvSE.exe`. Memory dumps are normally taken by debuggers or Windows Error Reporting, not by a VBScript in `C:\ProgramData`.
- **What is different here:**
  - The command line calls `comsvcs.dll, MiniDump <PID> <file> full`, the documented "living off the land" way to write a full process memory dump without bringing any attacker tool to disk (Rec 32154).
  - The process was started by `WmiPrvSE.exe`, right after `cscript.exe` loaded the WMI library `wmiutils.dll` (Rec 32153). This pattern fits a script that launches the command through WMI (for example `Win32_Process.Create`) to break the visible parent-child link to `cscript.exe`. The script content is not in the log, so this is an inference from the event chain, not a confirmed fact.
  - The script lives in `C:\ProgramData`, a user-writable folder commonly used for staging.
  - The dump is written into `C:\Windows\System32` with a misleading `.bin` extension (`notepad.bin`) instead of `.dmp` (Rec 32155).
  - The Sysmon 10 CallTrace (`comsvcs.dll` -> `dbgcore.DLL`) and `GrantedAccess 0x001fffff` confirm the memory was actually opened for dumping (Rec 32156).
- **Attacker goal:** with the LSASS PID as the argument, the same command produces a dump of `lsass.exe` from which tools such as Mimikatz/pypykatz extract password hashes, Kerberos tickets and sometimes clear-text passwords. The script takes the target process name as an argument (`notepad.exe` here), so changing it to `lsass.exe` is trivial.
- **What this log does NOT show:** no access to `lsass.exe`. The target was `notepad.exe` (PID 4868). So there is no evidence in this file that credentials were exposed. This looks like a test or demonstration of the technique.
- **Benign explanations considered:** a developer or admin debugging Notepad would use Task Manager, ProcDump or a debugger, not a VBScript in ProgramData that goes through WMI and writes the dump into System32 with a disguised extension. A red-team or detection test is the most likely "benign" story (this is a public attack-sample dataset), but from a SOC point of view the behaviour is still the attacker technique.
- **Verdict:** True Positive (credential-dumping technique executed; actual LSASS dump not evidenced in this log).
- **Confidence:** High for "the comsvcs MiniDump technique was executed", because the command line, file creation and process access with a comsvcs/dbgcore call stack all agree. Low/none for "credentials were stolen", because the target was not LSASS.

## 8. Verification Steps Performed

Windows Event Viewer was **not** used (analysis was done on Linux). Equivalent checks were done on the raw event XML produced by python-evtx.

| # | Step | Result |
|---|---|---|
| 1 | Parsed every record of the EVTX with python-evtx (`Evtx.Evtx`), printing System fields and all EventData fields | 6 records, RecordID 32151-32156, all `Microsoft-Windows-Sysmon/Operational`, Computer `MSEDGEWIN10` |
| 2 | Counted Event IDs | EID 1 x2, EID 7 x2, EID 11 x1, EID 10 x1 |
| 3 | Matched Hayabusa `RecordID` values (32151, 32153, 32154, 32155, 32156) with `EventRecordID` in the raw XML | Matched; all alert details (CommandLine, TargetImage, GrantedAccess) agree with the raw fields |
| 4 | Confirmed key fields in raw XML: `CommandLine`, `ParentImage`, `TargetImage`, `GrantedAccess`, `CallTrace`, `TargetFilename` | Present, values as in section 6 |
| 5 | Checked the target process | `TargetImage` = `C:\Windows\system32\notepad.exe`, `TargetProcessId` 4868 = the PID in the MiniDump command line; not LSASS |
| 6 | Time check: Hayabusa was run with `-U` (UTC); compared with `UtcTime`/`TimeCreated SystemTime` in raw XML | Consistent (UTC) |

Screenshots: none (command-line analysis only).

## 9. Detection Opportunities

| Log source | Event ID | Field(s) to watch | Alert logic (plain words) |
|---|---|---|---|
| Sysmon / Security 4688 | 1 / 4688 | `CommandLine` | `comsvcs` together with `MiniDump` (or ordinal `#24`) and `full` in any process command line |
| Sysmon | 10 | `TargetImage`, `SourceImage`, `CallTrace`, `GrantedAccess` | Any non-allowlisted process opening `lsass.exe`, especially with `comsvcs.dll` or `dbgcore.dll`/`dbghelp.dll` in CallTrace |
| Sysmon | 1 | `ParentImage`, `Image` | `WmiPrvSE.exe` spawning `rundll32.exe`, `cmd.exe` or `powershell.exe` |
| Sysmon | 11 | `TargetFilename`, `Image` | `rundll32.exe` creating files, or large new files in `C:\Windows\System32` written by non-installer processes |
| Sysmon | 1 | `Image`, `CommandLine` | `cscript.exe`/`wscript.exe` executing scripts from `C:\ProgramData` or user-writable paths |

**Optional, detection idea in Sigma style (plain words, not a tested rule):**

```text
title:     comsvcs MiniDump via rundll32 (any target)
log source: Windows Sysmon, process_creation
select:    EventID = 1 AND Image ends with "\rundll32.exe" AND CommandLine contains "comsvcs" AND CommandLine contains "full" AND (CommandLine contains "MiniDump" OR CommandLine contains "#24")
filter:    none expected
condition: select
level:     high
false positives: very rare; authorised red-team tests
```

## 10. Recommended Response

1. **Contain:** isolate `MSEDGEWIN10` from the network; preserve `C:\ProgramData\memdump.vbs` and `C:\Windows\System32\notepad.bin` for analysis before deleting anything.
2. **Scope:** search all hosts for `comsvcs` + `MiniDump` in process command lines, `memdump.vbs`, and Sysmon 10 events targeting `lsass.exe`; review how `cmd.exe` PID 2128 was started and other activity by `IEUser` (LogonId `0xe81e5`).
3. **Eradicate:** remove the script and dump file; look for the delivery mechanism of the script and any persistence.
4. **Recover:** because the dump target was Notepad, credential reset is not strictly required by this log alone; however, if any other evidence shows LSASS access on this host, reset passwords of all accounts that had logged on to it (and the local administrator password).
5. **Escalate / notify:** escalate to tier 2 / IR immediately: this is credential-theft tradecraft run with High integrity, not commodity malware.

## 11. Lessons Learned

- **Technical:** the comsvcs MiniDump technique leaves a clear trail in Sysmon: the command line (EID 1), the dump file (EID 11) and the process access with `comsvcs.dll`/`dbgcore.DLL` in the CallTrace (EID 10). Reading the actual `TargetImage` matters: the file name says "memdump" and the folder says "Credential Access", but the target was Notepad.
- **Tooling:** Hayabusa's command-line rule caught the technique regardless of target; the LSASS-specific process-access rule correctly stayed silent. Two "Sysmon Alert" detections simply re-use the lab's Sysmon config tags.
- **Visibility gaps:** no Security log (logon type/source), no WMI-Activity log (to confirm the WMI call), and no script content (PowerShell/AMSI-style logging does not cover VBScript).
- **Next time I would:** also collect `Microsoft-Windows-WMI-Activity/Operational` and Security 4688/4624 for the same time window, and verify in Event Viewer XML view to practise the Windows-side workflow.

## References

- MITRE ATT&CK: https://attack.mitre.org/techniques/T1003/001/
- MITRE ATT&CK: https://attack.mitre.org/techniques/T1047/ , https://attack.mitre.org/techniques/T1218/011/
- Sample repo: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- Hayabusa: https://github.com/Yamato-Security/hayabusa
- Hayabusa rules: https://github.com/Yamato-Security/hayabusa-rules
