# EVTX-XXX: `<fill in: short title, e.g. "LSASS Memory Dump via comsvcs.dll">`

> Copy this file, rename it to `EVTX-XXX.md`, and replace every `<fill in>`.
> Write only what you saw and verified yourself. If you are not sure, say so.

## 1. Metadata

| Field | Value |
|---|---|
| Report ID | `EVTX-XXX` |
| Analyst | `<fill in: your name or GitHub handle>` |
| Date of analysis | `<fill in: YYYY-MM-DD>` |
| Sample source repo | https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES |
| Sample path in repo | `<fill in: e.g. Credential Access/xxx.evtx>` |
| Local file path | `<fill in: e.g. D:\soc-lab\samples\EVTX-XXX\xxx.evtx>` |
| SHA-256 of sample | `<fill in: output of Get-FileHash>` |
| Log channel(s) | `<fill in: e.g. Security / System / Microsoft-Windows-Sysmon/Operational>` |
| Host name(s) in log | `<fill in: Computer field>` |
| Event time range (UTC) | `<fill in: first event>` to `<fill in: last event>` |
| MITRE ATT&CK tactic | `<fill in>` |
| MITRE ATT&CK technique | `<fill in: Txxxx.xxx Name>` |
| Severity (your assessment) | `<fill in: Low / Medium / High / Critical>` + one-line reason |
| Status | `<fill in: Draft / Complete>` |

## 2. Executive Summary

`<fill in: 3-5 sentences for a non-technical manager. What happened, on which host, when, how bad it is, and what should be done. No jargon without explanation.>`

## 3. Scope & Tools

**In scope:** the single EVTX file listed above. No live host, no memory image, no network capture.

| Tool | Version | Purpose |
|---|---|---|
| Hayabusa | `<fill in: e.g. 4.5.2>` | Sigma-based detection and timeline generation |
| Hayabusa rules | `<fill in: date you ran update-rules>` | Detection rules |
| Timeline Explorer | `<fill in>` | Reviewing the Hayabusa CSV |
| Windows Event Viewer | Built-in | Manual verification of raw events |

**Hayabusa command used:**

```powershell
<fill in: paste the exact command you ran>
```

**Limitations:** `<fill in: e.g. only one log channel available, no 4688 command line, sample is a lab recording so host/user names are not real>`

## 4. Hayabusa Findings Summary

Total detections: `<fill in>` (from the Results Summary printed by Hayabusa)

| Level | Rule Title | Count |
|---|---|---|
| `<fill in: crit/high/med/low/info>` | `<fill in>` | `<fill in>` |
| `<fill in>` | `<fill in>` | `<fill in>` |
| `<fill in>` | `<fill in>` | `<fill in>` |

Notes on noisy / irrelevant alerts: `<fill in: which alerts you judged as noise and why>`

## 5. Timeline of Events

All timestamps in **UTC**. Keep it to the events that tell the story (usually 5-15 rows).

| # | Timestamp (UTC) | Event ID | Host | Description |
|---|---|---|---|---|
| 1 | `<fill in>` | `<fill in>` | `<fill in>` | `<fill in: what happened, in plain words>` |
| 2 | `<fill in>` | `<fill in>` | `<fill in>` | `<fill in>` |
| 3 | `<fill in>` | `<fill in>` | `<fill in>` | `<fill in>` |
| 4 | `<fill in>` | `<fill in>` | `<fill in>` | `<fill in>` |

## 6. Key Evidence

Fill in only the fields that exist in this log. Write `N/A (not in this log)` otherwise.

| Field | Value | Source (Event ID / RecordID) |
|---|---|---|
| Process (Image) | `<fill in>` | `<fill in>` |
| Command line | `<fill in>` | `<fill in>` |
| Parent process | `<fill in>` | `<fill in>` |
| Parent command line | `<fill in>` | `<fill in>` |
| User / Account | `<fill in>` | `<fill in>` |
| Logon type | `<fill in>` | `<fill in>` |
| Source IP / workstation | `<fill in>` | `<fill in>` |
| Destination IP / port | `<fill in>` | `<fill in>` |
| Target process / object | `<fill in: e.g. TargetImage, TargetObject, group name>` | `<fill in>` |
| Other (GrantedAccess, ServiceName, Hashes, etc.) | `<fill in>` | `<fill in>` |

## 7. Analysis: Why Is This Malicious (or Benign)?

> Do not write "Hayabusa said it is high, so it is bad." Explain the reasoning.

- **What normal looks like:** `<fill in: how this program / event usually appears in a healthy environment>`
- **What is different here:** `<fill in: the specific field values that are abnormal and why>`
- **Attacker goal:** `<fill in: what the attacker gains from this action>`
- **Benign explanations considered:** `<fill in: e.g. admin tool, software installer, backup agent; and why you ruled them in or out>`
- **Verdict:** `<fill in: True Positive / False Positive / Needs more data>`
- **Confidence:** `<fill in: Low / Medium / High>` because `<fill in>`

## 8. Verification Steps Performed in Event Viewer

| # | Step | Result |
|---|---|---|
| 1 | Opened the sample with *Action > Open Saved Log...* | `<fill in: number of events shown>` |
| 2 | *Filter Current Log...* by Event ID(s) `<fill in>` | `<fill in: how many matched>` |
| 3 | Matched Hayabusa `RecordID` `<fill in>` with `EventRecordID` in *Details > XML View* | `<fill in: matched / did not match>` |
| 4 | Confirmed key fields (`<fill in: e.g. CommandLine, TargetImage>`) are present in the raw XML | `<fill in>` |
| 5 | Checked the time (Event Viewer shows local time, UTC+7 in Thailand; Hayabusa run with `-U` shows UTC) | `<fill in>` |

Screenshots: `<fill in: e.g. screenshots/EVTX-XXX-eventviewer-1.png>` (blur nothing needed: these are public lab samples)

## 9. Detection Opportunities

| Log source | Event ID | Field(s) to watch | Alert logic (plain words) |
|---|---|---|---|
| `<fill in>` | `<fill in>` | `<fill in>` | `<fill in>` |
| `<fill in>` | `<fill in>` | `<fill in>` | `<fill in>` |

**Optional, detection idea in Sigma style (plain words, not a tested rule):**

```text
title:     <fill in>
log source: <fill in: e.g. Windows Sysmon, process_access>
select:    <fill in: e.g. EventID = X AND FieldA ends with "Y" AND FieldB contains "Z">
filter:    <fill in: known-good exclusions>
condition: select AND NOT filter
level:     <fill in>
false positives: <fill in>
```

## 10. Recommended Response

1. **Contain:** `<fill in: e.g. isolate host from network>`
2. **Scope:** `<fill in: e.g. search other hosts for the same indicator>`
3. **Eradicate:** `<fill in>`
4. **Recover:** `<fill in: e.g. reset passwords of accounts that were logged on>`
5. **Escalate / notify:** `<fill in: who and when>`

## 11. Lessons Learned

- **Technical:** `<fill in: what you learned about this attack or these Event IDs>`
- **Tooling:** `<fill in: what Hayabusa caught well / missed / was noisy>`
- **Visibility gaps:** `<fill in: what logging would have made this easier, e.g. Sysmon, 4688 with command line>`
- **Next time I would:** `<fill in>`

## References

- MITRE ATT&CK: `<fill in: technique URL>`
- Sample repo: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- Hayabusa: https://github.com/Yamato-Security/hayabusa
- `<fill in: any article you read>`
