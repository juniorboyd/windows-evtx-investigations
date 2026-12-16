# การสืบสวน Windows Event Log (Windows Event Log Investigations)

🇬🇧 [English version](README.en.md)

สืบสวน log การโจมตี Windows ที่บันทึกไว้แล้ว (ไฟล์ EVTX) จำนวน 3 กรณี แต่ละกรณีเป็น MITRE ATT&CK tactic ที่ต่างกัน ทุกกรณีสแกนด้วย Hayabusa (ตรวจจับด้วยกฎ Sigma) อ่าน event ดิบทุกรายการ สร้างไทม์ไลน์เวลา UTC ตรวจ event สำคัญเทียบกับ XML ดิบ แล้วเขียนรายงานแบบ incident report

> วิเคราะห์โดยมี AI (Claude) ช่วย และผ่านการรีวิวโดยเจ้าของ repository

> คู่มือทำทีละขั้นตอน: [GUIDE-TH.md](GUIDE-TH.md) | แม่แบบรายงาน: [TEMPLATE.md](TEMPLATE.md)

## สรุปผล 3 กรณี

| ID | Tactic | Technique | ผลตัดสิน | ความรุนแรง | รายงาน |
|---|---|---|---|---|---|
| EVTX-001 | Credential Access | T1003.001 LSASS Memory | True Positive (ใช้เทคนิคจริง แต่เป้าหมายที่ถูก dump คือ `notepad.exe` ไม่ใช่ LSASS) | High | [EVTX-001.md](EVTX-001.md) |
| EVTX-002 | Lateral Movement | T1021.002 SMB/Windows Admin Shares | True Positive | Critical | [EVTX-002.md](EVTX-002.md) |
| EVTX-003 | Persistence | T1098.007 Additional Local or Domain Groups | True Positive | High | [EVTX-003.md](EVTX-003.md) |

**ประเด็นสำคัญของแต่ละกรณี**

- **EVTX-001:** `IEUser` รันสคริปต์ `c:\ProgramData\memdump.vbs` ซึ่งเรียก `rundll32 comsvcs.dll, MiniDump 4868 C:\Windows\System32\notepad.bin full` ผ่าน WMI ใน Sysmon Event 10 เห็นการเข้าถึง `notepad.exe` ด้วยสิทธิ์ `GrantedAccess 0x001fffff` และมี comsvcs/dbgcore ใน CallTrace Hayabusa แจ้งเตือน 11 รายการ (high 3 รายการ รวมถึง "Process Memory Dump Via Comsvcs.DLL") **บทเรียน:** ต้องอ่าน `TargetImage` เสมอ ไม่เชื่อชื่อไฟล์ กฎที่เจาะจง LSASS จึงไม่แจ้งเตือน ซึ่งถูกต้องแล้ว
- **EVTX-002:** เชื่อมต่อ SMB จาก `10.0.2.19` → สร้าง service ชื่อ `hello` ที่มี `ImagePath` เป็น PowerShell แบบเข้ารหัส → `services.exe` → `cmd.exe` → `powershell.exe` ด้วยสิทธิ์ SYSTEM → เชื่อมต่อออกไปที่ `10.0.2.19:4444` shellcode ที่ถอดรหัสแล้วมี IP และพอร์ตเดียวกันฝังอยู่ และ service ถูกปิดใช้งานหลังจากนั้นราว 1.2 วินาที Hayabusa แจ้งเตือน 36 รายการ (high 11 รายการ) **บทเรียน:** การเชื่อมต่อกลับหาผู้โจมตี (C2) ซึ่งเป็นหลักฐานชี้ขาด กลับถูกจัดเป็นแค่ระดับ informational
- **EVTX-003:** `IEUser` (LogonId `0x27a10f`) เพิ่มบัญชี Guest ในตัว (RID 501) และ NETWORK SERVICE (`S-1-5-20`) เข้ากลุ่ม Administrators ห่างกัน 74 วินาที (Event 4732) Hayabusa แจ้งเตือน high 2 รายการ "User Added To Local Admin Grp" **บทเรียน:** การอ่านค่า `MemberSid` คือสิ่งที่ทำให้เห็นชัดว่าเป็นการกระทำที่เป็นอันตราย

## เป้าหมาย

- ฝึกขั้นตอนหลักของงาน SOC Tier 1: **แจ้งเตือน → คัดกรอง → ยืนยัน → สร้างไทม์ไลน์ → เขียนรายงาน**
- แสดงว่าอธิบายได้ว่า **ทำไม** event นั้นอันตราย และ **ยืนยันอย่างไร** ไม่ใช่แค่พูดตามที่เครื่องมือแจ้ง
- ทำความรู้จัก Event ID ของ Windows Security, System และ Sysmon ที่ใช้ตรวจจับในงานจริง

## แหล่งข้อมูล

log การโจมตีที่บันทึกไว้แล้วและเปิดเป็นสาธารณะจาก [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (จัดหมวดตาม ATT&CK tactic) ไม่มีการรันมัลแวร์จริง ไฟล์เป็นแค่ event log ชื่อเครื่องและชื่อผู้ใช้ใน log มาจากแล็บของผู้สร้างตัวอย่าง

## เครื่องมือที่ใช้

| เครื่องมือ | ใช้ทำอะไร |
|---|---|
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) v4.5.2 พร้อมกฎจาก [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) (commit `f7f5fa9`, 2026-12-15) | สแกน EVTX ด้วยกฎ Sigma สร้างไทม์ไลน์ CSV (`dfir-timeline`) และสรุปเป็น HTML |
| [python-evtx](https://github.com/williballenthin/python-evtx) | แปลงทุก event ใน EVTX เป็น XML ดิบ เพื่อยืนยันผลของ Hayabusa และสร้างไทม์ไลน์ |
| Python (`csv`, `base64`, `gzip`) | อ่านผล CSV ของ Hayabusa และถอดรหัส PowerShell payload แบบ static (ไม่ได้รัน) |
| `sha256sum` | คำนวณ hash ของไฟล์หลักฐาน |

**หมายเหตุ:** รายงานใน repo นี้วิเคราะห์บน Linux โดย build Hayabusa 4.5.2 จาก source (`cargo build --release`) เพราะดาวน์โหลดตัวโปรแกรมสำเร็จรูปไม่ได้ เครื่องมี rustc 1.97 (โปรเจคต้องการ 1.99) จึงใช้ `--ignore-rust-version` และแก้โค้ด 1 บรรทัดใน dependency `ys-e01-parser` (ส่วนรองรับไฟล์ disk image E01 ซึ่งไม่ได้ใช้กับ EVTX) ไม่ได้แก้กฎหรือตรรกะการตรวจจับใดๆ **ไม่ได้ใช้** [Timeline Explorer](https://ericzimmerman.github.io/) และ Windows Event Viewer (ขั้นตอนบน Windows ใน [GUIDE-TH.md](GUIDE-TH.md)) แต่ตรวจสอบแบบเดียวกันจาก XML ดิบของ python-evtx แทน

## ขั้นตอนการวิเคราะห์

1. **เก็บตัวอย่าง:** ดาวน์โหลดตัวอย่างกรณีละ 1 ไฟล์ และบันทึก SHA-256 (`sha256sum`)
2. **สแกน:** ดึงกฎ hayabusa-rules ล่าสุด แล้วรัน
   `hayabusa dfir-timeline -f <sample.evtx> -o <case>.csv -w -p verbose -U -C -s -K -H <case>.html`
3. **คัดกรอง:** อ่าน CSV เรียงตาม `Timestamp` ดูระดับ high/medium ก่อน จัดกลุ่มตาม `RuleTitle` แล้วอ่าน `Details` และ `RuleFile`
4. **ยืนยัน:** แปลงทุก event ของไฟล์เดียวกันด้วย python-evtx จับคู่ `RecordID` ของ Hayabusa กับ `EventRecordID` แล้วยืนยันค่าสำคัญใน XML ดิบ (บน Windows ทำได้ใน Event Viewer มุมมอง XML ดู GUIDE-TH.md)
5. **สร้างไทม์ไลน์:** เรียงเวลา UTC (`UtcTime` ของ Sysmon / `TimeCreated`) เชื่อม event ของ process, เครือข่าย, registry และบัญชีผู้ใช้เข้าด้วยกัน
6. **วิเคราะห์:** เทียบกับพฤติกรรมปกติ พิจารณาคำอธิบายที่ไม่เป็นอันตราย แล้วบันทึกผลตัดสินและระดับความมั่นใจ
7. **เขียนรายงาน:** เพิ่มโอกาสในการตรวจจับ แนวทางรับมือ และบทเรียน ตาม [TEMPLATE.md](TEMPLATE.md)

## ทักษะที่แสดง

- วิเคราะห์ Windows event log (Security 4624/4625/4672/4688/4697/4698/4720/4732/1102, System 7045, Sysmon 1/3/8/10/11/13)
- ตรวจจับด้วยกฎ Sigma ผ่าน Hayabusa (build จาก source) และคัดกรองผล (แยก true positive ออกจาก noise)
- สร้างไทม์ไลน์ UTC และโยง event เข้าด้วยกัน (ProcessGuid, LogonId, RecordID)
- ยืนยันผลของเครื่องมือเทียบกับ log ดิบ (XML จาก python-evtx)
- ถอดรหัส PowerShell payload ที่ถูกซ่อนแบบ static โดยไม่รัน
- จับคู่กิจกรรมกับ tactic และ technique ของ MITRE ATT&CK
- เขียนไอเดียการตรวจจับ (Event ID + เงื่อนไขของ field แบบ Sigma)
- เขียนรายงานเหตุการณ์ให้ทั้งคนสายเทคนิคและไม่ใช่สายเทคนิคอ่านได้ พร้อมแนวทางรับมือ
- จัดการอย่างปลอดภัย: ตัวอย่างเป็นแค่ event log (ไม่รันมัลแวร์) ถอดรหัส payload แบบ static บันทึก hash หลักฐานด้วย SHA-256 และไม่เก็บไฟล์ตัวอย่างหรือเครื่องมือไว้ใน repo

## ไฟล์ใน repo

```
README.md        <- ไฟล์นี้ (ภาษาไทย)
README.en.md     <- ฉบับภาษาอังกฤษ
GUIDE-TH.md      <- คู่มือทีละขั้นตอน (ติดตั้ง, คำสั่ง, ตาราง Event ID, checklist)
TEMPLATE.md      <- แม่แบบรายงานเปล่า
EVTX-001.md      <- รายงาน Credential Access
EVTX-002.md      <- รายงาน Lateral Movement
EVTX-003.md      <- รายงาน Persistence
```

## ข้อสงวนสิทธิ์

ตัวอย่างเป็นข้อมูลวิจัยสาธารณะที่บันทึกในแล็บ ผลวิเคราะห์ในรายงานมาจากการวิเคราะห์ไฟล์เหล่านั้นโดยตรง โดยมี AI ช่วย
