# คู่มือโปรเจกต์: Windows Event Log Investigations (ภาษาไทย)

คู่มือนี้พาทำทีละขั้น ตั้งแต่ดาวน์โหลดเครื่องมือ จนเขียนรายงานสืบสวน 3 ฉบับ (EVTX-001, EVTX-002, EVTX-003)
ไม่ต้องเขียนโค้ดเป็น แค่ copy คำสั่งไปวางใน PowerShell ได้

> ข้อมูลเวอร์ชันในคู่มือนี้ตรวจสอบล่าสุดเมื่อ ธ.ค. 2026 (Hayabusa 4.5.2, Timeline Explorer 2026.11.0 บน .NET 10)
> ถ้าคุณมาอ่านทีหลัง เวอร์ชันอาจเปลี่ยน ให้ดูหน้า Releases เสมอ

---

## สารบัญ

1. [ภาพรวม: เราจะทำอะไร](#1-ภาพรวม-เราจะทำอะไร)
2. [เตรียมโฟลเดอร์บนไดรฟ์ 500 GB](#2-เตรียมโฟลเดอร์บนไดรฟ์-500-gb)
3. [Windows Defender กับไฟล์ในแล็บ](#3-windows-defender-กับไฟล์ในแล็บ)
4. [ดาวน์โหลดเครื่องมือและไฟล์ตัวอย่าง](#4-ดาวน์โหลดเครื่องมือและไฟล์ตัวอย่าง)
5. [รัน Hayabusa](#5-รัน-hayabusa)
6. [ใช้ Timeline Explorer อ่านผล](#6-ใช้-timeline-explorer-อ่านผล)
7. [ยืนยันใน Event Viewer](#7-ยืนยันใน-event-viewer)
8. [ตาราง Event ID สำคัญ (Cheat Sheet)](#8-ตาราง-event-id-สำคัญ-cheat-sheet)
9. [วิธีสร้าง Timeline](#9-วิธีสร้าง-timeline)
10. [หัวใจของรายงาน: อธิบาย "ทำไม" และ "ตรวจยังไง"](#10-หัวใจของรายงาน-อธิบาย-ทำไม-และ-ตรวจยังไง)
11. [Checklist ก่อนบอกว่ารายงานเสร็จ](#11-checklist-ก่อนบอกว่ารายงานเสร็จ)
12. [ปัญหาที่พบบ่อย](#12-ปัญหาที่พบบ่อย)
13. [อภิธานศัพท์ (Glossary)](#13-อภิธานศัพท์-glossary)

---

## 1. ภาพรวม: เราจะทำอะไร

```
ไฟล์ .evtx (log การโจมตีที่อัดไว้แล้ว)
      |
      v
Hayabusa  -->  ไฟล์ CSV (รายการ alert + timeline)
      |
      v
Timeline Explorer  -->  เรียงเวลา, กรอง Level, จัดกลุ่ม RuleTitle
      |
      v
Event Viewer  -->  เปิด log ดิบ ตรวจว่า alert เป็นจริง (verify)
      |
      v
รายงาน EVTX-00X.md  -->  อธิบายว่าเกิดอะไร ทำไมอันตราย ตรวจยังไง ควรตอบสนองยังไง
```

**ไฟล์ตัวอย่าง (ตรวจแล้วว่ามีอยู่จริงใน repo):**

| รายงาน | MITRE Tactic | ไฟล์ใน repo `sbousseaden/EVTX-ATTACK-SAMPLES` | Technique |
|---|---|---|---|
| EVTX-001 | Credential Access | `Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx` | T1003.001 LSASS Memory |
| EVTX-002 | Lateral Movement | `Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx` | T1021.002 SMB/Windows Admin Shares (+ T1569.002 Service Execution) |
| EVTX-003 | Persistence | `Persistence/Network_Service_Guest_added_to_admins_4732.evtx` | T1098.007 Additional Local or Domain Groups |

> ไฟล์เหล่านี้เป็น **log** (บันทึกเหตุการณ์) ไม่ใช่มัลแวร์ เปิดดูได้ไม่ทำให้เครื่องติดไวรัส
> แต่เนื้อหาข้างในมีคำอย่าง `mimikatz`, คำสั่ง PowerShell แปลก ๆ ซึ่งโปรแกรม antivirus อาจตกใจได้ (ดูข้อ 3)

ทำไมเลือก 3 ไฟล์นี้:
- **EVTX-001** มีหลาย Event ID ของ Sysmon (1, 7, 10, 11) ได้ฝึกต่อจุดจาก "ใครสั่ง" ไปถึง "เขียนไฟล์อะไร"
- **EVTX-002** มี Sysmon 1, 3, 10, 13, 18 ได้ฝึกดู process, network, registry ในเรื่องเดียว
- **EVTX-003** เป็น Security log (4732) ที่เปิดใน Event Viewer อ่านง่าย เหมาะฝึก verify แบบละเอียด

(รายการ Event ID ข้างบนมาจากไฟล์ `evtx_data.csv` ใน repo เอง คุณต้องยืนยันเองอีกครั้งตอนทำงาน)

---

## 2. เตรียมโฟลเดอร์บนไดรฟ์ 500 GB

ไดรฟ์ C: เหลือที่น้อย (~41 GB) อย่าเก็บของแล็บไว้ที่ C: ให้ใช้ SSD ตัวที่สอง

**ขั้นที่ 1: ดูว่า SSD 500 GB ใช้ตัวอักษรอะไร**
เปิด File Explorer > This PC ดูว่าไดรฟ์ขนาด ~465 GB ชื่ออะไร (ส่วนใหญ่เป็น `D:` แต่อาจเป็น `E:`)
ในคู่มือนี้จะใช้ `D:` ถ้าของคุณไม่ใช่ D: ให้เปลี่ยน `D:` ในทุกคำสั่งเป็นตัวอักษรของคุณ

**ขั้นที่ 2: เปิด PowerShell**
กดปุ่ม Windows พิมพ์ `PowerShell` แล้วกด Enter (ไม่ต้อง Run as administrator)

**ขั้นที่ 3: copy คำสั่งนี้ไปวาง แล้วกด Enter**

```powershell
New-Item -ItemType Directory -Force -Path `
  "D:\soc-lab\tools", `
  "D:\soc-lab\samples\EVTX-001", `
  "D:\soc-lab\samples\EVTX-002", `
  "D:\soc-lab\samples\EVTX-003", `
  "D:\soc-lab\results", `
  "D:\soc-lab\screenshots"
```

ผลลัพธ์ที่ได้:

```
D:\soc-lab\
  tools\          <- Hayabusa, Timeline Explorer
  samples\        <- ไฟล์ .evtx แยกตามรายงาน
  results\        <- CSV / HTML ที่ Hayabusa สร้าง
  screenshots\    <- ภาพหน้าจอสำหรับใส่ในรายงาน
```

> ข้อควรระวัง: อย่าใช้ชื่อโฟลเดอร์ที่มีช่องว่าง (space) ถ้าเลี่ยงได้ Hayabusa บน Windows มีปัญหากับ path ที่มีช่องว่างถ้าไม่ใส่เครื่องหมาย `"..."` ครอบ

---

## 3. Windows Defender กับไฟล์ในแล็บ

### ทำไม Defender ถึงเตือน?

- เอกสารของ Hayabusa เองบอกว่า antivirus/EDR อาจเตือนตอนดาวน์โหลดหรือรัน เพราะไฟล์ rule (`.yml`) มีคำอย่าง `mimikatz` และคำสั่ง PowerShell ที่น่าสงสัยอยู่ข้างใน (เพราะ rule ต้อง "รู้จัก" ของร้ายถึงจะจับได้) ทีมผู้พัฒนาระบุว่าเป็น **false positive**
- ไฟล์ `.evtx` ตัวอย่างก็อาจมีข้อความแบบเดียวกันข้างใน
- Defender อาจทำให้ Hayabusa รันช้าในครั้งแรก เพราะสแกนทุกไฟล์ rule

### ทำอย่างไร (ทำเฉพาะเมื่อจำเป็น)

1. **ลองดาวน์โหลดและรันตามปกติก่อน** ถ้าไม่มีอะไรถูกลบหรือบล็อก ไม่ต้องทำอะไรเพิ่ม
2. ถ้า Defender ลบ/กักกันไฟล์ในแล็บ ให้เพิ่ม exclusion **เฉพาะโฟลเดอร์ `D:\soc-lab\tools\hayabusa` และ `D:\soc-lab\samples` เท่านั้น** (อย่าใส่ทั้ง `D:\soc-lab` เพราะโฟลเดอร์ `phishing-samples` เก็บไฟล์แนบจากอีเมลอันตรายจริง ต้องให้ Defender สแกนต่อไป):
   - เปิด **Windows Security** > **Virus & threat protection**
   - ใต้ "Virus & threat protection settings" กด **Manage settings**
   - เลื่อนลงไปที่ **Exclusions** > **Add or remove exclusions**
   - กด **Add an exclusion** > **Folder** > เลือกทีละโฟลเดอร์ข้างต้น
3. **ห้าม** ปิด Real-time protection ทั้งเครื่อง และ **ห้าม** exclude ทั้งไดรฟ์ D: หรือ C:

### เข้าใจความเสี่ยงก่อนกด

- Exclusion แปลว่า "Defender จะไม่สแกนโฟลเดอร์นี้เลย" ถ้าวันหนึ่งคุณเผลอดาวน์โหลดไฟล์อันตรายจริงไปไว้ในนั้น Defender จะไม่ช่วยคุณ
- ดังนั้น ให้ใส่ในโฟลเดอร์ที่ exclude ไว้ **เฉพาะ** ของจากแหล่งที่ตรวจแล้ว: GitHub ของ Yamato-Security, เว็บของ Eric Zimmerman, และ repo `sbousseaden/EVTX-ATTACK-SAMPLES`
- อย่าดับเบิลคลิกรันไฟล์ `.exe` แปลก ๆ ในโฟลเดอร์นี้
- **ทำเสร็จทั้ง 3 รายงานแล้ว ให้กลับไปลบ exclusion ออก** (Add or remove exclusions > กดที่ `D:\soc-lab` > Remove)

> ทางเลือก: Hayabusa มีแพ็กเกจชื่อ `...-win-x64-live-response.zip` ที่เข้ารหัส rule ไว้ในไฟล์เดียว เพื่อลด false positive จาก antivirus
> แต่สำหรับมือใหม่แนะนำแพ็กเกจปกติ (`win-x64.zip`) เพราะเห็นไฟล์ rule และเรียนรู้ได้มากกว่า

> ทักษะที่ได้: การอธิบายได้ว่า "ทำไมเพิ่ม exclusion และจำกัดขอบเขตอย่างไร" คือสิ่งที่ SOC analyst ต้องตอบหัวหน้าได้จริง เขียนเรื่องนี้ไว้ใน README ของโปรเจกต์ได้เลย

---

## 4. ดาวน์โหลดเครื่องมือและไฟล์ตัวอย่าง

### 4.1 Hayabusa

1. ไปที่ https://github.com/Yamato-Security/hayabusa/releases
2. เวอร์ชันล่าสุดที่ตรวจตอนเขียนคู่มือคือ **v4.5.2** (8 ธ.ค. 2026)
3. กด **Assets** แล้วดาวน์โหลดไฟล์ **`hayabusa-4.5.2-win-x64.zip`**
   - เลือก `win-x64` เพราะ Ryzen 5 4500 เป็น 64-bit (x64)
   - **ไม่ใช่** `win-aarch64` (สำหรับ CPU ARM), **ไม่ใช่** `win-x86` (32-bit), **ไม่ใช่** `all-platforms`
4. แตกไฟล์ (คลิกขวา > Extract All...) ไปที่ `D:\soc-lab\tools\hayabusa`
5. ข้างในจะมีไฟล์ `hayabusa-4.5.2-win-x64.exe`, โฟลเดอร์ `rules`, `config` ฯลฯ

**เปลี่ยนชื่อ exe ให้สั้น** (คำสั่งในคู่มือจะได้ใช้ได้ทุกเวอร์ชัน):

```powershell
Set-Location "D:\soc-lab\tools\hayabusa"
Get-ChildItem hayabusa-*-win-x64.exe | Rename-Item -NewName "hayabusa.exe"
Get-ChildItem
```

ถ้าเห็น `hayabusa.exe` ในรายการ แปลว่าถูกต้อง

### 4.2 Timeline Explorer (Eric Zimmerman)

1. ไปที่ https://ericzimmerman.github.io/
2. หา **Timeline Explorer** ดาวน์โหลด `TimelineExplorer.zip` (ลิงก์ตอนตรวจ: https://download.ericzimmermanstools.com/net/TimelineExplorer.zip)
3. แตกไฟล์ไปที่ `D:\soc-lab\tools\TimelineExplorer`
4. **ต้องมี .NET Desktop Runtime**: ตอนตรวจ Timeline Explorer (เวอร์ชัน 2026.11.0) เป็นแบบ **.NET 10 เท่านั้น**
   - ไปที่ https://dotnet.microsoft.com/en-us/download/dotnet/10.0
   - เลือก **.NET Desktop Runtime** (ไม่ใช่ ".NET Runtime" เฉย ๆ และไม่ใช่ SDK) แบบ **Windows x64 Installer**
   - เว็บของ Eric Zimmerman ย้ำว่าต้องเป็น **Desktop** runtime สำหรับโปรแกรม GUI
   - ถ้ายังไม่ได้ติดตั้ง ตอนเปิด `TimelineExplorer.exe` จะมีหน้าต่างเด้งบอกให้ติดตั้ง
   - ตัวติดตั้ง .NET จะลงที่ C: เป็นปกติ (ใช้พื้นที่ไม่มาก) ไม่ต้องย้าย

> ถ้าเว็บบอกเวอร์ชัน .NET ต่างจากนี้ ให้ทำตามที่เว็บบอก (เขาอัปเดตเวอร์ชัน .NET เป็นระยะ)

### 4.3 ไฟล์ตัวอย่าง .evtx

ไม่ต้องดาวน์โหลดทั้ง repo เอาแค่ 3 ไฟล์

**วิธีที่ 1 (ง่ายสุด ผ่านเว็บ):**
1. เปิด https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
2. คลิกเข้าโฟลเดอร์ tactic (เช่น `Credential Access`) > คลิกชื่อไฟล์
3. กดปุ่ม **Download raw file** (ไอคอนลูกศรลง มุมขวาบนของหน้าไฟล์)
4. ย้ายไฟล์ไปไว้ในโฟลเดอร์ของรายงานนั้น:

| ไฟล์ | ย้ายไปที่ |
|---|---|
| `sysmon_10_1_memdump_comsvcs_minidump.evtx` | `D:\soc-lab\samples\EVTX-001\` |
| `LM_sysmon_psexec_smb_meterpreter.evtx` | `D:\soc-lab\samples\EVTX-002\` |
| `Network_Service_Guest_added_to_admins_4732.evtx` | `D:\soc-lab\samples\EVTX-003\` |

**วิธีที่ 2 (PowerShell):** ใช้รูปแบบลิงก์ raw มาตรฐานของ GitHub (ถ้าใช้ไม่ได้ ให้ใช้วิธีที่ 1)

```powershell
$base = "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/raw/master"
Invoke-WebRequest "$base/Credential%20Access/sysmon_10_1_memdump_comsvcs_minidump.evtx" -OutFile "D:\soc-lab\samples\EVTX-001\sysmon_10_1_memdump_comsvcs_minidump.evtx"
Invoke-WebRequest "$base/Lateral%20Movement/LM_sysmon_psexec_smb_meterpreter.evtx" -OutFile "D:\soc-lab\samples\EVTX-002\LM_sysmon_psexec_smb_meterpreter.evtx"
Invoke-WebRequest "$base/Persistence/Network_Service_Guest_added_to_admins_4732.evtx" -OutFile "D:\soc-lab\samples\EVTX-003\Network_Service_Guest_added_to_admins_4732.evtx"
```

**บันทึก hash ของไฟล์** (ใส่ในช่อง SHA-256 ของรายงาน เพื่อพิสูจน์ว่าวิเคราะห์ไฟล์ไหน):

```powershell
Get-FileHash "D:\soc-lab\samples\*\*.evtx" -Algorithm SHA256 | Format-List Path, Hash
```

> โฟลเดอร์ tactic อื่น ๆ ใน repo (ตรวจแล้ว): `Command and Control`, `Credential Access`, `Defense Evasion`, `Discovery`, `Execution`, `Lateral Movement`, `Persistence`, `Privilege Escalation`, `Other` (และ `AutomatedTestingTools`)
> ถ้าทำ 3 รายงานเสร็จแล้วอยากทำเพิ่ม เลือกจากโฟลเดอร์อื่นได้

---

## 5. รัน Hayabusa

> **สำคัญ:** บทความ/วิดีโอสอนเก่า ๆ ใช้คำสั่ง `csv-timeline` แต่ตั้งแต่ Hayabusa **v4.0.0** คำสั่ง `csv-timeline` และ `json-timeline` ถูกรวมเป็น **`dfir-timeline`** แล้ว (ผลลัพธ์เป็น CSV โดยปริยาย)
> ถ้าคุณใช้เวอร์ชัน 4.x ให้ใช้ `dfir-timeline` ตามคู่มือนี้

### 5.1 เข้าโฟลเดอร์ Hayabusa

```powershell
Set-Location "D:\soc-lab\tools\hayabusa"
```

### 5.2 อัปเดต rule (ทำครั้งแรก และทำซ้ำก่อนเริ่มรายงานใหม่)

```powershell
.\hayabusa.exe update-rules
```

จดวันที่ที่รันไว้ ใส่ในช่อง "Hayabusa rules" ของรายงาน

### 5.3 สแกนไฟล์ตัวอย่าง (copy ไปวางทีละบล็อก)

**EVTX-001**
```powershell
.\hayabusa.exe dfir-timeline -f "D:\soc-lab\samples\EVTX-001\sysmon_10_1_memdump_comsvcs_minidump.evtx" -o "D:\soc-lab\results\EVTX-001.csv" -w -p verbose -U -s -H "D:\soc-lab\results\EVTX-001.html"
```

**EVTX-002**
```powershell
.\hayabusa.exe dfir-timeline -f "D:\soc-lab\samples\EVTX-002\LM_sysmon_psexec_smb_meterpreter.evtx" -o "D:\soc-lab\results\EVTX-002.csv" -w -p verbose -U -s -H "D:\soc-lab\results\EVTX-002.html"
```

**EVTX-003**
```powershell
.\hayabusa.exe dfir-timeline -f "D:\soc-lab\samples\EVTX-003\Network_Service_Guest_added_to_admins_4732.evtx" -o "D:\soc-lab\results\EVTX-003.csv" -w -p verbose -U -s -H "D:\soc-lab\results\EVTX-003.html"
```

### 5.4 แต่ละ option หมายถึงอะไร

| Option | ความหมาย | ทำไมใช้ |
|---|---|---|
| `dfir-timeline` | สร้าง timeline (CSV เป็นค่าเริ่มต้น) | คำสั่งหลักของงานนี้ |
| `-f <ไฟล์>` | สแกนไฟล์ .evtx ไฟล์เดียว | เราสแกนทีละรายงาน |
| `-d <โฟลเดอร์>` | สแกนทุกไฟล์ในโฟลเดอร์ (ใช้แทน `-f`) | ถ้ามีหลายไฟล์ในเคสเดียว เช่น `-d "D:\soc-lab\samples\EVTX-001"` (ห้ามมี `\` ปิดท้าย path) |
| `-o <ไฟล์>` | บันทึกผลเป็นไฟล์ | เอาไปเปิดใน Timeline Explorer |
| `-w` (`--no-wizard`) | ไม่ต้องถามคำถาม scan wizard, สแกนด้วย rule ทั้งหมด | ถ้าไม่ใส่ จะมี wizard ถามว่าจะใช้ rule ชุดไหน (core, core+, core++ ฯลฯ) |
| `-p verbose` | เลือก output profile | `verbose` เพิ่มคอลัมน์ MitreTactics, MitreTags, RuleFile, EvtxFile จาก profile `standard` |
| `-U` (`--utc`) | แสดงเวลาเป็น UTC | ค่าเริ่มต้นเป็นเวลาเครื่อง รายงานเราใช้ UTC |
| `-s` (`--sort`) | เรียงผลตามเวลาก่อนบันทึก | อ่านง่าย (ใช้ RAM มากขึ้น แต่ไฟล์เล็กไม่มีปัญหา) |
| `-H <ไฟล์.html>` | สร้างรายงานสรุปแบบ HTML | ดูภาพรวมจำนวน alert ใน browser ได้ |
| `-C` (`--clobber`) | อนุญาตให้เขียนทับไฟล์ผลเดิม | ถ้ารันซ้ำแล้วขึ้น error ว่ามีไฟล์อยู่แล้ว ให้เติม `-C` |
| `-m <level>` (`--min-level`) | โหลดเฉพาะ rule ที่ระดับ >= ที่กำหนด | เช่น `-m medium` ตัด informational/low ออก ลด noise (ค่าเริ่มต้น `informational`) |
| `-A` (`--enable-all-rules`) | ปิด channel filter ของ rule | ใช้เมื่อไฟล์ .evtx รวมหลาย channel ในไฟล์เดียว (ดูข้อ 12) |

**Profile ที่มีให้เลือก** (ดูได้ด้วย `.\hayabusa.exe list-profiles`):
`minimal`, `standard` (ค่าเริ่มต้น), `verbose`, `all-field-info`, `all-field-info-verbose`, `super-verbose`, `timesketch-minimal`, `timesketch-verbose`
ถ้าอยากเห็นทุก field ของ event ให้ลอง `-p all-field-info-verbose` หรือ `-p super-verbose` (ไฟล์ใหญ่ขึ้น)

**ถ้าอยากลองใช้ wizard:** รันโดยไม่ใส่ `-w` แล้วตอบคำถามด้วยลูกศร/Enter
- `core` = rule สถานะ test/stable ระดับ high ขึ้นไป (เทียบเท่า `--exclude-status deprecated,unsupported,experimental --min-level high`)
- `core+` = เหมือน core แต่ระดับ medium ขึ้นไป
- `core++` = รวม rule experimental ด้วย ระดับ medium ขึ้นไป
สำหรับโปรเจกต์นี้แนะนำ `-w` (เห็นทุก alert รวม informational) เพราะไฟล์ตัวอย่างเล็ก และ event informational ช่วยต่อ timeline ได้

### 5.5 อ่านผลบนหน้าจอ

หลังรันเสร็จ Hayabusa จะพิมพ์ **Results Summary** เช่น จำนวน detection แยกตาม level, rule ที่เจอบ่อย, เวลาของ detection แรก/สุดท้าย
ถ่ายภาพหน้าจอเก็บไว้ที่ `D:\soc-lab\screenshots\` และ copy ตัวเลขไปใส่ตาราง "Hayabusa Findings Summary" ในรายงาน

> ถ้าตัวอักษรบนหน้าจอเพี้ยน ให้ใช้ **Windows Terminal** (มีใน Windows 11, Windows 10 ติดตั้งจาก Microsoft Store) หรือเติม `-q` เพื่อไม่แสดงข้อความปิดท้าย

> คำสั่งเสริมที่มีประโยชน์: `.\hayabusa.exe logon-summary -f <ไฟล์>` สรุป logon สำเร็จ/ล้มเหลว ใช้กับไฟล์ Security log ที่มี 4624/4625

---

## 6. ใช้ Timeline Explorer อ่านผล

### 6.1 เปิดไฟล์
1. ดับเบิลคลิก `D:\soc-lab\tools\TimelineExplorer\TimelineExplorer.exe`
2. **File > Open** > เลือก `D:\soc-lab\results\EVTX-001.csv`
3. ล่างสุดจะเห็น `Total lines` และ `Visible lines` (จำนวนแถวที่แสดงหลังกรอง)

### 6.2 คอลัมน์ที่ต้องดู (profile `verbose`)

Timeline Explorer อาจแสดงชื่อคอลัมน์แบบเว้นวรรค เช่น `RuleTitle` เป็น `Rule Title`

| คอลัมน์ | ดูอะไร |
|---|---|
| `Timestamp` | เวลาเกิดเหตุ (UTC เพราะใส่ `-U`) |
| `RuleTitle` | ชื่อ rule ที่ match = "Hayabusa คิดว่าเกิดอะไร" |
| `Level` | ความรุนแรง: `crit` (critical), `high`, `med` (medium), `low`, `info` (informational) |
| `Computer` | ชื่อเครื่อง |
| `Channel` | log ไหน เช่น `Sec` (Security), `Sysmon`, `Sys` (System) (Hayabusa ย่อชื่อไว้) |
| `EventID` | หมายเลข event (ดูตารางข้อ 8) |
| `RecordID` | **เลขประจำ event** ใช้หา event เดียวกันใน Event Viewer |
| `Details` | สรุป field สำคัญ เช่น command line, user, IP, process |
| `ExtraFieldInfo` | field อื่น ๆ ที่ไม่อยู่ใน Details |
| `MitreTactics` / `MitreTags` | tactic/technique ของ MITRE ATT&CK ที่ rule ผูกไว้ |
| `RuleFile` | ไฟล์ rule (.yml) อยากรู้ว่า rule จับอะไร ไปเปิดอ่านใน `D:\soc-lab\tools\hayabusa\rules\` |

ขั้นตอนอ่าน:

1. **เรียงตามเวลา:** คลิกหัวคอลัมน์ `Timestamp` (คลิกซ้ำเพื่อสลับเก่าไปใหม่/ใหม่ไปเก่า) ให้เรียงจาก **เก่าไปใหม่** เพื่ออ่านเป็นเรื่องราว
2. **กรองตาม Level:** เอาเมาส์ไปวางมุมขวาบนของหัวคอลัมน์ `Level` จะมีไอคอนกรวยสีดำ (filter) กดแล้วติ๊ก `crit` และ `high` ก่อน ดูของสำคัญสุด แล้วค่อยเพิ่ม `med`, `low`, `info`
3. **จัดกลุ่มตาม RuleTitle:** ลากหัวคอลัมน์ `RuleTitle` ไปวางในแถบด้านบนที่เขียนว่า "Drag a column header here to group by that column" (หรือคลิกขวาที่หัวคอลัมน์ > **Group By This Column**) จะเห็นว่าแต่ละ rule มีกี่แถว นำตัวเลขไปใส่ตาราง `Level | Rule Title | Count`
4. **ดูรายละเอียดแถว:** คลิกเซลล์ `Details` ที่ยาว ๆ แล้วอ่านทั้งหมด (ขยายความกว้างคอลัมน์ได้)
5. **ค้นหา:** พิมพ์ในช่องค้นหาด้านบน เช่น `lsass`, `powershell`, `Administrators` ระบบจะแสดงเฉพาะแถวที่มีคำนั้น
6. **ทำเครื่องหมาย:** ติ๊กคอลัมน์ `Tag` ด้านซ้ายสุดในแถวที่จะใส่ในรายงาน
7. **ซ่อน noise:** ใช้ filter ของ `RuleTitle` เอาติ๊กออกจาก rule ที่คุณตัดสินแล้วว่าเป็น noise (และเขียนเหตุผลในรายงาน)
8. **ใส่สี (ไม่บังคับ):** คลิกขวาที่หัว `Level` > Conditional Formatting > Highlight Cell Rules > Equal To... พิมพ์ `crit` เลือก Red Fill ติ๊ก "Apply formatting to an entire row"

> คู่มือ Timeline Explorer ฉบับละเอียดจากทีม Hayabusa: https://yamato-security.github.io/hayabusa/ (หัวข้อ Importing > Timeline Explorer) เว็บนี้มีภาษาไทยด้วย

---

## 7. ยืนยันใน Event Viewer

ทำไมต้อง verify: Hayabusa เป็นเครื่องมือ "แจ้งเตือน" ซึ่งอาจผิดได้ (false positive) หรือสรุป field ไม่ครบ
นักวิเคราะห์ SOC ต้องไปดู **ข้อมูลดิบ** เองก่อนสรุป

### 7.1 เปิดไฟล์ .evtx
1. กด `Win + R` พิมพ์ `eventvwr.msc` กด Enter
2. เมนู **Action** > **Open Saved Log...**
3. เลือกไฟล์ เช่น `D:\soc-lab\samples\EVTX-001\sysmon_10_1_memdump_comsvcs_minidump.evtx`
4. ตั้งชื่อที่แสดง (Display name) เช่น `EVTX-001` กด OK
5. log จะไปอยู่ใต้ **Saved Logs** ทางซ้าย

### 7.2 กรองตาม Event ID
1. คลิก log ที่เพิ่งเปิด
2. ทางขวากด **Filter Current Log...**
3. ช่อง `<All Event IDs>` พิมพ์เลข เช่น `10` หรือหลายตัว `1,10,11` กด OK
4. ล้าง filter: **Clear Filter**

### 7.3 หา event เดียวกับที่ Hayabusa เจอ
1. ดับเบิลคลิก event > แท็บ **Details** > เลือก **XML View**
2. ดู `<EventRecordID>` ต้องตรงกับ `RecordID` ในไฟล์ CSV ของ Hayabusa
3. ดู field ใน `<EventData>` เช่น `CommandLine`, `TargetImage`, `GrantedAccess`, `MemberSid` แล้วเทียบกับ `Details`

### 7.4 เรื่องที่มือใหม่มักงง
- **เวลา:** Event Viewer แสดงเป็น **เวลาเครื่อง (ไทย UTC+7)** แต่ CSV ที่ใส่ `-U` เป็น **UTC** ต่างกัน 7 ชั่วโมง ไม่ใช่ข้อผิดพลาด ใน XML View ช่อง `TimeCreated SystemTime` เป็น UTC
- **ข้อความ "The description for Event ID ... cannot be found":** เกิดกับ log ของ Sysmon ถ้าเครื่องคุณไม่ได้ติดตั้ง Sysmon (Windows ไม่มีไฟล์แปลข้อความ) **ไม่เป็นไร** ข้อมูลยังอยู่ครบ ให้ดูใน **Details > XML View**
- **ชื่อเครื่อง/ผู้ใช้ใน log** เป็นเครื่องแล็บของผู้สร้าง sample ไม่ใช่เครื่องคุณ

### 7.5 จดสิ่งที่ทำลงรายงาน
ในหัวข้อ "Verification Steps Performed in Event Viewer" ให้เขียนเป็นขั้น ๆ ว่ากรองอะไร เจอกี่ event, RecordID ตรงไหม, field ไหนยืนยันอะไร และแนบภาพหน้าจอ

---

## 8. ตาราง Event ID สำคัญ (Cheat Sheet)

### Security log (Channel: Security)

| Event ID | ชื่อ | ความหมาย (ไทย) | ดู field อะไร / จุดน่าสงสัย |
|---|---|---|---|
| **4624** | An account was successfully logged on | เข้าระบบสำเร็จ | `TargetUserName`, `LogonType`, `IpAddress`, `WorkstationName`, `LogonProcessName` |
| **4625** | An account failed to log on | เข้าระบบล้มเหลว | ล้มเหลวหลายครั้งติดกันจาก IP เดียว = อาจเป็น brute force / password spray ดู `Status`/`SubStatus` |
| **4672** | Special privileges assigned to new logon | logon นั้นได้สิทธิ์ระดับสูง (เช่น admin) | มักเกิดคู่กับ 4624 ของบัญชี admin ดูว่าบัญชีที่ไม่ควรเป็น admin ได้สิทธิ์นี้ไหม |
| **4688** | A new process has been created | มี process ใหม่เริ่มทำงาน | `NewProcessName`, `ParentProcessName`; command line จะมีก็ต่อเมื่อเปิด policy "Include command line in process creation events" |
| **4697** | A service was installed in the system | ติดตั้ง service ใหม่ (Security log) | ชื่อ service แปลก, path อยู่ใน Temp/ADMIN$, ใช้ cmd/powershell |
| **4698** | A scheduled task was created | สร้าง scheduled task | ชื่อ task และคำสั่งที่ task จะรัน (persistence ยอดนิยม) |
| **4720** | A user account was created | สร้างบัญชีผู้ใช้ใหม่ | ใครสร้าง (`Subject...`) สร้างบัญชีชื่ออะไร นอกเวลางานไหม |
| **4732** | A member was added to a security-enabled local group | เพิ่มสมาชิกเข้า local group | ถ้า group คือ `Administrators` = ได้สิทธิ์ admin ดู `MemberSid`, `TargetUserName` (ชื่อ group), `SubjectUserName` |
| **1102** | The audit log was cleared | ล้าง Security log | ผู้โจมตีมักลบร่องรอย แทบไม่มีเหตุผลปกติให้ล้าง log ใน production |

**Logon Type ใน 4624/4625 (ต้องจำ):**

| Logon Type | ชื่อ | ความหมาย | ตัวอย่าง |
|---|---|---|---|
| **2** | Interactive | นั่งหน้าเครื่องจริง พิมพ์รหัสผ่านที่หน้าจอ login | พนักงานเข้าเครื่องตอนเช้า |
| **3** | Network | เข้าถึงผ่านเครือข่าย ไม่ได้เปิดหน้าจอ | เปิด shared folder, PsExec, เครื่องมือ remote ต่าง ๆ (lateral movement มักเห็น type 3) |
| **10** | RemoteInteractive | เข้าผ่าน Remote Desktop (RDP) | admin RDP เข้า server; ถ้ามาจาก IP แปลก ๆ น่าสงสัย |

(Logon type อื่นที่เจอบ่อย: 4 = Batch/scheduled task, 5 = Service, 7 = Unlock)

### System log (Channel: System)

| Event ID | ชื่อ | ความหมาย (ไทย) | ดู field อะไร |
|---|---|---|---|
| **7045** | A service was installed in the system | ติดตั้ง service ใหม่ (System log, เปิดโดยปริยาย) | `ServiceName`, `ImagePath`, `AccountName` PsExec และเครื่องมือคล้ายกันมักสร้าง service ชั่วคราว |

### Sysmon (Channel: Microsoft-Windows-Sysmon/Operational)

Sysmon เป็นเครื่องมือฟรีจาก Microsoft Sysinternals ที่ต้องติดตั้งเพิ่ม ให้ข้อมูลละเอียดกว่า log ปกติมาก

| Event ID | ชื่อ | ความหมาย (ไทย) | ดู field อะไร |
|---|---|---|---|
| **1** | Process creation | มี process ใหม่ (พร้อม command line และ hash) | `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `Hashes` |
| **3** | Network connection | process เชื่อมต่อเครือข่าย | `Image`, `SourceIp`, `DestinationIp`, `DestinationPort` (เช่น 445 = SMB, 3389 = RDP) |
| **8** | CreateRemoteThread | process หนึ่งสร้าง thread ใน process อื่น | `SourceImage`, `TargetImage` มักเป็นสัญญาณ process injection |
| **10** | ProcessAccess | process หนึ่งเปิด/เข้าถึง process อื่น | `SourceImage`, `TargetImage`, `GrantedAccess`; ถ้า `TargetImage` เป็น `lsass.exe` = ระวัง credential dumping |
| **11** | FileCreate | มีการสร้าง/เขียนไฟล์ | `Image` (ใครเขียน), `TargetFilename` (เช่นไฟล์ `.dmp`, ไฟล์ใน Startup folder) |
| **13** | RegistryEvent (Value Set) | มีการตั้งค่า registry | `Image`, `TargetObject` (key), `Details` (ค่า); เช่น `...\CurrentVersion\Run` หรือ `...\Services\` |

---

## 9. วิธีสร้าง Timeline

Timeline = เรียงเหตุการณ์ตามเวลาเพื่อเล่าเรื่องว่าผู้โจมตีทำอะไรก่อนหลัง

1. ใน Timeline Explorer เรียง `Timestamp` จากเก่าไปใหม่
2. เริ่มจาก alert ระดับ `crit`/`high` เป็น "จุดยึด" (anchor)
3. ดูแถวก่อนและหลัง anchor ประมาณ ±5 นาที: ใครเริ่ม process นี้ (parent)? หลังจากนั้นเกิดอะไร (ไฟล์, network, registry)?
4. ต่อจุดด้วย ID ที่เชื่อมกันได้:
   - Sysmon: `ProcessGuid` / `ProcessId` ของ event หนึ่ง = `ParentProcessGuid` / `ParentProcessId` ของ process ลูก
   - Security: `SubjectLogonId` / `TargetLogonId` เชื่อม logon กับกิจกรรมที่ตามมา
5. เลือกเฉพาะแถวที่ "เล่าเรื่อง" (ปกติ 5-15 แถว) ใส่ในตาราง Timeline ของรายงาน:

| # | Timestamp (UTC) | Event ID | Host | Description |
|---|---|---|---|---|
| 1 | (เวลา) | (ID) | (เครื่อง) | (เขียนเป็นภาษาคน เช่น "cmd.exe ถูกเริ่มโดย services.exe ด้วยคำสั่ง ...") |

6. ทุกแถวต้องเอาไปตรวจใน Event Viewer ได้ (มี RecordID อ้างอิง)
7. Description เขียนเป็นภาษาอังกฤษสั้น ๆ ไม่ต้องสวย แต่ต้องถูกต้อง

---

## 10. หัวใจของรายงาน: อธิบาย "ทำไม" และ "ตรวจยังไง"

> **"Hayabusa แจ้งเตือน" ไม่ใช่ข้อสรุป มันเป็นแค่จุดเริ่มต้นของการสืบสวน**

ผู้สัมภาษณ์งาน SOC อยากเห็นว่าคุณ **คิดเป็น** ไม่ใช่แค่ **รันเครื่องมือเป็น**

| แบบที่ไม่ดี | แบบที่ดี |
|---|---|
| "Hayabusa เจอ rule ระดับ high ชื่อ X แปลว่าเครื่องโดนโจมตี" | "Sysmon Event 10 (RecordID ...) แสดงว่า process `<A>` เปิด `lsass.exe` ด้วยสิทธิ์ `<GrantedAccess>` ปกติโปรแกรมทั่วไปไม่ต้องอ่าน memory ของ lsass ผมตรวจใน Event Viewer XML View แล้ว field ตรงกัน และเจอ Event 11 ที่เขียนไฟล์ `.dmp` ตามมาใน `<n>` วินาที" |
| "เป็น lateral movement" | "เห็น service ใหม่ถูกสร้างผ่าน `services.exe` แล้วรัน `cmd.exe`/`powershell.exe` แบบซ่อนหน้าต่าง ตามด้วยการเชื่อมต่อออก port `<x>` ซึ่งตรงกับพฤติกรรม PsExec-style (T1021.002)" |

ทุกข้อสรุปต้องตอบ 3 คำถาม:
1. **อะไร (What):** เกิดอะไร ด้วย field จริง ๆ จาก log
2. **ทำไมอันตราย (Why):** ต่างจากพฤติกรรมปกติยังไง ผู้โจมตีได้อะไร มีคำอธิบายแบบปกติ (benign) ที่เป็นไปได้ไหม ทำไมตัดทิ้ง
3. **ตรวจยังไง (How verified):** ไปดู event ไหน, filter อะไร, RecordID ไหน, field อะไรยืนยัน

และถ้า **ไม่แน่ใจ ให้เขียนว่าไม่แน่ใจ** พร้อมบอกว่าต้องการข้อมูลอะไรเพิ่ม การยอมรับข้อจำกัดคือจุดแข็งในสายตาผู้สัมภาษณ์

> ห้ามแต่งผลลัพธ์ ทุกตัวเลข/ชื่อ/เวลาในรายงานต้องมาจากที่คุณเห็นเองเท่านั้น

---

## 11. Checklist ก่อนบอกว่ารายงานเสร็จ

ทำซ้ำสำหรับ EVTX-001, EVTX-002, EVTX-003

**การเตรียมและรัน**
- [ ] ไฟล์ .evtx อยู่ใน `D:\soc-lab\samples\EVTX-00X\` และจด SHA-256 แล้ว
- [ ] รัน `update-rules` และจดวันที่
- [ ] รัน `dfir-timeline` ได้ไฟล์ CSV (และ HTML) ใน `D:\soc-lab\results\`
- [ ] ถ่ายภาพ Results Summary ของ Hayabusa

**การวิเคราะห์**
- [ ] กรอกตาราง Hayabusa Findings Summary (Level | Rule Title | Count) ครบ
- [ ] ระบุ alert ที่เป็น noise และเขียนเหตุผล
- [ ] ตาราง Timeline อย่างน้อย 3-5 แถว เวลาเป็น UTC
- [ ] Key Evidence: กรอก process, command line, parent, user, logon type, source IP (ช่องที่ไม่มีใน log เขียน `N/A`)
- [ ] Analysis อธิบาย "ทำไมอันตราย" และพิจารณาคำอธิบายแบบปกติแล้ว
- [ ] ระบุ Verdict (True Positive / False Positive / Needs more data) และ Confidence

**การยืนยัน**
- [ ] เปิด .evtx ใน Event Viewer ด้วย Open Saved Log
- [ ] กรอง Event ID และหา event ที่ RecordID ตรงกับ CSV อย่างน้อย 1-3 event
- [ ] ภาพหน้าจอ Event Viewer (XML View) อย่างน้อย 1 ภาพ เก็บใน `screenshots/`
- [ ] เขียนตาราง Verification Steps ครบ

**การตอบสนองและสรุป**
- [ ] Detection Opportunities ระบุ Event ID + field ที่ควรตั้ง alert
- [ ] Recommended Response ครบ 5 ขั้น (Contain, Scope, Eradicate, Recover, Escalate)
- [ ] Lessons Learned อย่างน้อย 3 ข้อ
- [ ] Executive Summary อ่านแล้วคนไม่ใช่สาย IT เข้าใจ
- [ ] ไม่มี `<fill in>` เหลืออยู่ (ค้นด้วย Ctrl+F)
- [ ] อัปเดตตารางสรุปใน `README.md` ของโฟลเดอร์นี้

---

## 12. ปัญหาที่พบบ่อย

| อาการ | สาเหตุ / วิธีแก้ |
|---|---|
| `hayabusa.exe : The term ... is not recognized` | ยังไม่ได้ `Set-Location "D:\soc-lab\tools\hayabusa"` หรือยังไม่ได้เปลี่ยนชื่อ exe (ข้อ 4.1) ต้องพิมพ์ `.\` นำหน้าด้วย |
| พิมพ์ `csv-timeline` แล้ว error ว่าไม่รู้จักคำสั่ง | ใช้ Hayabusa 4.x ให้เปลี่ยนเป็น `dfir-timeline` (ดูรายการคำสั่งได้ด้วย `.\hayabusa.exe help`) |
| ขึ้น error ว่าไฟล์ผลลัพธ์มีอยู่แล้ว | เติม `-C` เพื่อเขียนทับ หรือเปลี่ยนชื่อไฟล์ `-o` |
| Hayabusa บอกว่าไม่เจอไฟล์ .evtx | path มีช่องว่างแต่ไม่ได้ใส่ `"..."` หรือใส่ `\` ปิดท้ายโฟลเดอร์ใน `-d` |
| บอกว่าต้องรัน `update-rules` / โฟลเดอร์ rules ว่าง | Defender อาจลบไฟล์ rule ไป ดูข้อ 3 แล้วรัน `.\hayabusa.exe update-rules` ใหม่ |
| ไฟล์ตัวอย่างรวมหลาย log channel ไว้ในไฟล์เดียว | Hayabusa ใช้ record แรกในการเดา channel อาจพลาด detection ให้เติม `-A` |
| ไม่มี detection เลย | ลองไม่ใส่ `-m` (ค่าเริ่มต้นรวม informational), ลอง `-A`, และตรวจด้วย Event Viewer ว่าไฟล์มี event จริง |
| Timeline Explorer เปิดไม่ขึ้น | ติดตั้ง .NET **Desktop** Runtime เวอร์ชันที่เว็บ Eric Zimmerman ระบุ (ตอนตรวจคือ .NET 10) |
| เวลาใน Event Viewer กับ CSV ต่างกัน 7 ชม. | ปกติ: Event Viewer = เวลาไทย, CSV (`-U`) = UTC |
| Event Viewer ขึ้น "description ... cannot be found" | เครื่องไม่มี Sysmon ใช้ Details > XML View แทน |

---

## 13. อภิธานศัพท์ (Glossary)

| คำ | ความหมาย |
|---|---|
| **SOC (Security Operations Center)** | ทีมที่เฝ้าระวังและตอบสนองภัยคุกคามทางไซเบอร์ขององค์กร |
| **EVTX** | รูปแบบไฟล์ Windows Event Log (`.evtx`) |
| **Event ID** | หมายเลขบอกประเภทเหตุการณ์ เช่น 4624 = logon สำเร็จ |
| **Channel** | log ย่อยของ Windows เช่น Security, System, Sysmon/Operational |
| **RecordID / EventRecordID** | เลขลำดับของ event ในไฟล์ log ใช้อ้างถึง event เดียวกันข้ามเครื่องมือ |
| **Sysmon** | เครื่องมือจาก Microsoft Sysinternals บันทึก process, network, registry, file อย่างละเอียด |
| **Hayabusa** | เครื่องมือ open source จาก Yamato Security สแกน .evtx ด้วย Sigma rule แล้วสร้าง timeline |
| **Sigma rule** | รูปแบบเขียนกฎตรวจจับแบบกลาง (เป็นไฟล์ YAML) ใช้ข้ามระบบได้ |
| **Timeline Explorer** | โปรแกรมของ Eric Zimmerman เปิด CSV ขนาดใหญ่ กรอง/จัดกลุ่มได้ ใช้แทน Excel ในงาน DFIR |
| **DFIR** | Digital Forensics and Incident Response: นิติวิทยาศาสตร์ดิจิทัลและการตอบสนองเหตุการณ์ |
| **MITRE ATT&CK** | ฐานความรู้พฤติกรรมผู้โจมตี แบ่งเป็น Tactic (เป้าหมาย) และ Technique (วิธีการ) |
| **Tactic** | "ผู้โจมตีอยากได้อะไร" เช่น Credential Access = ขโมยรหัสผ่าน |
| **Technique** | "ทำยังไง" เช่น T1003.001 = ดึงข้อมูลจาก memory ของ LSASS |
| **Credential Access** | การขโมยชื่อผู้ใช้/รหัสผ่าน/hash |
| **Lateral Movement** | การเคลื่อนย้ายจากเครื่องหนึ่งไปอีกเครื่องในเครือข่าย |
| **Persistence** | การฝังตัวให้กลับเข้ามาได้อีกแม้รีสตาร์ทหรือเปลี่ยนรหัสผ่าน |
| **LSASS (lsass.exe)** | process ของ Windows ที่ดูแลการยืนยันตัวตน ใน memory มีข้อมูล credential จึงเป็นเป้าหมายหลัก |
| **Logon Type** | ตัวเลขบอกวิธี logon: 2 = หน้าเครื่อง, 3 = ผ่านเครือข่าย, 10 = RDP |
| **SMB** | โปรโตคอลแชร์ไฟล์ของ Windows (port 445) |
| **PsExec** | เครื่องมือรันคำสั่งบนเครื่องอื่นผ่าน SMB โดยสร้าง service ชั่วคราว ผู้โจมตีก็ใช้ |
| **SID** | รหัสประจำบัญชี/กลุ่มใน Windows เช่น `S-1-5-32-544` = กลุ่ม Administrators |
| **Parent process** | process ที่สั่งให้ process อื่นทำงาน เช่น `explorer.exe` เป็น parent ของโปรแกรมที่ดับเบิลคลิก |
| **Command line** | คำสั่งเต็มพร้อม argument ที่ใช้เปิด process มักเผยเจตนาของผู้โจมตี |
| **True Positive / False Positive** | alert ถูก (เป็นภัยจริง) / alert ผิด (ไม่ใช่ภัย) |
| **Triage** | การคัดแยกจัดลำดับความสำคัญของ alert |
| **IOC (Indicator of Compromise)** | สิ่งบ่งชี้การถูกโจมตี เช่น hash, IP, ชื่อไฟล์ |
| **UTC** | เวลามาตรฐานสากล; เวลาไทย = UTC+7 |
| **Exclusion (Defender)** | โฟลเดอร์/ไฟล์ที่ตั้งให้ Defender ไม่สแกน ต้องจำกัดให้แคบที่สุด |
| **False positive จาก antivirus** | antivirus แจ้งว่าไฟล์อันตรายทั้งที่ไม่ใช่ เช่น ไฟล์ rule ที่มีคำว่า mimikatz |

---

### แหล่งอ้างอิง

- Hayabusa Releases: https://github.com/Yamato-Security/hayabusa/releases
- เอกสาร Hayabusa (มีภาษาไทย): https://yamato-security.github.io/hayabusa/
- EVTX-ATTACK-SAMPLES: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- Eric Zimmerman's tools: https://ericzimmerman.github.io/
- .NET 10 download: https://dotnet.microsoft.com/en-us/download/dotnet/10.0
- MITRE ATT&CK: https://attack.mitre.org/
