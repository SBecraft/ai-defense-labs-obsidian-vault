---
date: 2026-07-26
type: investigation
status: queries-ready-not-executed
severity: high
data-source: hayabusa-offline-evtx
tags:
  - siem-investigation
  - purple-team
  - campaign/matanbuchus
  - attack/t1218.007
  - attack/t1204.004
  - attack/t1574.002
  - attack/t1053.005
  - attack/t1569.002
  - attack/t1069.002
  - attack/t1098
  - attack/t1136.001
  - attack/t1036.005
  - attack/t1018
  - attack/t1570
  - attack/t1021.001
  - attack/t1518.001
  - attack/t1562.001
  - attack/t1046
  - attack/t1560.001
techniques:
  - T1218.007
  - T1204.004
  - T1574.002
  - T1053.005
  - T1569.002
  - T1069.002
  - T1098
  - T1136.001
  - T1036.005
  - T1018
  - T1570
  - T1021.001
  - T1518.001
  - T1562.001
  - T1046
  - T1560.001
related:
  - "[[threat-intel]]"
  - "[[atomic-tests]]"
  - "[[findings]]"
  - "[[report]]"
---

# Investigation: SIEM Validation — ClickFix → Matanbuchus 3.0 → AstarionRAT

> [!warning] Queries not yet executed against Splunk
> Backend: **Splunk** (siem-queries `.env`). At run time the management port was **unreachable** (TCP connect failed — Splunk down or not listening), so nothing was executed live. Separately, this exercise ran **Path A** (offline Hayabusa scan of public [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)), so the sample events are **not indexed in Splunk** — a search returns 0 until you either (a) ingest the exercise EVTX into Splunk, or (b) run the atomics in a Splunk-forwarding lab. The SPL below is the validated query set to confirm each detection once data exists.

## Summary

Step 5 of the purple loop: translate the Step 4 Hayabusa detections ([[findings]]) into Splunk searches so the same behaviors can be confirmed in the SIEM. Queries are grouped into **(A) detections Hayabusa caught** — confirm the SIEM sees them too; **(B) gaps Hayabusa missed** — the detections to build/enable; and **(C) not-yet-exercised** techniques ready for Path B. Nothing was run live (Splunk unreachable + samples not indexed), so this note carries the query set, not results.

## How to actually run these

1. Bring Splunk up (siem-queries setup: web UI on `:8080`, REST/management on `:8089`).
2. Get data in — either ingest the exercise samples:
   `index=... ` via a one-shot: from the Splunk host, `splunk add oneshot <path>/exercises/2026-07-26/evtx/<file>.evtx -sourcetype XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` — or run the [[atomic-tests]] on a Splunk-forwarding Windows VM (Path B).
3. Run each block via the siem-queries `/query <file.spl>` command, or paste into Splunk search.

> [!note] Adjust index/sourcetype/field names to your environment
> Below uses `index=sysmon` for Sysmon and `index=wineventlog` for Windows Security/System, and Splunk-Add-on-for-Windows field names (`Group_Name`, `Service_File_Name`, `Logon_Type`, …). If you index Sysmon as XML, swap to `source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` and adjust field extractions.

## Findings (expected — evidence from [[findings]], pending SIEM confirmation)

### A. Detections Hayabusa caught — confirm in SIEM

- **msiexec silent install from a URL** (ClickFix payload) — [[T1218.007]]
- **`explorer.exe`-parented script/installer execution** (Run-dialog paste) — [[T1204.004]]
- **`jli.dll` / `SystemStatus.dll` side-loading** (AstarionRAT launch) — [[T1574.002]]
- **Scheduled task with suspicious command line** ("Application Maintenance") — [[T1053.005]]
- **Service install / PsExec service execution** — [[T1569.002]]
- **`net group "Domain Admins" /domain` recon** — [[T1069.002]]
- **Account added to local Administrators** (rogue `DefaultService`) — [[T1098]]

### B. Gaps Hayabusa missed — build/enable these

- **Renamed binary / `C:\ProgramData\USOShared\` staging** — [[T1036.005]]
- **Local account *creation* (4720)** correlated to the 4732 add — [[T1136.001]]
- **Remote system discovery (`nltest /dclist:`)** — [[T1018]]
- **Lateral tool transfer over `ADMIN$` (5145)** — [[T1570]]
- **RDP RemoteInteractive logon (4624 type 10) by new account** — [[T1021.001]]

### C. Not exercised (no sample) — ready for Path B

- Security software discovery — [[T1518.001]]
- Defender exclusion via `Add-MpPreference` — [[T1562.001]]
- Network service discovery / port scan — [[T1046]]
- Archive via utility (password-protected) — [[T1560.001]]

## Validation Queries

### A1 — [[T1218.007]] Msiexec from web (ClickFix payload)
```spl
index=sysmon EventCode=1 Image="*\\msiexec.exe"
    (CommandLine="*http://*" OR CommandLine="*https://*" OR CommandLine="*\\\\*")
| eval mixed_case=if(match(CommandLine,"(?i)m.?s.?i.?e.?x.?e.?c") AND NOT match(CommandLine,"msiexec"),"yes","no")
| table _time host User CommandLine ParentImage mixed_case
```

### A2 — [[T1204.004]] ClickFix Run-dialog paste
```spl
index=sysmon EventCode=1 ParentImage="*\\explorer.exe"
    (Image="*\\powershell.exe" OR Image="*\\cmd.exe" OR Image="*\\mshta.exe"
     OR Image="*\\msiexec.exe" OR Image="*\\wscript.exe" OR Image="*\\cscript.exe")
| table _time host User Image CommandLine ParentImage
```
```spl
index=sysmon EventCode=13 TargetObject="*\\Explorer\\RunMRU\\*"
| table _time host User TargetObject Details
```

### A3 — [[T1574.002]] DLL side-loading (jli.dll / SystemStatus.dll)
```spl
index=sysmon EventCode=7
    (ImageLoaded="*\\jli.dll" OR ImageLoaded="*\\SystemStatus.dll"
     OR ImageLoaded="*\\ZscLib.dll" OR ImageLoaded="*\\wwlib.dll")
    NOT (ImageLoaded="C:\\Windows\\*" OR ImageLoaded="C:\\Program Files*")
| table _time host Image ImageLoaded Signed Signature
```
```spl
index=sysmon EventCode=7 (Image="*\\java.exe" OR Image="*\\core.exe" OR Image="*\\aps.exe")
    (ImageLoaded="*\\AppData\\*" OR ImageLoaded="*\\ProgramData\\*" OR ImageLoaded="*\\Temp\\*")
| table _time host Image ImageLoaded
```

### A4 — [[T1053.005]] Scheduled task creation
```spl
(index=wineventlog EventCode=4698)
    OR (index=sysmon EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*")
| search Task_Name="*Application Maintenance*" OR CommandLine="*Application Maintenance*"
    OR CommandLine="*/create*"
| table _time host User Task_Name CommandLine ParentImage
```

### A5 — [[T1569.002]] Service execution / PsExec service
```spl
index=wineventlog (sourcetype="WinEventLog:System" OR source="*System*") EventCode=7045
| eval psexec=if(match(Service_File_Name,"(?i)psexesvc") OR Service_Name="PSEXESVC","yes","no")
| eval bad_path=if(match(Service_File_Name,"(?i)\\\\(ProgramData|Temp|Users)\\\\"),"yes","no")
| table _time host Service_Name Service_File_Name Service_Type psexec bad_path
```

### A6 — [[T1069.002]] Domain group discovery
```spl
index=sysmon EventCode=1 (Image="*\\net.exe" OR Image="*\\net1.exe")
    CommandLine="*group*" (CommandLine="*Domain Admins*" OR CommandLine="*/domain*")
| table _time host User CommandLine ParentImage
```

### A7 — [[T1098]] Account added to Administrators
```spl
index=wineventlog EventCode=4732 (Group_Name="Administrators" OR Group_Name="Administradores")
| table _time host Member_Name Group_Name Subject_Account_Name
```

### B1 — [[T1136.001]] Local account creation → add-to-admin correlation
```spl
index=wineventlog (EventCode=4720 OR EventCode=4732)
| transaction host maxspan=15m
    startswith=eval(EventCode=4720) endswith=eval(EventCode=4732)
| search EventCode=4720 EventCode=4732
| table _time host Target_Account_Name Member_Name Group_Name Subject_Account_Name
```

### B2 — [[T1036.005]] Renamed binary / USOShared staging
```spl
index=sysmon EventCode=1
    ( (OriginalFileName="7z*" AND NOT Image="*\\7z*.exe")
      OR (OriginalFileName="PsExec*" AND NOT Image="*\\PsExec*.exe")
      OR Image="C:\\ProgramData\\USOShared\\*" )
| table _time host Image OriginalFileName CommandLine ParentImage
```

### B3 — [[T1018]] Remote system discovery (nltest)
```spl
index=sysmon EventCode=1
    ( (Image="*\\nltest.exe" (CommandLine="*dclist*" OR CommandLine="*domain_trusts*"))
      OR (Image="*\\net.exe" CommandLine="*view*") )
| table _time host User CommandLine ParentImage
```

### B4 — [[T1570]] Lateral tool transfer over ADMIN$ (5145)
```spl
index=wineventlog EventCode=5145 (Share_Name="\\\\*\\ADMIN$" OR Share_Name="\\\\*\\C$")
    (Relative_Target_Name="*.exe" OR Relative_Target_Name="*.dll" OR Relative_Target_Name="*.bat")
| table _time host Account_Name Source_Address Share_Name Relative_Target_Name
```

### B5 — [[T1021.001]] RDP interactive logon by rogue account
```spl
index=wineventlog EventCode=4624 Logon_Type=10
| eval suspicious=if(match(Account_Name,"(?i)DefaultService"),"yes","no")
| table _time host Account_Name Source_Network_Address Workstation_Name suspicious
```

### C1 — [[T1518.001]] Security software discovery
```spl
index=sysmon EventCode=1 (CommandLine="*tasklist*" OR CommandLine="*Get-Process*" OR CommandLine="*sc query*")
    (CommandLine="*defender*" OR CommandLine="*msmpeng*" OR CommandLine="*crowdstrike*"
     OR CommandLine="*csfalcon*" OR CommandLine="*sentinel*" OR CommandLine="*sophos*"
     OR CommandLine="*carbonblack*" OR CommandLine="*cylance*")
| table _time host User CommandLine
```

### C2 — [[T1562.001]] Defender exclusion added
```spl
(index=wineventlog EventCode=5007 (Message="*Exclusions*" OR New_Value="*Exclusions*"))
    OR (index=sysmon EventCode=1 CommandLine="*Add-MpPreference*"
        (CommandLine="*ExclusionPath*" OR CommandLine="*ExclusionProcess*" OR CommandLine="*ExclusionExtension*"))
| table _time host User CommandLine Message
```

### C3 — [[T1046]] Network service discovery / port scan
```spl
index=sysmon EventCode=3
| bin _time span=1m
| stats dc(DestinationPort) as distinct_ports dc(DestinationIp) as distinct_hosts values(Image) as images
    by _time, SourceIp
| where distinct_ports > 30 OR distinct_hosts > 20
```

### C4 — [[T1560.001]] Archive via utility (password-protected)
```spl
index=sysmon EventCode=1
    (OriginalFileName="7z*" OR Image="*7z*.exe" OR Image="*\\rar.exe" OR Image="*\\winrar.exe")
    CommandLine="* a *" (CommandLine="*-p*" OR CommandLine="*-hp*")
| table _time host User Image OriginalFileName CommandLine
```

## Query run metadata

- **Backend:** `splunk` (unreachable at run time — management port TCP connect failed)
- **Executed:** No — queries provided for manual execution
- **Timerange (when run):** `-24h to now` (adjust to when data was generated/ingested)
- **Result count:** n/a (not executed)

## MITRE ATT&CK Mapping

| Technique | Name | Group |
|---|---|---|
| [[T1218.007]] | System Binary Proxy Execution: Msiexec | A — caught |
| [[T1204.004]] | User Execution: Malicious Copy and Paste | A — caught |
| [[T1574.002]] | Hijack Execution Flow: DLL Side-Loading | A — caught |
| [[T1053.005]] | Scheduled Task/Job: Scheduled Task | A — caught |
| [[T1569.002]] | System Services: Service Execution | A — caught |
| [[T1069.002]] | Permission Groups Discovery: Domain Groups | A — caught |
| [[T1098]] | Account Manipulation | A — caught |
| [[T1136.001]] | Create Account: Local Account | B — gap |
| [[T1036.005]] | Masquerading: Match Legitimate Name or Location | B — gap |
| [[T1018]] | Remote System Discovery | B — gap |
| [[T1570]] | Lateral Tool Transfer | B — gap |
| [[T1021.001]] | Remote Services: Remote Desktop Protocol | B — gap |
| [[T1518.001]] | Security Software Discovery | C — not tested |
| [[T1562.001]] | Impair Defenses: Disable/Modify Tools | C — not tested |
| [[T1046]] | Network Service Discovery | C — not tested |
| [[T1560.001]] | Archive Collected Data via Utility | C — not tested |

## Follow-up Actions

- [ ] Start Splunk and confirm the management port is listening.
- [ ] Ingest `exercises/2026-07-26/evtx/*.evtx` (one-shot) **or** run [[atomic-tests]] on a Splunk-forwarding VM (Path B).
- [ ] Run group A queries — confirm the SIEM surfaces what Hayabusa caught.
- [ ] Run group B queries — expect empty until the missing detections are built; use them as the basis for new saved searches / alerts.
- [ ] Run group C once Path B telemetry exists.
- [ ] Feed confirmed/missed results back into [[report]] Step 6 gap analysis and the Vectr tracking table.

## Analyst Notes

*(left blank for human review)*
