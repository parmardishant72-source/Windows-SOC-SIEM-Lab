# Windows SOC SIEM Lab: Splunk, Sysmon and MITRE ATT&CK

A home lab that collects Windows logs into Splunk, simulates six attacker behaviours and detects each one with a saved alert. All attack activity was simulated by me on my own lab VM.

## Architecture

- **Windows Server 2022 VM** (VMware Workstation): the machine being monitored
- **Sysmon** with the SwiftOnSecurity config: detailed process, registry and network logging
- **Splunk Universal Forwarder** (VM): sends Windows Security and Sysmon logs
- **Splunk Enterprise** (host laptop): stores logs, runs searches and scheduled alerts

![Log pipeline check](screenshots/00-pipeline-check.png)

## Detections

| # | Detection | MITRE ATT&CK | Data source |
| --- | --- | --- | --- |
| 1 | Password guessing | T1110.001 | Windows Security, Event ID 4625 |
| 2 | New local admin account | T1136.001, T1098.007 | Windows Security, Event IDs 4720 and 4732 |
| 3 | Encoded PowerShell | T1059.001, T1027.010 | Sysmon, Event ID 1 |
| 4 | Scheduled task creation | T1053.005 | Sysmon, Event ID 1 |
| 5 | Run key persistence | T1547.001 | Sysmon, Event ID 13 |
| 6 | Discovery commands burst | T1087.001, T1082, T1016 | Sysmon, Event ID 1 |

Every alert runs on a 5-minute schedule. The searches are in the `detections` section below.

![All six alerts fired](screenshots/triggered-alerts.png)
![Alert list](screenshots/alerts-list.png)

## Evidence per detection

**1. Password guessing:** 8 failed logons for a nonexistent account in each of two 5-minute windows.
![Password guessing results](screenshots/d1-password-guessing-alert-results.png)

**2. New local admin:** an account was created and added to Administrators.
![New local admin results](screenshots/d2-new-local-admin-alert-results.png)

**3. Encoded PowerShell:** PowerShell started with -EncodedCommand. I decoded the string and it was a harmless test.
![Encoded PowerShell search](screenshots/d3-encoded-powershell-search.png)

**4. Scheduled task creation:** schtasks /create with the task name and what it runs.
![Scheduled task search](screenshots/d4-scheduled-task-search.png)

**5. Run key persistence:** a registry value added under CurrentVersion\Run.
![Run key search](screenshots/d5-run-key-search.png)

**6. Discovery burst:** four different discovery tools run by one user in five minutes.
![Discovery alert results](screenshots/d6-discovery-alert-results.png)

## Incident reports

- [Password guessing](reports/incident-report-1-password-guessing.md)
- [Encoded PowerShell](reports/incident-report-2-encoded-powershell.md)


## Dashboard

Three panels: failed logons over time, top processes started and Sysmon events by type.

![Dashboard top](screenshots/dashboard-1.png)
![Dashboard bottom](screenshots/dashboard-2.png)

## Detection searches

```spl
# 1 Password guessing
index=wineventlog EventCode=4625
| bin _time span=5m
| stats count by _time, TargetUserName, IpAddress
| where count>=5

# 2 New local admin
index=wineventlog EventCode IN (4720, 4732)
| table _time, EventCode, SubjectUserName, TargetUserName, MemberSid

# 3 Encoded PowerShell
index=sysmon EventCode=1 Image="*\\powershell.exe"
| regex CommandLine="(?i)\s-(e|ec|enc|encodedcommand)\s"
| table _time, User, ParentImage, CommandLine

# 4 Scheduled task creation
index=sysmon EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*"
| table _time, User, ParentImage, CommandLine

# 5 Run key persistence
index=sysmon EventCode=13 TargetObject="*\\CurrentVersion\\Run\\*"
| table _time, Image, TargetObject, Details

# 6 Discovery burst
index=sysmon EventCode=1 Image IN ("*\\whoami.exe", "*\\net.exe", "*\\ipconfig.exe", "*\\systeminfo.exe")
| bin _time span=5m
| stats dc(Image) as tools, values(CommandLine) as commands by _time, User
| where tools>=3
```

## What I learned

- How Windows Security and Sysmon events show attacker behaviour
- Writing SPL searches and scheduling them as alerts
- Mapping detections to MITRE ATT&CK
- Threshold detections versus single-event detections, and why detections need tuning
- Troubleshooting a real lab: skipped searches from low disk space and a VM disk migration

## Limitations

- All activity was simulated on a single VM, with no real attacker traffic.
- The detections are simple and untuned. In a real network they would need allow-lists to cut false positives.

Built by Dishant Singh Parmar
