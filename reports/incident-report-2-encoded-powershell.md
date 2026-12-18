# Incident report 2: Encoded PowerShell (T1059.001, T1027.010)

The Encoded PowerShell alert fired after PowerShell was started with the -EncodedCommand flag. I decoded the string and it was a harmless test (Write-Output "lab test") that I ran myself, so the verdict is a true positive for the detection on simulated activity.

| Field | Detail |
| --- | --- |
| Alert | Encoded PowerShell - T1059.001 |
| Severity | Medium |
| Command run | 16 Dec 2026, 19:57 IST |
| Host | WIN-LJ5NBRD6RU9 (Windows Server 2022 lab VM) |
| User | WIN-LJ5NBRD6RU9\Administrator |
| Data source | Sysmon Event ID 1 (process creation) |
| Nature | Simulated by me to test the detection |

## What happened

Sysmon recorded powershell.exe starting with -EncodedCommand followed by a Base64 string. The parent process was also powershell.exe. The alert search matches PowerShell command lines that use -EncodedCommand or a short form such as -enc.

## Evidence

![Search result](../screenshots/d3-encoded-powershell-search.png)
![Triggered alerts](../screenshots/triggered-alerts.png)

## Analysis

1. The command line ended with the Base64 string VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAGwAYQBiACAAdABlAHMAdAAiAA==.
2. Decoding it as UTF-16 text gives Write-Output "lab test", which only prints a line of text.
3. The parent process was PowerShell because I typed the command myself. In a real attack the parent is often Word, Excel or a browser, which suggests a malicious document or link.
4. The user was Administrator, which matches me running the test.

To decode a string like this in PowerShell:

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<string>'))
```

## Verdict

True positive for the detection logic, caused by simulated activity. The decoded command was harmless.

## Response in a real case

1. Decode the command and read what it does, such as downloads, credential access or disabling security tools.
2. Check the parent process and the user. A document or browser launching PowerShell is a strong warning sign.
3. Look for what happened next on the host, such as new scheduled tasks, Run key changes or new accounts.
4. If it is malicious, isolate the host and investigate further.

## Tuning

Some legitimate software and admin scripts use encoded commands. Allow-list known parents or scripts narrowly, and keep alerting on everything else.
