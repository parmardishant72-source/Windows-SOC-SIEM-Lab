# Incident report 1: Password guessing (T1110.001)

The Password Guessing alert fired because the account labfake had 8 failed logons in each of two 5-minute windows. This was a simulated attack on my lab VM, so the verdict is a true positive for the detection and not a real compromise.

| Field | Detail |
| --- | --- |
| Alert | Password Guessing - T1110.001 |
| Severity | Medium |
| Fired | 15 Dec 2026, 18:55 and 19:00 IST |
| Host | WIN-LJ5NBRD6RU9 (Windows Server 2022 lab VM) |
| Data source | Windows Security log, Event ID 4625 (failed logon) |
| Nature | Simulated by me to test the detection |

## What happened

The alert search counts failed logons per account in 5-minute windows and flags five or more. It found labfake with a count of 8 in the 18:40 window and 8 in the 18:50 window. The source address was 127.0.0.1.

## Evidence

![Alert results](../screenshots/d1-password-guessing-alert-results.png)
![Triggered alerts](../screenshots/triggered-alerts.png)

## Analysis

- The account labfake does not exist on the machine, so every attempt had to fail.
- One failed logon is a normal typo. Eight in a few minutes points to automated guessing.
- The source was the loopback address, so the attempts came from the machine itself. That matches my test. A real attack would normally show an external address.

## Verdict

True positive for the detection logic, caused by simulated activity. No real compromise.

## Response in a real case

1. Identify the source address and whether it is internal or external.
2. Look for a successful logon (4624) from the same source after the failures. That would mean the guessing worked.
3. If it did, reset the account, block the source and look for persistence such as a new admin account, scheduled task or Run key.

## Tuning

The threshold is 5 failures in 5 minutes. Raise it if normal typos trigger the alert, or lower it to catch slower guessing.
