# Detection: Local Admin Account Creation

| Field | Value |
|---|---|
| MITRE ATT&CK | T1136.001 (Create Account: Local Account), T1098 (Account Manipulation) |
| Tactic | Persistence, Privilege Escalation |
| Data source | Windows Security Event Log (forwarded to Splunk) |
| Event IDs | 4720 (user account created), 4732 (member added to security-enabled local group) |
| Severity | High |

## Why this matters
Attackers who gain access to a host often create a new local account and add it to the Administrators group. This gives them a way back in even if the original access is removed.

## Detection logic (SPL)
```spl
index=wineventlog EventCode IN (4720, 4724, 4732)
| table _time, EventCode, Account_Name, Message
```

## How I tested it
On the Windows target VM, in an elevated PowerShell session:
```powershell
net user svc-test <password> /add
net localgroup Administrators svc-test /add
```
Splunk returned event 4720 (account created) followed seconds later by event 4732 (added to Administrators) for the same account.

## Evidence
**Detection query returning the 4732 event (added to Administrators):**

![Splunk search showing event 4732](../screenshots/01-splunk-search-4732-administrators.png)

**Events 4720 and 4732 for the same account, seconds apart:**

![Splunk results for 4720 and 4732](../screenshots/02-splunk-4720-4732-results.png)

**Cleanup confirmed with net user:**

![net user output after cleanup](../screenshots/03-cleanup-net-user.png)

## Cleanup
```powershell
net user svc-test /delete
```
Confirmed with `net user` that the test account was removed.

## Analyst notes
- 4720 and 4732 for the same account within a short window is the key signal.
- Check who created the account (Subject fields in the event) and whether the change matches an approved request.
- Possible false positives: IT staff creating admin accounts during provisioning.

## Limitations
This lab runs Splunk Free, which does not support scheduled alerts. The search is saved as a Report. In a production SOC, the same search would run as a scheduled alert that triggers when results > 0.
