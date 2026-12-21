# Scheduled Task Persistence

## Threat
Attackers create scheduled tasks so their code runs again after a reboot or logon. Giving the task a legitimate-sounding name (here, "WindowsUpdateCheck") helps it blend in with real system tasks.

## MITRE ATT&CK
- T1053.005 — Scheduled Task/Job: Scheduled Task
- T1036 — Masquerading (legitimate-sounding task name)

## Data source
`index=wineventlog`, Windows Security Event 4698 (a scheduled task was created).

## Prerequisite: audit policy
Event 4698 is only logged when "Other Object Access Events" auditing is on. It was off by default on win-target, so I enabled it:

    auditpol /set /subcategory:"Other Object Access Events" /success:enable

![Audit policy enabled](../screenshots/10-audit-policy-enabled.png)

## Simulation
A benign task that opens Notepad at every logon:

    schtasks /create /tn "WindowsUpdateCheck" /tr "C:\Windows\System32\notepad.exe" /sc onlogon

![Scheduled task created](../screenshots/11-scheduled-task-created.png)

## Detection (SPL)
    index=wineventlog EventCode=4698
    | rex field=Message "<Command>(?<Command>[^<]+)</Command>"
    | rex field=Message "<Triggers>\s*<(?<Trigger>\w+)>"
    | table _time, host, Account_Name, Task_Name, Command, Trigger

## Why it's built this way
- EventCode=4698 records every new scheduled task, including the full task XML.
- The first rex pulls the program the task runs out of the XML, so the payload is visible at a glance.
- The second rex pulls the trigger type. A LogonTrigger or BootTrigger is what makes a task persistence.

## Result
One row: win-target, labadmin, \WindowsUpdateCheck, C:\Windows\System32\notepad.exe, LogonTrigger.

**Raw event:**
![4698 detected](../screenshots/12-splunk-4698-detected.png)

**Refined search:**
![4698 refined search](../screenshots/13-splunk-4698-refined-search.png)

## Analyst notes
- The Security ID ends in -500, the built-in Administrator account (renamed labadmin). A logon-triggered task created by this account would be high priority in a real environment.
- Possible false positives: software installers and updaters create scheduled tasks legitimately. Check the Command path (Program Files vs. a user or temp folder) and whether the name matches a known vendor.

## Cleanup
    schtasks /delete /tn "WindowsUpdateCheck" /f

![Cleanup](../screenshots/15-cleanup-scheduled-task.png)

The audit policy was left enabled, since task-creation logging is a control a real environment should keep.

## Limitations
This lab runs Splunk Free, which has no scheduled alerting, so the detection is saved as a report and a dashboard panel. In production it would be a scheduled alert on any 4698 event with a logon or boot trigger.
