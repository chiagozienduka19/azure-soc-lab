# Detection: RDP Brute Force

| Field | Value |
|---|---|
| MITRE ATT&CK | T1110 (Brute Force) |
| Tactic | Credential Access |
| Data source | Windows Security Event Log (forwarded to Splunk) |
| Event IDs | 4625 (failed logon), 4624 (successful logon) |
| Severity | High |

## Why this matters
An attacker who can reach RDP (port 3389) may try many passwords against an account until one works. A burst of failed logons from a single source, followed by a success, is the signature of a successful brute force.

## Detection logic (SPL)
```spl
index=wineventlog EventCode IN (4625, 4624) Account_Name="rdp-test"
| table_time, EventCode, Account_Name, Source_Network_Address
| sort_time
```

## How I tested it
From the Kali attacker VM, I ran Hydra against the target's RDP service with a small wordlist whose last entry was the correct password:
```bash
hydra -t 1 -V -l rdp-test -P rdp-wordlist.txt rdp://<win-target private IP>
```

## Evidence

**Target account setup (net accounts and account creation):**

![RDP test account setup](../screenshots/04-rdp-test-setup.png)

**Hydra brute force from Kali (password redacted):**

![Hydra RDP brute force](../screenshots/05-hydra-brute-force.png)

**Splunk: seven 4625 failures then one 4624 success, all from the attacker IP:**

![Splunk RDP brute force detection](../screenshots/06-splunk-4625-4624-rdp.png)

## Cleanup
```powershell
net user rdp-test /delete
```

![Cleanup of rdp-test account](../screenshots/07-cleanup-rdp-test.png)

## Analyst notes
- The key signal is many 4625 events for one account from one Source_Network_Address in a short window, followed by a 4624 from the same address.
- Source_Network_Address ties the attack to the attacker host (here, the Kali VM on the internal network).
- A failed-logon count alone is noisy; pairing it with a following 4624 raises confidence that the attack succeeded.
- Possible false positives: a user repeatedly mistyping a password, then logging in correctly. Volume, speed and a single source help tell them apart.

## Limitations
This lab runs Splunk Free, which has no scheduled alerting, so the search is saved as a Report. In production, this would be a scheduled alert that fires on a threshold of 4625 events per source within a time window, with the following 4624 escalating severity. The account lockout threshold on the target was 10, so the test stayed under it (7 failures) to avoid locking the account.
