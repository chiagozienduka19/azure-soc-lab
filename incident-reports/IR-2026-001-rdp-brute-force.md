# Incident Report IR-2026-001: RDP Brute Force Leading to Valid Logon

> **Lab exercise.** This incident was simulated on purpose in my Azure SOC home lab. The attacker (Kali VM), the target (win-target), and the compromised account (`rdp-test`) were all created by me for testing. The report follows the incident handling lifecycle in NIST SP 800-61.

| Field | Value |
|---|---|
| Incident ID | IR-2026-001 |
| Date of activity | December 18, 2026 (times in UTC) |
| Analyst | Chiagozie Nduka |
| Severity | High (valid credentials obtained) |
| Status | Closed |
| Affected host | win-target (Windows, 10.0.0.5) |
| Affected account | `rdp-test` (local, non-admin, member of Remote Desktop Users) |
| Source of attack | 10.0.0.6 (Kali-attacker, same virtual network) |
| MITRE ATT&CK | T1110 Brute Force, T1078 Valid Accounts |

---

## 1. Executive summary

A host on the internal network (10.0.0.6) ran a password-guessing attack against Remote Desktop (port 3389) on win-target. The attack targeted the local account `rdp-test`. After a short burst of failed logons, the attacker guessed the correct password and authenticated successfully. Splunk detected the pattern from Windows Security events 4625 (failed logon) and 4624 (successful logon). The compromised account was removed, and recommendations are listed to prevent a repeat.

---

## 2. Preparation

These controls and tools were in place before the incident:

- **Log collection:** win-target forwards Windows Security, Sysmon, System and Application logs to Splunk (`index=wineventlog`) through the Splunk Universal Forwarder.
- **Detections:** two saved searches on the SOC Detections dashboard. One counts failed RDP logons by account and source, and the other flags a source with many failures followed by a success.
- **Network:** all VMs sit in one Azure virtual network. NSG rules allow RDP and SSH from outside only from my home IP, so the attack came from inside the network.
- **Account policy:** the account lockout threshold on win-target was 10 failed attempts.
- **Limitation:** the lab runs Splunk Free, which has no scheduled alerting. Detections run as saved reports and dashboard panels, not real-time alerts.

---

## 3. Detection and analysis

### 3.1 How it was detected

The "Brute Force SUCCEEDED - Failed then Valid Logon" panel on the SOC Detections dashboard returned one row: source **10.0.0.6**, account **rdp-test**, **19 failures**, **1 success**. The 19 failures cover all testing against this account. The final attack run is broken down below.

Detection search:

```spl
index=wineventlog source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| eval target_user=mvindex(Account_Name,1)
| stats count(eval(EventCode=4625)) as failures count(eval(EventCode=4624)) as successes by Source_Network_Address, target_user
| where failures > 10 AND successes > 0
```

### 3.2 Timeline (final attack run, UTC)

| Time | Event | Detail |
|---|---|---|
| 21:33:23 | 4625 | First failed logon for `rdp-test` from 10.0.0.6 |
| 21:33:23 to 21:33:35 | 4625 (x7) | Seven failed logons, about 2 seconds apart |
| 21:33:37 | 4624 | Successful logon for `rdp-test` from 10.0.0.6 |

Timeline search:

```spl
index=wineventlog EventCode IN (4625, 4624) Account_Name="rdp-test"
| table _time, EventCode, Account_Name, Source_Network_Address
| sort _time
```

![Splunk 4625 and 4624 events](../screenshots/06-splunk-4625-4624-rdp.png)

### 3.3 Analysis

- **Automated, not human.** Seven failures in about 12 seconds at an even 2-second rhythm is too fast and too regular for a person mistyping a password.
- **Single source, single target.** Every event came from 10.0.0.6 and targeted one account, which matches a focused password-guessing tool.
- **The attack succeeded.** A 4624 from the same source right after the failures means valid credentials were found. This is what raises severity from "attempted" to "compromised account."
- **Stayed under lockout.** The attacker made 7 attempts against a lockout threshold of 10, so the account never locked and no lockout alert would have fired.
- **Source attribution.** 10.0.0.6 is the Kali-attacker VM. The attacker side confirms the tool was Hydra using a small wordlist against `rdp://10.0.0.5`.

![Hydra output from the attacker host (password redacted)](../screenshots/05-hydra-brute-force.png)

### 3.4 Scope

- **Affected account:** `rdp-test` only. It is not an administrator, which limits what an attacker could do with it.
- **Affected host:** win-target only.
- **Follow-up activity:** Hydra checks credentials and disconnects, so no interactive session was expected. In a real incident, the next step would be to review all activity from the source and the account after 21:33:37, for example:

```spl
index=wineventlog (Source_Network_Address="10.0.0.6" OR Account_Name="rdp-test") earliest="12/18/2026:21:33:37"
| stats count by EventCode, Account_Name, Source_Network_Address
```

---

## 4. Containment, eradication and recovery

| Action | Phase | Why |
|---|---|---|
| Removed the `rdp-test` account (`net user rdp-test /delete`) | Eradication | The account's password was known to the attacker, so it could not be trusted. |
| Confirmed removal with `net user` | Recovery | Checks that the account no longer exists before closing the incident. |
| Confirmed the lockout policy and other accounts were unchanged | Recovery | Makes sure nothing else was altered during the attack. |

![Cleanup of rdp-test account](../screenshots/07-cleanup-rdp-test.png)

In a production environment, containment would come first, before eradication:

1. Disable the account (rather than delete it) to preserve evidence.
2. End any active sessions for the account.
3. Block the source IP at the NSG or host firewall.
4. Reset the password if the account must stay in use.

---

## 5. Post-incident activity (lessons learned)

### What worked
- Security events reached Splunk within seconds, so every attempt was recorded.
- Correlating failures with a following success from the same source separated a successful attack from routine failed logons.

### What did not work
- **No real-time alert.** Splunk Free cannot schedule alerts, so the compromise was only visible when someone opened the dashboard. Time to detect depended on a person looking.
- **The lockout threshold was too high.** At 10 attempts, a short, targeted wordlist could succeed without ever locking the account.
- **Weak password.** The password was in a small wordlist, which is why the attack succeeded within 8 guesses.

### Recommendations

| Priority | Recommendation | Addresses |
|---|---|---|
| High | Deploy the detection as a scheduled alert (every 5 to 15 minutes) on a licensed Splunk instance | No real-time alerting |
| High | Enforce strong passwords and MFA for any account allowed to use RDP | Weak password, valid-account abuse |
| High | Limit RDP to approved admin hosts (NSG rules, Azure Bastion or a jump host) instead of the whole network | Internal hosts able to reach RDP |
| Medium | Lower the lockout threshold (for example, 5 attempts) with a lockout duration | Attack stayed under lockout |
| Medium | Require Network Level Authentication on RDP | Reduces exposure before a session is created |
| Low | Add a dashboard panel for 4740 (account locked out) | Visibility into lockout events |

---

## 6. Evidence

| File | Shows |
|---|---|
| `04-rdp-test-setup.png` | Target account creation (password redacted) |
| `05-hydra-brute-force.png` | Attacker-side brute force output (password redacted) |
| `06-splunk-4625-4624-rdp.png` | Splunk events: failures then success from 10.0.0.6 |
| `07-cleanup-rdp-test.png` | Account removal |
| `14-soc-dashboard-4-panels.png` | SOC Detections dashboard with the correlation panel |

Related detection write-ups: [RDP Brute Force](../detections/rdp-brute-force.md), [Successful Brute Force](../detections/successful-brute-force.md).
