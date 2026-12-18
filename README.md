# Azure SOC Home Lab

A home Security Operations Center (SOC) lab built in Microsoft Azure. I simulate attacker techniques on a Windows endpoint, collect the logs in Splunk, and write detections mapped to MITRE ATT&CK.

## Lab architecture

| Component | Role |
|---|---|
| splunk-server | SIEM: Splunk receives and indexes Windows event logs |
| win-target | Windows endpoint: generates Security event logs and forwards them to Splunk |
| Kali-attacker | Attacker machine used to simulate techniques against win-target |

All VMs run in one Azure resource group on a private virtual network. Network security group rules limit inbound access to my own IP address.

## Detections

| Detection | MITRE ATT&CK | Event IDs | Status |
|---|---|---|---|
| [Local Admin Account Creation](detections/local-admin-account-creation.md) | T1136.001, T1098 | 4720, 4724, 4732 | Tested |
| [RDP Brute Force](detections/rdp-brute-force.md) | T1110 | 4625, 4624 | Tested |

## How each detection is built
1. Simulate the technique on win-target
2. Find the resulting events in Splunk
3. Write and save the SPL search
4. Record evidence (screenshots)
5. Clean up the test changes and confirm the cleanup

## Repo structure
- `detections/`: one write-up per detection (query, test steps, evidence, analyst notes)
- `screenshots/`: evidence images referenced by the detections

## Skills shown
Splunk SPL, Windows Security event log analysis, MITRE ATT&CK mapping, Azure VM and network security group setup, detection documentation

## Security note
Public IP addresses, passwords, keys and Azure IDs are kept out of this repo on purpose. Screenshots are cropped to remove IP addresses.

## Planned detections
- Suspicious process execution with Sysmon (T1059)
