# Wazuh Alert Analysis Report: win-endpoint

Prepared with Claude · December 23, 2026

## Summary

No malicious activity was identified in the events examined. The critical alert examined was a false positive. A connection to port 4444 found during that investigation was confirmed by the analyst as a lab test. Some alerts are not yet verified, and medium and low alerts have not been analysed.

## Scope

| Item | Detail |
| --- | --- |
| Host | win-endpoint (<endpoint-ip>), Windows name DOMAIN |
| Wazuh server | wazuh-manager |
| Period | Last 24 hours, to about 11:36 on December 23, 2026 |
| Times | Dashboard local time (UTC+3) |

| Severity | Alerts at first review | Status |
| --- | --- | --- |
| Critical (15+) | 2 | 1 verified, 1 reported as the same |
| High (12–14) | 13 | 1 verified, 12 pending |
| Medium (7–11) | 141 | Not analysed |
| Low (0–6) | 38,276 | Not analysed |

## Event 1: Script file created in Temp folder (critical)

| Item | Finding |
| --- | --- |
| Time | December 23, 10:58:03 |
| Rule | 92213, level 15: executable file dropped in folder commonly used by malware |
| MITRE mapping | T1105, Ingress Tool Transfer |
| Account | DOMAIN\user1 |
| File | \_\_PSScriptPolicyTest\_j0dyqzxr.pey.ps1 in AppData\\Local\\Temp |
| Process | powershell.exe, ID 7420, started at 10:58:01 from Windows Terminal |
| Verdict | False positive |

The file name and timing match the temporary file PowerShell creates at startup to check script restrictions. The alert shows file creation, not a download.

## Event 2: Second critical alert

The analyst reports that it is the same as Event 1. Its details were not reviewed here. Provisional verdict: false positive. Before closing, confirm its timestamp, file name and process ID.

## Event 3: curl connection to port 4444

This was found in the Sysmon log on the PC while investigating Event 1.

| Item | Finding |
| --- | --- |
| Time | December 23, 11:11:29 |
| Command | curl.exe http://<manager-ip>:4444 |
| Parent process | The PowerShell session in Event 1 (ID 7420) |
| Account and rights | DOMAIN\user1, normal (medium integrity) |
| Verdict | Authorised lab test, as confirmed by the analyst |

The log shows that the command ran. It does not show whether the connection succeeded or what was returned.

## Event 4: Application Compatibility Database launched (high, 13 alerts)

Rule 92058, level 12. MITRE mapping: T1546.011, Application Shimming.

**Verified alert, December 23 at 11:20:06:** C:\\Windows\\System32\\sdbinst.exe -m -bg ran as SYSTEM, started by the Program Compatibility Assistant service (PcaSvc). Verdict: likely false positive, expected Windows maintenance.

**Pending, 12 alerts on December 22:** they occurred about hourly at 12:04, 13:04, 14:04, 15:04, 16:04, 17:04, 18:04, 19:04, 20:05, 21:05, 22:05 and 23:05. Their command lines, parent processes and accounts have not been checked.

## Outstanding actions

1. Confirm the details of the second critical alert.
2. Check the command line, parent and account for the 12 pending high alerts.
3. Verify the signature and hash of sdbinst.exe.
4. Record who ran the lab test, its purpose and who authorised it.
5. Group and review the medium alerts, then summarise the low alerts by rule ID.
6. Consider a narrow tuning rule for sdbinst.exe only after all matching alerts are verified.

## Lessons for future analysis

- Severity shows which rule matched, not whether the PC is compromised.
- Check the command line, parent process and account before deciding.
- Look at what the same process did next. Here, that revealed the curl command.

## Event 5: Command referencing exfiltr8.log (added after first draft)

| Item | Finding |
| --- | --- |
| Time | December 23, 10:53:36 |
| Rule | 100111 (custom local rule): cmd.exe command line referencing exfiltr8.log |
| MITRE mapping | T1059.003, Windows Command Shell (Execution) |
| Command | cmd.exe /c “echo lab test > exfiltr8.log” |
| Folder | C:\\Users\\user1 |
| Parent process | cmd.exe, ID 15984 |
| Account and rights | DOMAIN\user1, normal (medium integrity) |
| Verdict | Consistent with a lab test; analyst confirmation needed for this command |

The command writes the words “lab test” to a file. It does not itself send any data off the PC. The rule level was not visible in the export, so this alert has not been placed in a severity group.

## Event 6: Failed logins on testacct (lab simulation)

| Item | Finding |
| --- | --- |
| Time (first and last) | December 23, 13:06:16 and 13:09:52 |
| Event | Windows Security 4625, failed logon |
| Account | testacct (temporary test account) |
| Failures recorded | 2 |
| subStatus | 0xc000006a: account exists, wrong password |
| Logon type and source | 3 (network), 127.0.0.1 |
| Successful login afterwards | None found by the analyst |
| Verdict | Benign true positive, authorised lab test |
| Action | No containment needed; delete the test account |

## Event 7: Failed logins on user1

| Item | Finding |
| --- | --- |
| Time | December 23, 10:25:59 |
| Account | user1 |
| Failures recorded | 2 |
| Reason | Unknown user name or bad password (%%2313) |
| Source as recorded | <endpoint-ip> (to be checked against the alert’s ipAddress field) |
| Successful login afterwards | None found by the analyst |
| Verdict | Real detection, likely benign, pending user confirmation |
| Action | Confirm with the user and watch for repeats |

## Event 8: Discovery commands (lab simulation)

All activity ran as DOMAIN\user1 on December 23.

| Time | Command | Source | Result |
| --- | --- | --- | --- |
| 13:29:16 | net account discovery command (text cut off) | Wazuh rules 92033, 92039, level 3 | Alerted; command and origin to be confirmed |
| 13:30:21 | whoami /all | Sysmon on the PC, parent cmd.exe (ID 15192) | No matching alert found |
| 13:30:21 | ipconfig /all | Sysmon on the PC, parent cmd.exe (ID 15192) | No matching alert found |
| 13:30:22 | net user | Wazuh rule 92031, level 3 | Alerted |
| 13:30:25 | net localgroup administrators | Wazuh rule 92031, level 3 | Alerted |

**Verdict:** authorised lab exercise for the four commands run at 13:30.

**Why it would matter if unplanned:** together these commands show an account’s privileges, the network settings, the local users and who the administrators are. That is information an intruder would want early on.

**Detection gap:** whoami and ipconfig were logged by Sysmon, but the dashboard search found no alert for them. A custom rule (100120) was proposed; it has not yet been tested.

## Event 9: Test account deletion (resolves the 13:29:16 entry in Event 8)

| Item | Finding |
| --- | --- |
| Time | December 23, 13:29:16 |
| Rule | 92033, level 3 (discovery activity) |
| Command | net.exe user testacct /delete |
| Parent process | Windows PowerShell |
| Rights | High integrity (Administrator) |
| Verdict | Authorised lab cleanup |

The rule described this as discovery, but the command deletes an account. Read the command line as well as the rule description.

## Detection improvement: rule 100120 verified

This closes the gap recorded in Event 8, where the rule was still untested.

| Item | Result |
| --- | --- |
| Rule | 100120, level 3: discovery command (whoami.exe or ipconfig.exe) |
| Test time | December 23, 13:56:11 (whoami) and 13:56:15 (ipconfig) |
| Account | DOMAIN\user1 |
| Result | 2 alerts, one per command |
| Verdict | Authorised test; detection working |

Limitation: the rule checks only these two programs. It tags both MITRE techniques (T1033 and T1016) on either command.

## Event 10: SSH brute force against the Wazuh manager (lab simulation)

| Item | Finding |
| --- | --- |
| Time (first and last) | December 24, 10:48:59 AM to 10:53:51 AM |
| Target | wazuh-manager (the Wazuh manager itself, not a separate test VM) |
| Account targeted | testacct |
| Source IP | <attacker-ip> |
| Number of failures | 5 |
| Rule and level | 5760, level 5 |
| Successful login afterwards | None found |
| Verdict | True positive, benign (authorised lab test) |
| Action | No containment needed |

Note: this round of testing targeted the Wazuh manager rather than a separate Linux VM. Attempts against the monitoring server itself carry more weight than the same attempts against a disposable test machine, even in a lab, since losing that server would also blind the rest of the monitoring.

## Event 11: File integrity monitoring test (lab simulation)

| Item | Finding |
| --- | --- |
| Folder monitored | /home/labn/fim-test on the attacker-vm agent |
| Create | 13:03:16, rule 554, level 5, “File added to the system” |
| Modify | 13:04:05, rule 550, level 7, “Integrity checksum changed” |
| Delete | 15:02:15, rule 553, level 7, “File deleted” |
| Delay | Create and modify alerted within about a minute. Delete took close to 2 hours, despite realtime="yes" being set |
| Verdict | True positive, benign (authorised lab test) |
| Action | No containment needed; test folder and config entry removed afterward |

Setup notes: the test folder was initially owned by root with no write access, which had to be corrected (chown) before files could be created. A broken closing tag in ossec.conf (missing the slash in \</directories>) stopped the Wazuh agent from starting on two separate machines during setup and had to be fixed first.

## Event 12: Scheduled task persistence test and a transient detection gap

| Item | Finding |
| --- | --- |
| Host | win-endpoint |
| Command | schtasks /create /tn LabTest /tr notepad.exe /sc once /st 23:59 |
| Account | DOMAIN\user1 |
| Parent process | PowerShell |

**December 24 (initial test):** Sysmon logged the command locally (confirmed directly on the host), but no alert appeared in Wazuh under any rule, even with a broad agent-wide search. This was investigated at length: Administrator rights, rule file validity, manager restarts, time range and Sysmon’s own log channel were all checked and ruled out as the cause. The agent had restarted twice around the same window (visible as repeated “Wazuh agent started” events), which is the most likely explanation for a one-off delivery gap rather than a permanent exclusion.

**December 28 (retest):** the same command now produces an alert reliably: rule 100101, level 8, “Scheduled task created via schtasks”, MITRE T1053.005 (Scheduled Task persistence). This matches the custom rule drafted earlier in this exercise (written as rule 100130), suggesting it was saved under a different rule ID than intended, but is active and working correctly.

**Verdict:** Detection gap, confirmed on Dec 24 and resolved by Dec 28. True positive (benign, authorised lab test) on the retest.

**Action:** No containment needed. Confirm which rule ID (100101 or 100130) is the authoritative one in local\_rules.xml, and remove any duplicate to avoid confusion.

**Cleanup (Dec 28):** found both rule 100101 and rule 100130 active, with near-identical purpose. Compared them: 100130 matches on win.eventdata.originalFileName (file metadata, harder to evade by renaming the binary) rather than win.eventdata.image (the file path, which changes if the file is renamed or moved), and its description includes the actual command run. Removed the duplicate rule 100101, restarted the manager, and retested: rule 100130 fires correctly on its own. This closes Event 12.
