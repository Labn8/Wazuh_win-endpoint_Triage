# Wazuh Alert Triage and Detection Lab

Alert triage, attack simulation, and custom detection rules, built hands-on with Wazuh and Sysmon on a Windows endpoint and a Linux manager. Analysis was done with help from Claude, an AI assistant. All activity was authorised, in a personal lab. Names, hostnames and IP addresses are placeholders.

## What I practised

- Triaging alerts across all four severity bands (critical, high, medium, low)
- Reading command lines, parent processes and accounts to tell real threats from benign activity
- Simulating failed logins, file integrity events, and scheduled task persistence
- Finding activity that Sysmon logged locally but that never reached a SIEM alert, confirming the gap, then writing, testing and fixing a detection rule for it
- Diagnosing pipeline issues across two machines: broken XML configs, permission errors, Administrator-rights gaps, and a transient delivery gap between an agent and the manager
- Comparing two versions of the same custom rule and keeping the one more resistant to simple evasion (matching a file's internal name metadata rather than its on-disk path)
- Building a SOC triage dashboard (total alerts, severity breakdown, alerts over time, high-priority table)

## Highlight: finding and closing a detection gap

`whoami /all` and `ipconfig /all` were logged by Sysmon but produced no alert. I confirmed this with a direct search, wrote [rule 100120](rules/local_rules_100120.xml), reran the commands, and got one alert per command.

A second, trickier version of the same pattern showed up with scheduled task creation (`schtasks /create`): the first test produced no alert anywhere, even under a broad search, despite Sysmon logging it locally. After ruling out simpler causes (non-elevated terminal, invalid rule syntax, narrow time range, dead config file), a retest showed the gap had closed on its own, most likely due to a brief agent reconnect at the time of the first test. I then found I'd accidentally saved two near-identical rules for it under different IDs, compared them, and kept [the more robust one](rules/local_rules_100130.xml): it matches on the file's internal name rather than its path, which holds up better if the binary is renamed.

![Dashboard search with no results](screenshots/01-gap.png)
*Gap: no alert found for whoami or ipconfig.*

![Sysmon record of whoami](screenshots/02-sysmon-evidence.png)
*Evidence: Sysmon had recorded whoami (selected lines shown).*

![Two alerts from rule 100120](screenshots/03-rule-working.png)
*Fix: after adding the rule, each command raised an alert.*

## Contents

- [Full investigation report](reports/full_investigation_report.md): every alert examined, in order, with verdicts and actions
- [Condensed summary](reports/investigation.md): a quick-read table version
- Detection rules:
  - [`local_rules_100100.xml`](rules/local_rules_100100.xml): tuning rule for a verified-benign process (keeps the original rule active for anything else)
  - [`local_rules_100120.xml`](rules/local_rules_100120.xml): closes a discovery-command detection gap
  - [`local_rules_100130.xml`](rules/local_rules_100130.xml): closes a scheduled-task-persistence detection gap

## Not yet done

- A handful of alerts (a second critical alert, 12 of 13 high-severity repeats, two failed-login sources) are logged as pending or unconfirmed in the full report rather than closed out
- Medium and low severity alerts have not been systematically analysed
- SOC automation (Shuffle/TheHive-style triage) is a planned next step, held off until manual investigation was solid
