# SOC Home Lab: Detecting Windows Attacks with Wazuh, Sysmon, and AI Triage

I built a small SOC (security operations center) lab at home to practice what a security analyst actually does: watch a Windows machine, catch suspicious activity in a SIEM, defend against it, and write it up. I tested three common attacker techniques, mapped each one to MITRE ATT&CK, wrote my own detection rule, and built a Python script that uses AI to summarize high-severity alerts.

![Lab diagram](diagrams/network-diagram.png)

## Scope
Everything was done in an isolated virtual lab on my own computer. No real systems, accounts, or networks were involved. The test activity was harmless (a test user, a scheduled task that opens Notepad) and was cleaned up after each test.

## Lab Setup

| Machine | Role | IP | Notes |
|---|---|---|---|
| Ubuntu Desktop | Wazuh SIEM (manager, indexer, dashboard) | 10.0.2.10 (static) | 12 GB RAM, 4 CPUs, 60 GB disk |
| Windows 11 Enterprise (eval) | Target endpoint | 10.0.2.x | Sysmon + Wazuh agent (`win-target`) |
| Kali Linux | Attacker | 10.0.2.x | Planned for network-based tests |

- **Hypervisor:** VirtualBox
- **Network:** a VirtualBox NAT Network (`soclab`, 10.0.2.0/24). The VMs can talk to each other and reach the internet for downloads, but my home network can't reach into the lab.
- **SIEM:** Wazuh 4.14 (all-in-one install)
- **Endpoint logging:** Sysmon with the SwiftOnSecurity config, plus Windows Security logs
- **AI:** Google Gemini API (free tier)

### How the pieces fit
- **Sysmon** records detailed activity on Windows: every process, its full command line, network connections, and file changes.
- The **Wazuh agent** sends Windows Security logs and Sysmon logs to the Wazuh server.
- **Wazuh** matches the logs against detection rules and raises alerts.
- My **AI triage script** picks up high-severity alerts and writes a short incident summary.

## Building the Lab

1. Created the three VMs and put them on the same NAT Network.
2. Gave the Wazuh server a static IP so the agent always knows where to send logs.
3. Installed Wazuh on Ubuntu with the official installation assistant.
4. Installed Sysmon on Windows with the SwiftOnSecurity config.
5. Deployed the Wazuh agent on Windows and pointed it at `10.0.2.10`.
6. Added the Sysmon log channel to the agent's `ossec.conf` so Sysmon events reach Wazuh:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

![Agent active](screenshots/agent-active.png)
![Sysmon events in Wazuh](screenshots/sysmon-in-wazuh.png)

## Tests and Detections

Before testing, I recorded a baseline of what normal alerts on the Windows machine looked like, so the test activity would stand out.

For these tests I ran the attacker's actions directly on the Windows endpoint. This is a common way to test detections (attack simulation): the events and alerts are the same ones a real attack would create.

| Test | Windows Event IDs | MITRE ATT&CK | Prevention |
|---|---|---|---|
| Failed logins, then account lockout | 4625, 4740, 4720 | T1110 Brute Force | Account lockout policy, strong passwords, MFA |
| User added to Administrators | 4732, 4733, Sysmon 1 | T1098 Account Manipulation | Limit admin rights, alert on admin group changes |
| Scheduled task for persistence | 4698, 4699, Sysmon 1 | T1053.005 Scheduled Task | Restrict task creation, alert on new tasks |

### Test 1: Failed Logins and Account Lockout (T1110)
I created a test account and entered the wrong password 8–10 times. Each attempt showed up in Wazuh as Event ID 4625, and Wazuh raised a higher-severity alert once the failures repeated.

Then I set up a defense: an account lockout policy that locks an account for 15 minutes after 5 failed attempts.

```powershell
net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15
```

After 5 wrong passwords, the account locked, and even the correct password was rejected. Wazuh caught the lockout as Event ID 4740.

![Failed logins](screenshots/failed-logins-list.png)
![Lockout alert](screenshots/lockout-alert.png)

### Test 2: Adding a User to Administrators (T1098)
Attackers often give themselves admin rights after getting into an account. I added the test user to the local Administrators group. Wazuh alerted on Event ID 4732, and Sysmon showed the exact command that was run, which the Windows Security log doesn't show.

![Admin group alert](screenshots/admin-added-alert.png)
![Sysmon command line](screenshots/sysmon-command.png)

### Test 3: Scheduled Task Persistence (T1053.005)
Attackers use scheduled tasks to make their program run again automatically, even after a reboot. I created a harmless task named `WindowsUpdateHelper` (a normal-looking name, the way attackers try to blend in) that opens Notepad. Wazuh alerted on Event ID 4698, and Sysmon logged the `schtasks` command.

![Scheduled task alert](screenshots/task-alert.png)

## Custom Detection Rule

Wazuh already alerted when a user was added to Administrators, but at its default severity. I wrote my own rule that watches Sysmon process events for the exact command and raises a **level 12 (high)** alert tagged with MITRE T1098. Raising the priority of what matters most is how SOC teams tune a SIEM.

```xml
<group name="local,custom_detections,">
  <rule id="100100" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)localgroup\s+administrators\s+\S+\s+/add</field>
    <description>CUSTOM: User added to local Administrators via command line: $(win.eventdata.commandLine)</description>
    <mitre>
      <id>T1098</id>
    </mitre>
  </rule>
</group>
```

- `id="100100"`: custom rules start at 100000 so they don't clash with Wazuh's built-in rules
- `if_group sysmon_event1`: only checks Sysmon process-creation events
- The regex matches the command no matter the capitalization
- The alert text includes the real command that was run

The full rule file is in [`detection-rules/local_rules.xml`](detection-rules/local_rules.xml).

![Custom rule alert](screenshots/custom-rule-alert.png)

## AI Alert Triage

[`ai-triage/triage.py`](ai-triage/triage.py) watches Wazuh's alert file and sends each alert at level 8 or higher to Google Gemini. It asks for a short summary, a severity rating, the MITRE technique, the key evidence, and recommended next steps, and saves the answer as a Markdown report.

- Only the useful fields are sent (time, agent, rule, event data), not the whole alert.
- The prompt tells the model to only use details that are in the alert.
- The API key is stored in a `.env` file that's locked down and kept out of this repo.
- I used Gemini's free tier because this is test data. I wouldn't send real company alerts to a free AI service, since free tiers can use your data to improve their models.

Sample reports are in [`ai-triage/sample-reports/`](ai-triage/sample-reports/).

![AI triage output](screenshots/ai-triage.png)

### AI vs. My Analysis
<!-- Fill this in: what the AI got right, what it missed or overstated, compared to what actually happened in each test. -->

## Problems I Ran Into

| Problem | Fix |
|---|---|
| A kernel update broke the Ubuntu VM ("unsupported hypervisor") | Restored a snapshot, turned off automatic updates, and held the kernel version |
| The Wazuh install kept getting cut off (screen lock, terminal closing) | Ran the installer in the background with `nohup` and gave Ubuntu more RAM |
| Leftover files from failed installs blocked a reinstall | Restored a clean snapshot instead of fixing it by hand |
| The lockout alert (4740) didn't show up at first | The account was already locked before I turned on that logging. 4740 is only logged when the account locks, so I unlocked it and repeated the test |
| The Windows VM showed a black screen | Gave the VM more RAM and CPUs |

## What I Learned
- How to build a SIEM pipeline from scratch: endpoint logging, an agent, a central server, and alerts
- How to read Windows Event IDs and Sysmon events, and why Sysmon's command-line logging matters
- How to map activity to MITRE ATT&CK and match each attack with a defense
- How to write and test a custom Wazuh detection rule
- Logging has to be turned on *before* an incident, or the evidence is never recorded
- Snapshots before every risky change save hours of troubleshooting

## Next Steps
- Run network-based tests from Kali so alerts show the attacker's source IP
- Add more custom rules for other high-value events
- Send AI summaries to a Discord or Slack channel
- Add a firewall (pfSense) between the attacker and target networks
