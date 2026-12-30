# Windows Endpoint Detection Lab  -  Splunk + Sysmon

> A hands-on blue-team lab that practices the full detection-engineering loop:
> **generate an attack -> confirm the telemetry -> write a detection -> validate it fires -> tune out the noise.**

![Splunk](https://img.shields.io/badge/SIEM-Splunk%20Enterprise%209.3-success)
![Sysmon](https://img.shields.io/badge/Sensor-Sysmon-blue)
![Atomic Red Team](https://img.shields.io/badge/Emulation-Atomic%20Red%20Team-red)
![MITRE ATT&CK](https://img.shields.io/badge/Mapped%20to-MITRE%20ATT%26CK-orange)
![Docker](https://img.shields.io/badge/Runtime-Docker-blue)
![Platform](https://img.shields.io/badge/Host-VMware%20Fusion-lightgrey)

![Detections](https://img.shields.io/badge/Validated%20detections-3-success)
![Techniques](https://img.shields.io/badge/ATT%26CK%20techniques-3-orange)
![Dashboard](https://img.shields.io/badge/Dashboard%20panels-8-blueviolet)
![Data sources](https://img.shields.io/badge/Log%20sources-3-blue)
![Evidence](https://img.shields.io/badge/Evidence-screenshots%20%2B%20report-success)

---

## Overview

Investigating alerts is only half of a SOC role. The other half is building the
detections in the first place: taking a known attacker behavior, finding the
evidence it leaves, and writing something that catches it **without burying the
analyst in false positives.**

This lab is a place to practice exactly that. Windows telemetry is generated with
[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon), shipped to
**Splunk Enterprise** by a Universal Forwarder, and turned into ATT&CK-mapped
detections and a monitoring dashboard. Attacks are emulated with
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), and every
detection here was validated by running the technique and watching the event land
in Splunk.

---

## Architecture

```mermaid
flowchart LR
    subgraph WIN["Windows 11  -  Monitored Endpoint"]
        SYS["Sysmon<br/>EID 1 / 3 / 11"]
        SEC["Windows Security log<br/>4720 / 4625"]
        UF["Universal Forwarder"]
        SYS --> UF
        SEC --> UF
    end

    subgraph KALI["Kali Linux  -  Attacker"]
        ART["Atomic Red Team<br/>adversary emulation"]
    end

    subgraph SPL["Splunk Enterprise 9.3 (Docker)"]
        IDX["index=main"]
        DET["Scheduled detections<br/>T1053.005 / T1136.001 / T1087.001"]
        DASH["Monitoring dashboard<br/>8 panels"]
        IDX --> DET --> DASH
    end

    UF -->|"TCP 9997"| IDX
    ART -.->|"executes techniques"| WIN
```

*All three VMs run on VMware Fusion on a MacBook Pro; Windows telemetry is forwarded to Splunk over TCP 9997.*

| Component | Role |
|-----------|------|
| **Windows 11** | Monitored endpoint  -  Sysmon + Windows Security/System logs |
| **Kali Linux** | Attacker host on the same internal segment |
| **Splunk Enterprise 9.3** | SIEM / analytics, in Docker; config + data on named volumes so detections survive a rebuild |
| **Universal Forwarder** | Ships Sysmon + Security + System logs to TCP 9997 |
| **Sysmon** | Endpoint sensor (SwiftOnSecurity config) |
| **Atomic Red Team** | Adversary emulation to test detections |

Full data flow: [`docs/01-architecture.md`](docs/01-architecture.md) / Build steps: [`docs/02-lab-setup.md`](docs/02-lab-setup.md)

---

## Skills demonstrated

| Area | Tools / techniques |
|------|--------------------|
| SIEM & log analysis | Splunk, SPL, `index=main`, scheduled alerts |
| Endpoint telemetry | Sysmon (EID 1/3/11), Windows Security (4720/4625) & System logs |
| Detection engineering | Behavior-based SPL, thresholds, false-positive tuning |
| Adversary emulation | Atomic Red Team, MITRE ATT&CK mapping |
| Infrastructure | Docker, VMware Fusion, Universal Forwarder, named volumes |

---

## Detections

Each detection is a scheduled Splunk alert, mapped to MITRE ATT&CK and validated
against a real executed technique. Full SPL is in [`detections/`](detections);
the alert objects are in [`detections/savedsearches.conf`](detections/savedsearches.conf).

| # | Detection | ATT&CK | Data source | Severity | Status |
|---|-----------|--------|-------------|----------|--------|
| 1 | Scheduled Task Created | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Sysmon EID 1 | Medium | :white_check_mark: Validated |
| 2 | Local Account Created | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Security EID 4720 | High | :white_check_mark: Validated |
| 3 | Account Discovery **Burst** | [T1087.001](https://attack.mitre.org/techniques/T1087/001/) | Sysmon EID 1 | Medium | :white_check_mark: Validated |

**The detection worth reading is #3.** A single `net user` or `whoami` is ordinary
administration and should never alert. This rule keys on the *burst*  -  several
distinct discovery tools (`net.exe`, `net1.exe`, `quser.exe`, `whoami.exe`) run
inside a 5-minute window  -  which is what enumeration actually looks like:

```spl
index=main EventCode=1
  (Image="*\\net.exe" OR Image="*\\net1.exe"
   OR Image="*\\quser.exe" OR Image="*\\whoami.exe")
| bin _time span=5m
| stats dc(Image) AS distinct_tools count AS runs
        values(CommandLine) AS commands by _time host
| where distinct_tools>=3
```

It fires only when **three or more distinct** discovery tools run in the same
5-minute window, so a single `net user` or a script that reruns one tool stays
quiet. Alerting on the *pattern* instead of the command is the difference between
an alert an analyst keeps and one they mute. Per-detection logic, validation
output, and tuning notes: [`docs/03-detections.md`](docs/03-detections.md).

All three techniques were executed on the **Windows 11 VM (host `TEST1234`)** with
Atomic Red Team; the Kali attacker phase is still on the [roadmap](#roadmap).

---

## Validation & evidence

Every detection was validated end to end: execute the technique on the Windows VM
-> confirm the telemetry in Splunk -> confirm the search matches -> confirm the
scheduled alert fires. Full write-up: [`docs/investigation-report.md`](docs/investigation-report.md).

| # | Detection | ATT&CK | Executed on | Telemetry confirmed | Search match | Alert fired |
|---|-----------|--------|-------------|:---:|:---:|:---:|
| 1 | Scheduled Task Created | T1053.005 | Windows 11 (`TEST1234`) | :white_check_mark: | :white_check_mark: | :white_check_mark: (High) |
| 2 | Local Account Created | T1136.001 | Windows 11 (`TEST1234`) | :white_check_mark: | :white_check_mark: | :white_check_mark: (Critical) |
| 3 | Account Discovery Burst | T1087.001 | Windows 11 (`TEST1234`) | :white_check_mark: | :white_check_mark: | :white_check_mark: (Medium) |

**Live monitoring dashboard**

![Detection dashboard](docs/images/dashboard.jpg)

**All three alerts firing automatically**

![Triggered alerts](docs/images/triggered-alerts.jpg)

**Signal vs. noise** — the burst rule only fires when 3+ distinct discovery tools
run in a 5-minute window; ordinary one- or two-tool activity is ignored:

![Benign comparison](docs/images/benign-comparison.jpg)

More evidence (log collection, the matching Sysmon event, Atomic test execution,
and cleanup) is in [`docs/investigation-report.md`](docs/investigation-report.md)
and [`docs/images/`](docs/images).

---

## Dashboard

A monitoring dashboard ([`dashboards/detection_lab.xml`](dashboards/detection_lab.xml))
sits on top of the detections, with eight panels:

- **Three stat tiles** — events ingested, process creations, and detection matches (all three detections)
- **Sysmon telemetry volume** over time, by event type
- **One live table per detection** (T1053.005 / T1136.001 / T1087.001)
- **Top parent -> child process pairs** (a threat-hunting aid)

---

## Key Windows / Sysmon events used

| Event ID | Source | Why it matters |
|----------|--------|----------------|
| 1 | Sysmon | Process creation  -  backbone of the task + discovery detections |
| 3 | Sysmon | Network connection  -  for the planned attacker phase |
| 11 | Sysmon | File creation |
| 4720 | Security | A local account was created |
| 4625 | Security | Failed logon  -  for the planned brute-force detection |

---

## Build it yourself

Full step-by-step in [`docs/02-lab-setup.md`](docs/02-lab-setup.md). In short:

1. Install **Sysmon** (SwiftOnSecurity config) on the Windows VM.
2. Run **Splunk 9.3** in Docker with named volumes; enable the 9997 receiver.
3. Install the **Universal Forwarder**, point it at the host, add the Sysmon input.
4. Install **Atomic Red Team**; snapshot the VM before testing.
5. Execute techniques, confirm telemetry, and load the detections + dashboard.

---

## Roadmap

- [x] Pipeline: Sysmon -> Universal Forwarder -> Splunk
- [x] 3 validated ATT&CK detections + monitoring dashboard
- [x] End-to-end validation with screenshot evidence + an investigation report
- [ ] **Attacker phase** from Kali on an isolated segment  -  brute force (T1110 / Security 4625), network discovery (T1046)
- [ ] **Tuning pass**  -  baseline normal activity, measure and trim false positives
- [ ] Port detections to [Sigma](https://github.com/SigmaHQ/sigma) for SIEM portability

Details: [`docs/04-roadmap.md`](docs/04-roadmap.md)

---

## Author

**Farhan Roshan**  -  B.S. Information Technology (Cybersecurity), George Mason University
Focus: detection engineering, SOC operations, and digital forensics (DFIR).

GitHub: [@farhanroshan-tech](https://github.com/farhanroshan-tech)

<sub>Lab built on free / open-source tools. All attacks are run only against VMs inside an isolated lab environment.</sub>
