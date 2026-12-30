# Windows Endpoint Detection Lab (Splunk + Sysmon)

A self-contained blue-team lab for writing and validating endpoint detections.
Windows telemetry is generated with [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon),
shipped to **Splunk Enterprise** by a Universal Forwarder, and turned into
ATT&CK-mapped detections and a monitoring dashboard. Adversary behavior is
simulated with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).

The goal of the project is not to stand up tools — it is to practice the
detection-engineering loop end to end: **generate a technique → confirm the
telemetry → write a detection → validate it fires → tune out the noise.**

---

## Architecture

```
            VMware Fusion (Apple Silicon host)
  ┌─────────────────────────┐      ┌─────────────────────────┐
  │   Windows 11 (victim)     │      │   Kali Linux (attacker)   │
  │                           │      │                           │
  │  Sysmon  ─┐               │      │  Atomic Red Team driver   │
  │  Security │ Windows logs  │      │  network tooling          │
  │  System   │               │      │                           │
  │  Universal Forwarder ─────┼──────┼──► (same NAT segment)      │
  └───────────┼──────────────┘      └──────────────────────────┘
              │ TCP 9997
              ▼
  ┌──────────────────────────┐
  │  Splunk Enterprise 9.3    │   Docker container on the host
  │  (index=main)             │   (x86 image via Rosetta)
  │                           │
  │  • detections (alerts)    │
  │  • monitoring dashboard   │
  └──────────────────────────┘
```

| Component | Role | Notes |
|-----------|------|-------|
| Windows 11 | Monitored endpoint | Sysmon + Windows Security/System logs |
| Kali Linux | Attacker host | Reaches the endpoint on the internal segment |
| Splunk Enterprise 9.3 | SIEM / analytics | Runs in Docker; config + data on named volumes so detections survive a rebuild |
| Universal Forwarder | Log shipper | Forwards Sysmon + Security + System to TCP 9997 |
| Sysmon | Endpoint sensor | SwiftOnSecurity configuration |
| Atomic Red Team | Adversary emulation | Executes ATT&CK techniques to test detections |

See [`docs/01-architecture.md`](docs/01-architecture.md) for the detailed data flow and
[`docs/02-lab-setup.md`](docs/02-lab-setup.md) for how the lab is built.

---

## Detections

Each detection is written as a saved search / scheduled alert in Splunk and is
mapped to MITRE ATT&CK. The full SPL for each lives in [`detections/`](detections),
and the alert objects are captured in
[`detections/savedsearches.conf`](detections/savedsearches.conf).

| # | Detection | ATT&CK | Data source | Core idea |
|---|-----------|--------|-------------|-----------|
| 1 | Scheduled Task Created | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Sysmon EID 1 | `schtasks.exe` invoked with `/create` |
| 2 | Local Account Created | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Security EID 4720 | A new local user account appears |
| 3 | Account Discovery Burst | [T1087.001](https://attack.mitre.org/techniques/T1087/001/) | Sysmon EID 1 | 3+ recon tools in a 5-minute window |

**Detection 3 is the one worth reading.** A single `net user` or `whoami` is
ordinary administration and should never alert. The detection keys on the
*burst* — several distinct discovery tools (`net.exe`, `net1.exe`, `quser.exe`,
`whoami.exe`) run close together — which is what enumeration actually looks like.
Alerting on the pattern instead of the command is the difference between a signal
an analyst keeps and one they mute.

Full write-ups, including validation output, are in
[`docs/03-detections.md`](docs/03-detections.md).

---

## Dashboard

A monitoring dashboard ([`dashboards/detection_lab.xml`](dashboards/detection_lab.xml))
sits on top of the detections:

- Ingest health — total events, process creations, detection hits
- Sysmon telemetry volume over time, by event type
- A live panel per detection
- Top parent/child process relationships (a hunting aid)

---

## Repository layout

```
.
├── README.md
├── docs/
│   ├── 01-architecture.md      # data flow, components, design choices
│   ├── 02-lab-setup.md         # how the lab is built, step by step
│   ├── 03-detections.md        # each detection: logic, ATT&CK, validation
│   └── 04-roadmap.md           # planned next phases
├── detections/
│   ├── savedsearches.conf      # the Splunk alert objects
│   ├── T1053.005-scheduled-task-created.spl
│   ├── T1136.001-local-account-created.spl
│   └── T1087.001-account-discovery-burst.spl
├── dashboards/
│   └── detection_lab.xml       # Simple XML dashboard
└── config/
    ├── windows-forwarder-inputs.conf
    └── sysmon-config-notes.md
```

---

## Status & roadmap

**Working today:** the full pipeline (Sysmon → forwarder → Splunk), three
validated detections, and the monitoring dashboard.

**Planned next** (see [`docs/04-roadmap.md`](docs/04-roadmap.md)):

- Attacker-driven phase from Kali on an isolated segment (credential access,
  remote enumeration) to add network- and authentication-based detections
  (e.g. T1110 Brute Force on Security EID 4625).
- A tuning pass: baseline normal activity and measure/trim false positives.
- Converting the detections toward [Sigma](https://github.com/SigmaHQ/sigma) so
  they are portable to other SIEMs.
- An incident-response walkthrough: take one alert and investigate it end to end.

---

## Why this project

Detection engineering and incident response roles ask the same underlying
question: *can you take a known adversary behavior, find the evidence it leaves,
and write something that catches it without drowning the analyst in noise?*
This lab is a place to practice exactly that, with every detection backed by a
technique I actually executed and watched land in Splunk.
