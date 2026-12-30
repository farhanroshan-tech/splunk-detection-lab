# Architecture

## Overview

The lab runs entirely on a single Apple Silicon host using VMware Fusion for the
endpoints and Docker for the SIEM. Keeping Splunk in a container (rather than a
third VM) keeps memory free for the Windows and Kali guests and makes the SIEM
disposable — the container can be rebuilt without losing any detection work,
because configuration and indexed data live on named Docker volumes.

## Data flow

1. **Sysmon** on the Windows 11 endpoint records process creation, network
   connections, and related activity to the
   `Microsoft-Windows-Sysmon/Operational` event channel.
2. The **Splunk Universal Forwarder** on the endpoint reads that channel (plus
   the Windows **Security** and **System** channels) and forwards events over
   **TCP 9997** to the Splunk indexer.
3. **Splunk Enterprise** receives the events into `index=main` with these
   sourcetypes:
   - `WinEventLog:Microsoft-Windows-Sysmon/Operational`
   - `WinEventLog:Security`
   - `WinEventLog:System`
4. **Saved searches** run on a schedule and raise alerts when a detection
   matches.
5. A **dashboard** reads the same index for monitoring and hunting.

## Components and choices

### Splunk in Docker (via Rosetta)
Splunk Enterprise does not ship a native Apple Silicon build, so the x86 image is
run under emulation. The container publishes three ports:

| Port | Purpose |
|------|---------|
| 8000 | Web UI |
| 8088 | HTTP Event Collector (for Atomic Red Team / future sources) |
| 9997 | Receiver for the Universal Forwarder |

Config (`/opt/splunk/etc`) and data (`/opt/splunk/var`) are mounted on named
volumes, so detections, dashboards, and indexed events persist across container
upgrades or rebuilds.

### Sysmon with the SwiftOnSecurity configuration
Sysmon is the primary endpoint sensor. The widely used SwiftOnSecurity base
configuration provides sensible defaults and filtering so the endpoint produces
useful process and network telemetry without excessive noise.

### Forwarder service account
During setup the forwarder was switched to run as **Local System** so it could
subscribe to the Sysmon operational channel (the default least-privilege service
account returned `errorCode=5` / access denied on that channel). For a lab this
is acceptable; the tighter production approach is to grant the dedicated
forwarder account read access to that specific channel rather than broad
privileges. This is noted as a hardening item in the roadmap.

### Network
Both guests sit on the same internal VMware segment and can reach each other
directly, which is what lets the attacker host drive activity against the
endpoint. The planned attacker phase moves the guests to an isolated
host-only segment so emulated attacks never touch the physical network.
