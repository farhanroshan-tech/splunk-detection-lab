# Lab setup

This is the build order for reproducing the lab. It assumes VMware Fusion and
Docker Desktop are installed on the host, with a Windows 11 guest and a Kali
Linux guest already created.

## 1. Endpoint sensor — Sysmon

On the Windows 11 guest, install Sysmon with the SwiftOnSecurity configuration
(run from an **administrator** PowerShell):

```powershell
# from the folder containing Sysmon + the config
.\Sysmon64.exe -accepteula -i .\config.xml
```

Confirm it is logging:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5
```

You should see events with IDs such as `1` (process creation) and `11` (file
create).

## 2. SIEM — Splunk Enterprise in Docker

On the host, pull and run Splunk 9.3 (x86 image, emulated on Apple Silicon).
Config and data are placed on named volumes so they survive a rebuild:

```bash
docker run -d --name splunk \
  --platform linux/amd64 \
  -p 8000:8000 -p 8088:8088 -p 9997:9997 \
  -v splunk-etc:/opt/splunk/etc \
  -v splunk-var:/opt/splunk/var \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_PASSWORD='<your-admin-password>' \
  splunk/splunk:9.3
```

Once the container reports healthy, enable the receiver on 9997:

```bash
docker exec -u splunk splunk \
  /opt/splunk/bin/splunk enable listen 9997 -auth 'admin:<password>'
```

> **Licensing note:** the default install uses the 60-day Enterprise trial. For
> ongoing use, a Splunk **Developer license** (6-month, renewable, 10GB/day) or
> the **Splunk Academic Alliance** license (for enrolled institutions) replaces
> the trial. Rebuilding the container from the same image also resets the trial.

## 3. Log shipper — Universal Forwarder

On the Windows guest, install the Universal Forwarder and point it at the host's
IP on the internal segment:

```powershell
msiexec.exe /i splunkforwarder-9.3.x-x64-release.msi `
  AGREETOLICENSE=Yes `
  SPLUNKUSERNAME=admin `
  SPLUNKPASSWORD='<forwarder-admin-password>' `
  RECEIVING_INDEXER='<host-ip>:9997' `
  WINEVENTLOG_SEC_ENABLE=1 `
  WINEVENTLOG_SYS_ENABLE=1 `
  SERVICESTARTTYPE=auto `
  LAUNCHSPLUNK=1 /quiet
```

Add the Sysmon channel as an input (see
[`config/windows-forwarder-inputs.conf`](../config/windows-forwarder-inputs.conf)),
then restart the forwarder:

```powershell
Restart-Service SplunkForwarder
```

If the forwarder cannot subscribe to the Sysmon channel (`errorCode=5`), set the
service to run as Local System and restart it (see the service-account note in
[`01-architecture.md`](01-architecture.md)).

Confirm the endpoint is connected and shipping:

```powershell
# a live connection to the indexer on 9997
Get-NetTCPConnection -RemotePort 9997 | Select-Object State, RemoteAddress
```

In Splunk, confirm data is arriving:

```
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational"
| stats count by EventCode
```

## 4. Adversary emulation — Atomic Red Team

On the Windows guest, install Atomic Red Team. The atomics folder trips Windows
Defender (the test content resembles malware, which is expected), so add a scoped
exclusion for the install path first:

```powershell
Add-MpPreference -ExclusionPath 'C:\AtomicRedTeam'
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
Import-Module Invoke-AtomicRedTeam
```

> The Defender exclusion is scoped to a single folder, is reversible
> (`Remove-MpPreference -ExclusionPath`), and the VM snapshot taken before this
> step is the backstop.

## 5. Snapshot

Take a clean VM snapshot of the Windows guest **before** running any emulated
attacks. Atomic tests make real changes (create tasks, add accounts); the
snapshot is the one-click undo. Each Atomic test also has a `-Cleanup` routine,
which this lab runs after validation.
