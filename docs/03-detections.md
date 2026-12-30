# Detections

Three detections, each mapped to MITRE ATT&CK, written as scheduled Splunk
alerts, and validated by executing the technique and confirming the event
reached Splunk. The alert definitions are in
[`../detections/savedsearches.conf`](../detections/savedsearches.conf).

Each alert runs on a short schedule over a rolling window and raises a triggered
alert when it matches.

---

## 1. Scheduled Task Created — T1053.005

**Why it matters.** Attackers create scheduled tasks for persistence and for
running code on logon or startup. `schtasks.exe /create` is the classic command
line.

**Logic** (full SPL: [`T1053.005-scheduled-task-created.spl`](../detections/T1053.005-scheduled-task-created.spl)):

```spl
index=main EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*"
| table _time host User ParentImage CommandLine
```

**Validation.** Atomic test `T1053.005-1` (Scheduled Task Startup Script) was
executed. Splunk returned the matching process-creation events, for example:

```
schtasks /create /tn "T1053_005_OnStartup" /sc onstart /ru system /tr "cmd.exe /c calc.exe"
schtasks /create /tn "T1053_005_OnLogon"   /sc onlogon            /tr "cmd.exe /c calc.exe"
```

**Tuning notes.** In an environment with legitimate scheduled-task automation,
filter known-good `ParentImage` values (deployment tooling, management agents)
and/or known task-name prefixes rather than widening the match.

---

## 2. Local Account Created — T1136.001

**Why it matters.** Creating a new local account is a common persistence and
backdoor technique. Windows records it as Security Event ID **4720**, which is
high-signal on an endpoint that should rarely gain new local users.

**Logic** (full SPL: [`T1136.001-local-account-created.spl`](../detections/T1136.001-local-account-created.spl)):

```spl
index=main EventCode=4720
| eval accounts=mvjoin(Account_Name, " -> ")
| table _time host accounts Security_ID
```

**Validation.** Atomic test `T1136.001-4` (Create a new user in a command
prompt) was executed. The 4720 event was indexed and the detection returned the
new account, along with the subject account that created it.

**Tuning notes.** 4720 is rare enough on a workstation to alert directly. On
systems where provisioning tools create accounts, exclude the known
service/subject accounts responsible.

---

## 3. Account Discovery Burst — T1087.001

**Why it matters.** After landing on a host, attackers enumerate users and
groups. The individual commands (`net user`, `net localgroup`, `whoami`,
`quser`) are also everyday administration — so alerting on any single one
produces noise an analyst will quickly mute. The signal is the **burst**:
several distinct discovery tools run close together.

**Logic** (full SPL: [`T1087.001-account-discovery-burst.spl`](../detections/T1087.001-account-discovery-burst.spl)):

```spl
index=main EventCode=1
  (Image="*\\net.exe" OR Image="*\\net1.exe"
   OR Image="*\\quser.exe" OR Image="*\\whoami.exe")
| bin _time span=5m
| stats dc(Image) AS distinct_tools count AS runs
        values(Image) AS tools values(CommandLine) AS commands
        by _time host
| where distinct_tools>=3
```

The condition keys on **distinct tools**, not raw executions, so a script that
reruns one tool several times does not trip it — only a genuine multi-tool burst
does.

**Validation.** Atomic tests under `T1087.001` (enumerate accounts via CMD,
enumerate logged-on users) were executed on the Windows VM (`TEST1234`). Within a
single 5-minute bucket the detection observed **4 distinct tools / 13 runs** and
fired; normal windows with 1–2 tools did not (see
[`investigation-report.md`](investigation-report.md) for the side-by-side).

**Tuning notes.** The `distinct_tools>=3` threshold and the `5m` window are the two
knobs. Baseline a quiet host first; if a particular admin or inventory workflow
trips it, allow-list that parent process rather than loosening the behavior.

---

## General tuning approach

The intended workflow for every detection:

1. **Baseline.** Run the core search (without the alert threshold) over a quiet
   period to see what normal looks like.
2. **Measure.** Count how often it would have fired with no attack present —
   those are candidate false positives.
3. **Trim.** Add the narrowest exclusion that removes the noise (a specific
   parent process, subject account, or task prefix) — never by loosening the
   behavior being detected.
4. **Re-validate.** Re-run the matching Atomic test to confirm the detection
   still fires after tuning.
