# Investigation Report — Detection Validation

> **Lab simulation.** Every technique below was executed intentionally, by me, on
> an isolated lab VM to validate the detections. Nothing here is a real intrusion.
> Attacker host: **Windows 11 VM, `TEST1234`** (user `test1234\LAB`). Attacks were
> run locally on that VM with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team);
> the Kali attacker phase is still on the roadmap.

**Environment:** Windows 11 (Sysmon + Universal Forwarder) -> Splunk Enterprise 9.3
(Docker) · index `main` · validation run 2026-12-30 (UTC).

**Log collection confirmed** — host `TEST1234` ships Security, System, and Sysmon
logs continuously:

![Log collection](images/log-collection.jpg)

**All three alerts fired automatically** during the validation run:

![Triggered alerts](images/triggered-alerts.jpg)

---

## Detection 1 — Scheduled Task Created (T1053.005)  *(primary write-up)*

**1. Objective.** Detect persistence created through the Windows Task Scheduler —
specifically `schtasks.exe /create`, which attackers use to run code at logon or
startup.

**2. Test.** On `TEST1234`, executed Atomic Red Team `T1053.005` tests 1 and 2:

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 1,2
```

This created three scheduled tasks — `T1053_005_OnLogon`, `T1053_005_OnStartup`,
and `spawn` — each reported `SUCCESS`, exit code 0:

![Test execution](images/test-execution.jpg)

**3. Evidence.** Sysmon logged each task creation as a process-creation event
(Event ID 1). The matching event shows the full story — process, command line,
user, and host:

- **host:** `TEST1234`
- **Image:** `C:\Windows\System32\schtasks.exe`
- **ParentImage:** `C:\Windows\System32\cmd.exe`
- **User:** `test1234\LAB`
- **CommandLine:** `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10`

![Matching event](images/matching-event.jpg)

**4. Result.** The detection search matched all three task-creation events, and the
scheduled alert **T1053.005 — Scheduled Task Created** fired automatically
(severity **High**). The live dashboard reflected the activity (detection matches
moved from 0 to non-zero and the per-detection panel populated):

![Dashboard](images/dashboard.jpg)

**5. Limitations (what could legitimately trigger it).** Deployment tools, patch
management agents, and backup software all create scheduled tasks via
`schtasks.exe /create`. In a real environment this rule needs tuning: allow-list
known-good `ParentImage` values (management agents) and/or known task-name
prefixes rather than widening the match.

**6. Cleanup.** Removed the created tasks with Atomic's cleanup routine, so the VM
returned to its pre-test state:

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 1,2 -Cleanup
```

![Cleanup](images/cleanup.jpg)

---

## Detection 2 — Local Account Created (T1136.001)

- **Objective.** Detect creation of a new local account (persistence / backdoor),
  recorded as Windows Security **Event ID 4720**.
- **Test.** `Invoke-AtomicTest T1136.001 -TestNumbers 4` (create a user from a
  command prompt) — created local account `T1136.001_CMD`, "command completed
  successfully."
- **Evidence & result.** A 4720 event was indexed on `TEST1234`; the detection
  returned the new account (`LAB -> T1136.001_CMD`) and the alert **T1136.001 —
  Local Account Created** fired automatically (severity **Critical**).
- **Limitations.** On systems where provisioning tools create accounts, exclude the
  known service/subject accounts responsible. On a normal workstation, 4720 is rare
  enough to alert directly.
- **Cleanup.** `Invoke-AtomicTest T1136.001 -TestNumbers 4 -Cleanup` removed the
  account.

---

## Detection 3 — Account Discovery Burst (T1087.001)

- **Objective.** Detect reconnaissance — not a single lookup, but a *burst* of
  different account-discovery tools in a short window, which is what hands-on
  enumeration looks like.
- **Test.** `Invoke-AtomicTest T1087.001 -TestNumbers 8,10` — enumerated local
  accounts/groups (`net.exe` / `net1.exe`) and logged-on users (`quser.exe`).
- **Evidence & result.** Within one 5-minute window Sysmon recorded **4 distinct
  tools / 13 runs**; the detection (fires on **3+ distinct tools** in 5 minutes)
  matched and the alert **T1087.001 — Account Discovery Burst** fired automatically
  (severity **Medium**).
- **Signal vs. noise.** The same window binning over normal activity stays at 1–2
  tools and is ignored — only the attack windows cross the threshold:

  ![Benign comparison](images/benign-comparison.jpg)

- **Limitations.** Inventory/asset-management scripts can run several discovery
  tools together. Tuning would allow-list those scheduled scripts by parent process
  or run-time window.
- **Cleanup.** Discovery is read-only; no artifacts to remove (cleanup routine run
  for completeness).

---

## Summary

| Detection | ATT&CK | Executed on | Alert fired | Severity |
|-----------|--------|-------------|:---:|----------|
| Scheduled Task Created | T1053.005 | Windows 11 (`TEST1234`) | yes | High |
| Local Account Created | T1136.001 | Windows 11 (`TEST1234`) | yes | Critical |
| Account Discovery Burst | T1087.001 | Windows 11 (`TEST1234`) | yes | Medium |

All detections validated end to end — attack executed, telemetry confirmed, search
matched, scheduled alert fired automatically — and all test artifacts were cleaned
up afterward.
