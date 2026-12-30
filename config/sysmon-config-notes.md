# Sysmon configuration notes

Sysmon is installed with the SwiftOnSecurity base configuration, a
community-maintained starting point that enables useful process, network, and
file telemetry with sensible noise filtering.

- Source: https://github.com/SwiftOnSecurity/sysmon-config
- Installed from an administrator shell: `Sysmon64.exe -accepteula -i config.xml`
- Key event IDs this lab relies on:
  - EID 1  — Process creation (used by the scheduled-task and discovery-burst detections)
  - EID 3  — Network connection (for the planned attacker phase)
  - EID 11 — File create

Windows Security channel event IDs used:
- 4720 — A user account was created (local-account detection)
- 4625 — Failed logon (planned brute-force detection)
