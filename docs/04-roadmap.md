# Roadmap

Planned phases that build on the working pipeline and detections.

## Phase 2 — Attacker-driven detections (Kali)

Move both guests onto an **isolated host-only segment** so emulated attacks never
reach the physical network, then drive activity from Kali against the Windows
endpoint. Target detections:

- **T1110 Brute Force** — repeated failed authentication generates Security Event
  ID **4625**. Detection: N failed logons for a user within a short window,
  distinguishing a spray (many users, few attempts each) from a brute force (one
  user, many attempts).
- **T1046 Network Service Discovery** — port/service scanning against the
  endpoint.
- **T1021 Remote Services** — successful remote logon (4624, logon type 3/10)
  following a burst of failures.

Note: moving to an isolated segment changes guest IPs, so the forwarder's
`RECEIVING_INDEXER` (or the host-only host IP it points to) must be updated as
part of this phase.

## Phase 3 — Tuning pass

Baseline normal activity on the endpoint, quantify false positives for each
detection with no attack running, and apply the narrowest exclusions that remove
the noise. Record before/after false-positive counts so the tuning is evidenced,
not asserted.

## Phase 4 — Portability (Sigma)

Rewrite the detections as [Sigma](https://github.com/SigmaHQ/sigma) rules so they
are vendor-neutral and can be converted to other SIEMs. This demonstrates the
detections are defined by behavior, not by one product's query language.

## Phase 5 — Incident-response walkthrough

Take a single triggered alert and work it end to end: scope (what else did the
process do?), timeline (parent/child chain, network connections), and a short
written report with findings and containment recommendations — mirroring what an
analyst produces on a real alert.

## Hardening backlog

- Replace the forwarder's Local System service account with the dedicated
  least-privilege account plus explicit read access to the Sysmon operational
  channel.
- Remove the Defender exclusion on the Atomic Red Team folder when not actively
  running tests.
