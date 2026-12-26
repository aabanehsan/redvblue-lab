# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
### Added
- `rvb detect --sshd-log`: reads timestamped sshd output (`docker compose logs --timestamps ssh`) and matches `message_regex` rules, so the SSH steps can be detected too
- `scenarios/linux-basic/detections.json`: `ssh-preauth-probe` (T1046) and `ssh-password-login` (T1078)
- Tests for sshd log parsing, rule validation, web and sshd records not cross-matching, and a combined web plus ssh CLI run
- `rvb detect`: runs JSON detection rules over an nginx access log and prints `detection` events linked to `attack_step` events by technique and target; one log line detects one step, unmatched hits are counted on stderr and never scored
- `scenarios/linux-basic/detections.json`: starter rules for the web steps (T1083, T1552.001, T1005)
- Tests for log parsing, rule validation, step linking, scoring and the CLI, plus a check that shipped rules match the playbook and manifest
- `ssh_login` step type: one password login with the credential named in the step, then disconnect; no command, no channel, no credential lists; refuses non-private targets like every other step; needs the optional `paramiko` package (`redvblue-lab[ssh]`)
- `scenarios/linux-basic/playbook.json`: step e5 (T1078) logs in as the lab user with the password exposed by the leftover config
- Tests against an in-process SSH server for success, wrong password and closed port, plus validation and single-attempt checks
- `http_flag` step type: reads a page, matches `RVB{...}` and prints a `flag` event next to the `attack_step`, so flag captures score without hand-written events
- `scenarios/linux-basic`: web flag `RVB{web-backup-exposed}` in the leftover config, and playbook step e4 (T1005) that captures it
- `rvb emulate`: runs a playbook of read-only, ATT&CK-tagged steps (HTTP GET, TCP banner read) against the services in a manifest and prints `attack_step` events that `rvb score` reads
- Playbooks name services, not hosts, and reject `host` and `port` keys; every target must resolve to a private address or the run stops before the first step
- `scenarios/linux-basic/playbook.json`: banner read (T1046), directory listing (T1083) and leftover config read (T1552.001), matching the SSH service and findings W1 and W2 in the hardening playbook
- `scenarios/linux-basic/HARDENING.md`: blue team playbook with four findings, a fix and a check for each, and the ATT&CK technique each fix blocks
- Tests that keep every pack's playbook in step with its manifest, with a verify step per finding and no references to missing files
- `Makefile` with `up`, `down`, `reset`, `status`, `health` and `logs` targets, `SCENARIO=` selects the pack, unknown names are rejected
- Tests that keep the Makefile from publishing ports or using host networking
- `rvb health`: probes the services in a scenario manifest over TCP or HTTP and prints `service_status` events that `rvb score` reads
- The checker refuses any host that resolves to a public address
- `scenarios/linux-basic/manifest.json`, the service list for the first scenario pack 
- `scenarios/linux-basic/compose.yaml`: nginx and OpenSSH containers with deliberate weaknesses on an internal-only network at 10.77.0.0/24, no published ports
- Tests that fail if a scenario network is not `internal`, a service publishes ports, uses host networking, is privileged or mounts the Docker socket, or if manifest addresses drift from the compose file
- CI job that validates and builds the scenario images

## [0.1.0] - 2026-12-09
### Added
- Scoring engine for red vs blue rounds: uptime, attack steps, flags, detections, containments, missed-attack and false-positive penalties
- JSON Lines event format with validation and clear error messages
- `rvb score` command with `--json`, `--config` and `-v` options
- Sample event log, tests and CI on Python 3.10 to 3.13
