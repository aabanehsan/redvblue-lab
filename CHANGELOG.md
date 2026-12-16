# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
### Added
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
