# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
### Added
- `rvb health`: probes the services in a scenario manifest over TCP or HTTP and prints `service_status` events that `rvb score` reads
- The checker refuses any host that resolves to a public address
- `scenarios/linux-basic/manifest.json`, the service list for the first scenario pack (containers come next)

## [0.1.0] - 2026-12-09
### Added
- Scoring engine for red vs blue rounds: uptime, attack steps, flags, detections, containments, missed-attack and false-positive penalties
- JSON Lines event format with validation and clear error messages
- `rvb score` command with `--json`, `--config` and `-v` options
- Sample event log, tests and CI on Python 3.10 to 3.13
