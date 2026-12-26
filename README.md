# redvblue-lab

[![CI](https://github.com/aabanehsan/redvblue-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/aabanehsan/redvblue-lab/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-0d1117?style=for-the-badge&logo=python&labelColor=161b22&logoColor=39d353)
![License](https://img.shields.io/badge/license-MIT-0d1117?style=for-the-badge&labelColor=161b22&color=39d353)
![Status](https://img.shields.io/badge/status-early-0d1117?style=for-the-badge&labelColor=161b22&color=c9d1d9)

An open-source red vs blue cyber range, built in the open. The goal is a lab you can bring up with one command: vulnerable services on isolated networks, a benign adversary emulator mapped to MITRE ATT&CK, blue team telemetry, and a scoreboard.

**Where it is today:** a scoring engine, one Linux scenario pack with a health checker and a hardening playbook, and a benign emulator and a log detector for the web and SSH steps. The telemetry stack and scoreboard come next (see [ROADMAP.md](ROADMAP.md)). Nothing else is claimed here until it exists.

```
$ rvb score examples/sample-events.jsonl
rvb scoreboard
--------------
  RED      70   steps=3  flags=1
  BLUE     16   detected=1/3  contained=1/3  false_positives=1
  availability 75.0%
```

> **Safety.** The lab will contain intentionally vulnerable services. They must only ever run on an internal-only network, never on a host reachable from the internet or a shared network. Every scenario pack will ship with this warning and compose files that do not publish ports to the host's public interfaces.

## Why

Most red vs blue practice is informal: someone attacks, someone defends, and nobody can say afterward who actually won. Scoring from machine-readable events makes rounds repeatable and gives the blue team feedback on detection speed, not just whether they stayed up.

## How scoring works

Events are JSON Lines. Five types are supported:

| Event | Fields | Meaning |
|---|---|---|
| `service_status` | `service`, `up` | A health check result |
| `attack_step` | `id`, `technique`, `target`, `success` | A red team action, tagged with an ATT&CK technique ID |
| `detection` | `attack_id` | A blue team alert tied to a step |
| `containment` | `attack_id` | The blue team stopped that step's access |
| `flag` | `flag_id` | A red team flag capture |

Every event also carries `ts`, seconds from the start of the round.

Default points (all overridable with `--config`):

- Red: 10 per successful step (once per technique and target), 50 per flag.
- Blue: 1 per healthy service check, 10 for a detection within 300 s (3 if later), 15 for containment within 900 s (5 if later).
- Penalties: -5 for a successful attack that was never detected, -2 for a detection that matches no real attack.

## Health checks

`rvb health` reads a scenario manifest, probes each service and prints `service_status` events, so the scoreboard gets uptime from real checks instead of a hand-written log.

```
$ rvb health scenarios/linux-basic/manifest.json -n 3 -i 10 -o events.jsonl
```

A manifest lists services with `name`, `type` (`tcp` or `http`), `host`, `port`, and for HTTP an optional `path` and `expect_status`. The checker only probes private, loopback or link-local addresses. A manifest that names a public host is rejected before anything is sent.

The `linux-basic` manifest lists the two services of the first scenario pack.

## Scenario: linux-basic

Two weak containers (nginx and OpenSSH) on an internal-only Docker network, no ports published to the host:

```
docker compose -f scenarios/linux-basic/compose.yaml up -d --build
rvb health scenarios/linux-basic/manifest.json
docker compose -f scenarios/linux-basic/compose.yaml down
```

See [scenarios/linux-basic/README.md](scenarios/linux-basic/README.md) for the weaknesses and the host-access caveat. `make up`, `make down`, `make reset`, `make status`, `make health` and `make logs` wrap the compose commands. The blue team's fixes are in [scenarios/linux-basic/HARDENING.md](scenarios/linux-basic/HARDENING.md).

## Emulator

`rvb emulate` plays a short, scripted "attacker" against the lab and prints `attack_step` events, so the blue team has something real to detect. Steps are read-only: an HTTP GET, an HTTP GET that reads a flag (`http_flag`, which also prints a `flag` event for `rvb score`), a TCP banner read, or one SSH login (`ssh_login`), each tagged with an ATT&CK technique. It does not guess passwords, exploit anything or write to a target.

```
rvb emulate scenarios/linux-basic/manifest.json scenarios/linux-basic/playbook.json -o events.jsonl
rvb score events.jsonl -v
```

A playbook names services from the manifest, never hosts, and the emulator refuses any target that resolves to a public address.

`ssh_login` makes exactly one password attempt with the lab credential written in the step (`username`, `password`), then disconnects. It runs no command and opens no channel, and a step takes one credential, never a list. It needs the optional `paramiko` package: `pip install -e ".[ssh]"` (already part of `[dev]`). In `linux-basic` the credential is the one the leftover config file exposes, so step e5 (T1078) follows e3 and the blue team can see the login in the SSH container's log.

## Detections

`rvb detect` runs detection rules over an nginx access log and prints `detection` events, linked to the `attack_step` events the red team produced. It only reads files. A rule names an ATT&CK technique and the service it watches, plus a match on method, status, path or user agent. A rule hit earns the blue team credit only when an attack step with the same technique and target exists, so a stray request is not scored as a false positive.

```
rvb detect scenarios/linux-basic/detections.json access.log events.jsonl --round-start 2026-12-23T19:00:00Z -o events.jsonl
rvb score events.jsonl -v
```

`--round-start` turns log times into round seconds (epoch seconds, or ISO 8601 with an offset). Steps with no matching hit are listed on stderr.

SSH steps are detected from the sshd log. Capture it with timestamps and pass it with `--sshd-log`:

```
docker compose -f scenarios/linux-basic/compose.yaml logs --timestamps ssh > sshd.log
rvb detect scenarios/linux-basic/detections.json access.log events.jsonl --sshd-log sshd.log --round-start 2026-12-23T19:00:00Z
```

An sshd rule uses one key, `message_regex`, matched against the log message, and cannot be mixed with the web keys. The `linux-basic` rules cover all five playbook steps: web (T1083, T1552.001, T1005) and SSH (T1046 for a connection dropped before login, T1078 for an accepted password login). The SSH patterns follow standard OpenSSH log messages and are covered by unit tests on sample lines; they have not yet been checked against a live lab round. Streaming these logs into Elastic is still on the v0.4 list.

## Quick start

```
git clone https://github.com/aabanehsan/redvblue-lab.git
cd redvblue-lab
pip install -e ".[dev]"
rvb score examples/sample-events.jsonl -v
rvb score examples/sample-events.jsonl --json
pytest
```

Override points with a JSON file:

```
echo '{"flag_points": 100, "missed_penalty": 0}' > rules.json
rvb score examples/sample-events.jsonl -c rules.json
```

## Layout

```
rvb/scoring.py   event parsing, validation and the scoring rules
rvb/health.py    manifest loader and service health checker
rvb/emulate.py   playbook loader and the benign adversary emulator
rvb/cli.py       the `rvb` command
scenarios/       scenario packs: manifest, compose file and container builds
examples/        a sample event log
tests/           pytest suite
```

## Limitations

- One scenario pack so far. The emulator has four step types (HTTP GET, HTTP flag read, TCP banner, SSH login) and no telemetry stack yet. The SSH login is checked against an in-process test server, not a running `linux-basic` container.
- The compose safety tests read the YAML. They do not inspect a running Docker host.
- Health checks cover TCP connect and HTTP status. They do not test that a service behaves correctly.
- The event log is trusted input from the range. It is validated for shape, not signed.
- Scores are a teaching aid, not a measure of real-world security.

## License

MIT
