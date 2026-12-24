# Roadmap

Checked items are shipped.

## v0.1: Scoring
- [x] Event format and scoring engine
- [x] `rvb score` CLI, tests, CI

## v0.2: First scenario pack (Linux)
- [x] `scenarios/linux-basic`: two weakly configured Linux containers on an internal-only Docker network
- [x] Health checker that writes `service_status` events (`rvb health`)
- [x] `make up` / `make down` one-command setup, no ports published on the host
- [x] Hardening playbook for the blue team (`scenarios/linux-basic/HARDENING.md`)

## v0.3: Adversary emulation
- [x] Benign emulator that runs scripted steps, tagged with ATT&CK technique IDs, and writes `attack_step` events (`rvb emulate`)
- [x] Steps limited to the lab network and refuse any target outside it
- [x] Flag capture step (`http_flag`)
- [x] SSH login step with the lab credential
- [ ] Tag release v0.3

## v0.4: Blue team telemetry
- [ ] Elastic stack (Elasticsearch, Kibana, Filebeat) in a compose profile
- [x] Log detector (`rvb detect`) with starter rules for the web steps
- [ ] sshd log rules for the SSH steps (T1046, T1078)
- [ ] Detections write `detection` events automatically from the Elastic stack

## v0.5: Scoreboard
- [ ] Live web scoreboard
- [ ] Round timer and reset

## v0.6: More packs
- [ ] Web scenario pack
- [ ] AD-lite pack
