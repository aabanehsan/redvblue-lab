# linux-basic

Two weak Linux containers on an internal-only Docker network. This is the first scenario pack.

> **Warning.** These containers are vulnerable on purpose. Run them only on a machine you control, never on a shared or internet-reachable host. The compose file marks the network `internal: true` and publishes no ports, and a test in CI fails if either changes.

| Service | Address | Weakness | Flag |
|---|---|---|---|
| web (nginx) | 10.77.0.10:80 | Directory listing on `/backup/`, leftover config with credentials | `RVB{web-backup-exposed}` in `/backup/app.conf.bak` |
| ssh (OpenSSH) | 10.77.0.11:22 | `student` account with a guessable password | `RVB{ssh-weak-password}` in `/home/student/flag.txt` |

The credentials in the backup file are lab values and match the ssh container, so the web finding leads to the ssh one.

```
make up        # build and start, internal network only
make health    # probe the services, prints service_status events
make status    # docker compose ps
make logs      # last 100 log lines
make down      # stop and remove
make reset     # wipe and rebuild from scratch
```

`make` defaults to this pack. Pass `SCENARIO=<name>` once more packs exist. The raw compose commands still work: `docker compose -f scenarios/linux-basic/compose.yaml up -d --build`.

On Linux the host can reach the lab addresses directly, so `rvb health scenarios/linux-basic/manifest.json` works from the host. Docker Desktop on macOS and Windows runs containers in a VM, so those addresses are not reachable from the host there.

## For the blue team

[HARDENING.md](HARDENING.md) lists each finding with the fix, a command to check it and the ATT&CK technique it blocks. Red team: don't read it before the round.
