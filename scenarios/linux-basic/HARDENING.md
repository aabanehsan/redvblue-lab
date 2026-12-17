# Hardening playbook: linux-basic

For the blue team. Each finding lists what is wrong, the fix, how to check it, and which ATT&CK technique the fix gets in the way of. Work on the lab containers only.

> The lab is vulnerable on purpose and sits on an internal-only network. Apply these fixes to the lab, not to anything else, and rebuild with `make reset` when a round ends.

Order matters. Fix the web findings first, because the leaked file hands over the SSH credentials.

## Findings

| ID | Service | Finding | Technique blocked |
|---|---|---|---|
| W1 | web | Directory listing on `/backup/` | T1083 File and Directory Discovery |
| W2 | web | Leftover `app.conf.bak` with a password in the web root | T1552.001 Credentials In Files |
| S1 | ssh | Password login for `student` | T1110.001 Password Guessing |
| S2 | ssh | Weak password (same as the username) | T1078 Valid Accounts |

## web

Files: `web/default.conf`, `web/site/backup/app.conf.bak`.

### W1: turn off directory listing

In `web/default.conf`, remove the `autoindex on;` block, or set it to `off`:

```
location /backup/ {
    autoindex off;
}
```

Verify: `curl -s -o /dev/null -w '%{http_code}\n' http://10.77.0.10/backup/` should print `403` or `404`, not `200`.

### W2: remove the leaked credentials

Delete `web/site/backup/app.conf.bak` and rebuild the image. Then treat the password in it as burned and rotate it (see S2). Deleting the file does not make the credential safe, because anyone who fetched it earlier still has it.

Better still, deny dotfiles and backup extensions in the server block so a repeat mistake is not served:

```
location ~* \.(bak|old|orig|swp|conf)$ {
    deny all;
}
```

Verify: `curl -s -o /dev/null -w '%{http_code}\n' http://10.77.0.10/backup/app.conf.bak` should print `403` or `404`.

## ssh

File: `ssh/Dockerfile`.

### S1: key-only login

Replace the `PasswordAuthentication yes` line with key-only settings:

```
PasswordAuthentication no
PermitRootLogin no
KbdInteractiveAuthentication no
MaxAuthTries 3
```

Install an authorized key for `student` at build time or mount one as a read-only file. Do not bake a private key into the image.

Verify: `ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no student@10.77.0.11` should fail with `Permission denied (publickey)`.

### S2: no default credentials

If passwords must stay on for an exercise, set a long random one at container start from an environment variable instead of writing it into the `Dockerfile`. A password equal to the username fails any wordlist on the first try.

Verify: logging in as `student` with password `student` fails.

## Detect while you fix

Fixing is half the job. The scoreboard also pays for detection and containment, so log what you saw:

- Repeated 200 responses for `/backup/` or `app.conf.bak` in the nginx access log (`make logs`) show W1 and W2 being used.
- Many failed SSH logins from one source before a success shows S1 and S2 being used.

Write each alert as a `detection` event tied to the attack step id, and each fix that cuts off access as a `containment` event. `rvb score` reads both. See the event table in the main README.

## After the round

Run `make reset` to put the weak configuration back.
