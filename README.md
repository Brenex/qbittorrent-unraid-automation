# qBittorrent and Unraid maintenance

Run the Python scripts on the **Unraid host**, where they can see the mounted pools and invoke the installed Mover. qBittorrent can stay in its existing Docker container. The scripts communicate with its WebUI over HTTP(S).

## Install

Extract this package into a new directory. Keep all its Python files together. Use Python 3.10 or later on Linux.

```bash
cd /mnt/user/scripts/qbittorrent-unraid-automation
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
(umask 077 && cp -n .env.example .env)
chmod 600 .env
```

Set `QB_HOST`, `QB_USER`, and `QB_PASSWORD` in `.env`. The scripts load the file relative to their own location. Environment variables already set by a scheduled job take precedence. Use the full interpreter and script paths in Unraid User Scripts so the working directory does not matter. If you reuse the previous installation directory, review old log and report files for credentials, and remove the old credential-bearing `remove.py` from the deployment. Rotate the previously embedded password and tracker passkey if they were live.

## Audit and prune

```bash
.venv/bin/python qbittorrent-unraid-automation.py audit
.venv/bin/python qbittorrent-unraid-automation.py prune
.venv/bin/python qbittorrent-unraid-automation.py prune --apply
```

- `audit` is the default. It reports tracker issues and lists matching torrents without deleting anything. `prune` without `--apply` previews the matched candidates. Both may send notifications if configured.
- Before pruning, set `TRACKER_REJECTIONS_JSON` in `.env` using the actual lowercase tracker hostname (or `"*"` for all trackers) and torrent-level rejection messages. Matching ignores case and outer whitespace, and supports `*`/`?` wildcards (for example, `"unregistered torrent:*"` for trackers that append trump reasons or URLs). Confirm that each configured phrase means **the torrent hash is unregistered** on that tracker. Account, passkey, timeout, and generic server errors are unsuitable. The example is intentionally inactive.
- Every real tracker must explicitly reject the torrent. A healthy, unknown, unreachable, updating, or unconfigured tracker blocks removal. For qBittorrent 5.x trackers that expose multiple endpoints (such as IPv4 and IPv6), any working or updating endpoint blocks removal, while an uncontacted secondary endpoint does not prevent a rejection on the active endpoint.
- `prune --apply` rechecks each matched candidate immediately before removing its torrent entry in a single run. Add `--delete-files` only when you also want qBittorrent to delete the download payload. If another torrent or application references the exact same pathname, that reference may lose access to the file. Payload deletion is delegated to qBittorrent.
- Note that `mover` mode does not run pruning—invoke `prune --apply` (and optionally `--delete-files`) as its own command or scheduled job if you want unregistered torrents removed alongside Mover.
- A failed or ambiguous deletion exits with an error.

## Mover

Preview first. The example assumes Docker maps host `/mnt/user/data` to container `/data`, and the relevant pool is mounted at `/mnt/cache`.

```bash
.venv/bin/python qbittorrent-unraid-automation.py mover --dry-run \
  --cache-mount /mnt/cache --qb-path-map /data=/mnt/user/data

.venv/bin/python qbittorrent-unraid-automation.py mover \
  --cache-mount /mnt/cache --qb-path-map /data=/mnt/user/data
```

- Substitute your actual Docker bind mount. Repeat `--qb-path-map` for additional mappings. If qBittorrent already reports `/mnt/user/…` paths, omit that mapping. Repeat `--cache-mount` for every mounted pool Mover may access for qBittorrent shares. If qBittorrent uses a different location for incomplete downloads, map that path too.
- The script looks up each running torrent's files, checks for corresponding files on the configured pools, and stops matching torrents. It verifies the stopped state before launching Mover, then verifies that Mover is idle before restoring the torrents it stopped. Already-stopped torrents are left alone. `--status-filter` is applied locally and defaults to `all`. A matching cache torrent outside a narrower filter blocks the run. `--ignore-cache-folders` affects the torrent scan only. Mover follows the share settings in Unraid.
- The default uses `/usr/local/sbin/mover status` and `/usr/local/sbin/mover start`. Run the dry run to verify the installed Mover's status interface. If your release or plugin reports status differently, supply `--mover-status-command /absolute/path/to/helper`. The executable must return **0** for idle, **1** for active, and **2 or higher** if it cannot tell. It must cover the actual move, including any background workers. If needed, set `--mover-command` to a compatible executable that accepts `start`. The script exits before launching if the preflight status is unrecognized.
- Schedule this as the sole Mover launcher for the relevant pools, and avoid simultaneous manual changes to torrent state. The lock coordinates these scripts when they share the same `--state-dir`. It cannot lock Unraid's own scheduler, the qBittorrent UI, or another deployment with a different state directory. Other applications can still hold files open. Mover completion indicates that the command finished and the mover is idle. Check Unraid's system log to determine which files moved.
- If the job is interrupted or cannot verify completion, check Unraid and run recovery. It uses the same status command and state directory as the original run.

```bash
.venv/bin/python qbittorrent-unraid-automation.py mover --recover
```

The recovery record survives a killed process. Keep the state directory on persistent storage. If a timeout or external interruption left the Mover status unclear, verify the actual Mover has stopped before running recovery.

## Scheduling and notifications

- Run audit/prune and Mover as separate jobs (or invoke `prune --apply` before `mover` in the same User Script). Use separate Healthchecks ping URLs via each job's environment or `--healthchecks-url` when running separate schedules. An unsuccessful operation exits nonzero and sends `/fail` when configured. A duplicate invocation exits nonzero without replacing the running job's health signal. A notification delivery failure is logged separately.
- Logs are retained for seven days under `logs/`. Tracker failure reports contain torrent names, tracker hostnames, status codes, and redacted tracker error messages. The sanitized run log is attached to the final Discord notification by default (truncated to 8 MiB if oversized, falling back to a plain embed if attachment upload fails). Set `DISCORD_ATTACH_LOG=false` or pass `--no-attach-log` to disable attachments. The attachment still includes torrent names.
- Set `DISCORD_WEBHOOK_URL` for optional start and result messages (including safe operational error messages on failure). Running `mover --recover` when no pending recovery record exists exits quietly without sending Discord notifications, and active recovery runs use distinct recovery titles. Tracker scan warnings also generate at most one Unraid notification per run.

## Tests

Run the unit test suite from the repository root:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

## References

- [qBittorrent WebUI API](https://github.com/qbittorrent/qBittorrent/wiki/WebUI-API-(qBittorrent-5.0))
- [qBittorrent Web API changelog](https://github.com/qbittorrent/qBittorrent/blob/master/WebAPI_Changelog.md)
- [Unraid cache pools and Mover](https://docs.unraid.net/unraid-os/using-unraid-to/manage-storage/cache-pools/)
