"""Audit tracker failures and optionally remove unregistered torrents."""

import fnmatch
import hashlib
import json
import os
import re
import subprocess
import time

from qbt_common import LOG, OperationError, tracker_host

NOTIFY = "/usr/local/emhttp/plugins/dynamix/scripts/notify"
PSEUDO_TRACKERS = {"** [DHT] **", "** [PeX] **", "** [LSD] **"}


def rejection_rules():
    try:
        rules = json.loads(os.getenv("TRACKER_REJECTIONS_JSON") or "{}")
        if not isinstance(rules, dict):
            raise ValueError
        for host, messages in rules.items():
            if ((host != "*" and not re.fullmatch(r"[a-z0-9.-]+", host))
                    or not isinstance(messages, list) or not messages
                    or any(not isinstance(m, str) or not m.strip()
                           or not m.strip().replace("*", "").replace("?", "").strip()
                           for m in messages)):
                raise ValueError
        return {host: {m.strip().casefold() for m in messages} for host, messages in rules.items()}
    except ValueError:
        raise OperationError("TRACKER_REJECTIONS_JSON must map lowercase tracker hostnames (or '*') to lists of rejection patterns.") from None


def _message_matches(message, patterns):
    return any(
        fnmatch.fnmatchcase(message, pattern) if ("*" in pattern or "?" in pattern) else message == pattern
        for pattern in patterns
    )


def classify(trackers, rules):
    """Return a fingerprint only when every real tracker explicitly rejects the torrent."""
    evidence = set()
    failures = set()
    eligible = True
    for row in trackers:
        url = row.get("url")
        if isinstance(url, str) and url in PSEUDO_TRACKERS:
            continue
        if not isinstance(url, str) or not (host := tracker_host(url)):
            raise OperationError("qBittorrent returned an invalid tracker URL.")
        status = row.get("status")
        message = row.get("msg")
        if type(status) is not int or not isinstance(message, str):
            raise OperationError("qBittorrent returned incomplete tracker status data.")
        raw_message = message.strip()
        message = raw_message.casefold()
        accepted = rules.get(host, set()) | rules.get("*", set())
        endpoints = row.get("endpoints", [])
        # Some qBittorrent versions expose the underlying announces separately.
        if not isinstance(endpoints, list) or any(not isinstance(e, dict) for e in endpoints):
            raise OperationError("qBittorrent returned invalid tracker endpoint data.")
        endpoint_messages = []
        endpoint_blocks = False
        failure_message = raw_message
        for endpoint in endpoints:
            ep_status = endpoint.get("status")
            ep_msg = endpoint.get("msg")
            if ep_status == 2 or endpoint.get("updating") is True:
                endpoint_blocks = True
                break
            if ep_status in (4, 5, 6) and isinstance(ep_msg, str) and not failure_message and ep_msg.strip():
                failure_message = ep_msg.strip()
            if ep_status in (4, 5) and isinstance(ep_msg, str):
                ep_norm = ep_msg.strip().casefold()
                if _message_matches(ep_norm, accepted):
                    endpoint_messages.append(ep_norm)
        if status in (4, 5, 6):
            failures.add((host, status, failure_message))
        top_matches = status in (4, 5) and row.get("updating") is not True and _message_matches(message, accepted)
        if endpoint_blocks or row.get("updating") is True or not (top_matches or endpoint_messages):
            eligible = False
        else:
            evidence.add((url, message if top_matches else endpoint_messages[0]))
    fingerprint = None
    if eligible and evidence:
        fingerprint = hashlib.sha256(json.dumps(sorted(evidence)).encode()).hexdigest()
    return fingerprint, failures


def notify_tracker_issues(count):
    try:
        subprocess.run([NOTIFY, "-s", "qBittorrent tracker issues",
                        "-d", f"{count} torrent(s) reported tracker errors. Review the automation log.",
                        "-i", "warning"], check=True, capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.warning("Unraid notification failed (%s).", type(exc).__name__)


def scan(api, args):
    rules = rejection_rules()
    if args.apply and not rules:
        raise OperationError("Configure TRACKER_REJECTIONS_JSON before applying pruning.")
    candidates = {}
    issues = 0
    for key, torrent in sorted(api.torrents().items(), key=lambda pair: str(pair[1].get("name", "")).casefold()):
        name = torrent.get("name", key)
        fingerprint, failures = classify(api.trackers(key), rules)
        if failures:
            issues += 1
            for host, status, msg in sorted(failures):
                if msg:
                    LOG.warning("%s [%s] tracker %s status %s: %s", name, key, host, status, msg)
                else:
                    LOG.warning("%s [%s] tracker %s status %s", name, key, host, status)
        if fingerprint:
            candidates[key] = (name, fingerprint)
            LOG.info("Matched rejection for %s [%s].", name, key)

    if issues:
        notify_tracker_issues(issues)

    removed = 0
    if args.apply:
        for key, (name, fingerprint) in candidates.items():
            latest, _ = classify(api.trackers(key), rules)
            if latest != fingerprint:
                LOG.warning("Skipping %s [%s] because its tracker evidence changed.", name, key)
                continue
            api.mutate("delete", hashes=key, deleteFiles=str(args.delete_files).lower())
            deadline = time.monotonic() + 15
            while api.torrents((key,)):
                if time.monotonic() >= deadline:
                    raise OperationError(f"Removal of {key} could not be verified.")
                time.sleep(1)
            removed += 1
            LOG.info("Removed %s [%s], payload deletion requested=%s.", name, key, args.delete_files)
    return f"{issues} torrent(s) with tracker issues, {len(candidates)} matched, {removed} removed."
