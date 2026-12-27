"""Unit tests for qBittorrent Unraid automation modules."""

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import qbt_common
import qbt_mover
import qbt_prune


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("qbt_cli", ROOT / "qbittorrent-unraid-automation.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CLI = _load_cli_module()


class TestCommon(unittest.TestCase):
    def test_empty_env_vars_use_defaults(self):
        env = {"QB_HOST": "", "QB_USER": "", "QB_PASSWORD": "", "QBT_STATE_DIR": ""}
        with patch.dict(os.environ, env, clear=False), \
             patch.object(qbt_common, "load_dotenv"), \
             patch.object(sys, "argv", ["prog"]):
            args = qbt_common.setup_parser("test").parse_args()
        self.assertEqual(args.host, "http://localhost:8080")
        self.assertEqual(args.user, "admin")
        self.assertIsNone(args.password)
        self.assertEqual(args.state_dir, qbt_common.BASE / "state")

    def test_setup_logs_replaces_handlers_and_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(qbt_common, "BASE", Path(tmp)):
                log1 = qbt_common.setup_logs("audit", ("supersecret",))
                count1 = len(qbt_common.LOG.handlers)
                log2 = qbt_common.setup_logs("audit", ("supersecret",))
                self.assertEqual(len(qbt_common.LOG.handlers), count1)
                qbt_common.LOG.info("token=supersecret url=https://example.com/secret")
                for h in list(qbt_common.LOG.handlers):
                    h.flush()
                    qbt_common.LOG.removeHandler(h)
                    h.close()
                text = log2.read_text(encoding="utf-8")
                self.assertNotIn("supersecret", text)
                self.assertNotIn("https://example.com/secret", text)
                self.assertIn("[redacted]", text)
                self.assertIn("[redacted URL]", text)
                self.assertTrue(log1.exists())


class TestPrune(unittest.TestCase):
    def test_empty_rejection_rules_env_returns_empty_dict(self):
        with patch.dict(os.environ, {"TRACKER_REJECTIONS_JSON": ""}, clear=False):
            self.assertEqual(qbt_prune.rejection_rules(), {})

    def test_classify_requires_all_real_trackers_to_reject(self):
        rules = {"tracker.example.com": {"unregistered torrent"}}
        trackers = [
            {"url": "** [DHT] **", "status": 0, "msg": ""},
            {"url": "https://tracker.example.com/announce", "status": 4, "msg": "Unregistered Torrent"},
        ]
        fp, failures = qbt_prune.classify(trackers, rules)
        self.assertIsNotNone(fp)
        self.assertEqual(failures, {("tracker.example.com", 4, "Unregistered Torrent")})

        # Second healthy tracker must block eligibility
        trackers.append({"url": "https://other.example.com/announce", "status": 2, "msg": ""})
        fp2, _ = qbt_prune.classify(trackers, rules)
        self.assertIsNone(fp2)

    def test_wildcard_message_and_host_rules(self):
        with patch.dict(os.environ, {
            "TRACKER_REJECTIONS_JSON": json.dumps({
                "please.passthepopcorn.me": ["unregistered torrent:*"],
                "*": ["unregistered torrent"],
            })
        }, clear=False):
            rules = qbt_prune.rejection_rules()

        ptp = [{"url": "https://please.passthepopcorn.me/abc/announce", "status": 4,
                "msg": "Unregistered torrent: Trump: Superior Source - https://passthepopcorn.me/torrents.php?id=1"}]
        fp_ptp, _ = qbt_prune.classify(ptp, rules)
        self.assertIsNotNone(fp_ptp)

        btn = [{"url": "http://landof.tv/abc/announce", "status": 4, "msg": "Unregistered torrent"}]
        fp_btn, _ = qbt_prune.classify(btn, rules)
        self.assertIsNotNone(fp_btn)

        # Bare wildcard pattern must be rejected
        with patch.dict(os.environ, {"TRACKER_REJECTIONS_JSON": '{"*": ["*"]}'}, clear=False):
            with self.assertRaises(qbt_common.OperationError):
                qbt_prune.rejection_rules()

    def test_classify_handles_multi_endpoint_responses(self):
        rules = {"*": {"unregistered torrent", "unregistered torrent:*"}}
        # IPv4 rejected, IPv6 unreachable/not contacted -> eligible
        trackers = [{
            "url": "https://please.passthepopcorn.me/abc/announce",
            "status": 4,
            "msg": "Unregistered torrent: Trump: Superior Source",
            "updating": False,
            "endpoints": [
                {"status": 4, "updating": False, "msg": "Unregistered torrent: Trump: Superior Source"},
                {"status": 1, "updating": False, "msg": ""},
            ],
        }]
        fp, _ = qbt_prune.classify(trackers, rules)
        self.assertIsNotNone(fp)

        # If any endpoint is Working (status 2), block removal
        trackers[0]["endpoints"][1] = {"status": 2, "updating": False, "msg": ""}
        fp_working, _ = qbt_prune.classify(trackers, rules)
        self.assertIsNone(fp_working)

    def test_scan_removes_immediately_on_single_run_with_apply(self):
        h1 = "c" * 40

        class DummyAPI:
            def __init__(self):
                self.deleted = []
                self.present = {h1: {"name": "Deleted Movie"}}

            def torrents(self, hashes=()):
                if hashes:
                    return {k: v for k, v in self.present.items() if k in hashes}
                return dict(self.present)

            def trackers(self, _key):
                return [{
                    "url": "http://landof.tv/abc/announce",
                    "status": 4,
                    "msg": "Unregistered torrent",
                    "updating": False,
                }]

            def mutate(self, method, **data):
                self.deleted.append((method, data))
                self.present.pop(data["hashes"], None)

        api = DummyAPI()
        args = type("Args", (), {"apply": True, "delete_files": True})()
        with patch.dict(os.environ, {
            "TRACKER_REJECTIONS_JSON": '{"*":["unregistered torrent","unregistered torrent:*"]}'
        }, clear=False), patch.object(qbt_prune, "notify_tracker_issues"), \
             self.assertLogs("qbt-unraid", level="WARNING") as captured:
            summary = qbt_prune.scan(api, args)
        self.assertEqual(summary, "1 torrent(s) with tracker issues, 1 matched, 1 removed.")
        self.assertEqual(api.deleted, [("delete", {"hashes": h1, "deleteFiles": "true"})])
        self.assertIn("tracker landof.tv status 4: Unregistered torrent", "\n".join(captured.output))


class TestMover(unittest.TestCase):
    def test_relative_share_maps_container_path(self):
        rel = qbt_mover.relative_share(
            "/data/media/movie.mkv",
            Path("/mnt/user"),
            [(Path("/data"), Path("/mnt/user/data"))],
            (Path("/mnt/cache"),),
        )
        self.assertEqual(rel, Path("data/media/movie.mkv"))

    def test_recover_logs_name_and_handles_missing_torrent(self):
        h1 = "a" * 40
        h2 = "b" * 40
        journal = {"client": "http://localhost:8080", "torrents": {h1: False, h2: False}}

        class DummyAPI:
            def __init__(self):
                self.started = []
                self.state = "stoppedUP"

            def torrents(self, hashes=()):
                if h1 in hashes and len(hashes) == 1:
                    return {h1: {"name": "Ubuntu ISO", "state": self.state}}
                return {h1: {"name": "Ubuntu ISO", "state": self.state}}

            def start(self, key, force):
                self.started.append((key, force))
                self.state = "uploading"

        args = type("Args", (), {"state_timeout": 5})()
        api = DummyAPI()
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "mover-recovery.json"
            jpath.write_text(json.dumps(journal), encoding="utf-8")
            with patch.object(qbt_mover, "mover_busy", return_value=False), \
                 self.assertLogs("qbt-unraid", level="INFO") as captured:
                qbt_mover.recover(api, args, jpath, journal)
            self.assertEqual(api.started, [(h1, False)])
            self.assertFalse(jpath.exists())
            joined = "\n".join(captured.output)
            self.assertIn(f"Restored Ubuntu ISO [{h1}].", joined)
            self.assertIn(f"Torrent [{h2}] is no longer present", joined)


class TestCLI(unittest.TestCase):
    def test_attach_log_defaults_and_overrides(self):
        with patch.object(qbt_common, "load_dotenv"), \
             patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DISCORD_ATTACH_LOG", None)
            with patch.object(sys, "argv", ["prog", "audit"]):
                self.assertTrue(CLI.parse_args().attach_log)
            with patch.object(sys, "argv", ["prog", "audit", "--no-attach-log"]):
                self.assertFalse(CLI.parse_args().attach_log)
        with patch.object(qbt_common, "load_dotenv"), \
             patch.dict(os.environ, {"DISCORD_ATTACH_LOG": "false"}, clear=False):
            with patch.object(sys, "argv", ["prog", "audit"]):
                self.assertFalse(CLI.parse_args().attach_log)
            with patch.object(sys, "argv", ["prog", "audit", "--attach-log"]):
                self.assertTrue(CLI.parse_args().attach_log)

    def test_noop_recover_skips_discord(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            log_file = Path(tmp) / "run.log"
            log_file.write_text("line\n", encoding="utf-8")
            calls = []
            with patch.object(qbt_common, "load_dotenv"), \
                 patch.object(sys, "argv", [
                     "prog", "mover", "--recover", "--state-dir", str(state_dir),
                     "--discord-webhook-url", "https://discord.example/hook",
                     "--healthchecks-url", "https://hc.example/123",
                 ]), \
                 patch.object(CLI, "setup_logs", return_value=log_file), \
                 patch.object(CLI, "notify_http", side_effect=lambda *a, **kw: calls.append(a[2]) or True):
                rc = CLI.main()
            self.assertEqual(rc, 0)
            self.assertEqual(calls, ["Healthchecks result"])

    def test_operation_error_reported_in_discord_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            log_file = Path(tmp) / "run.log"
            log_file.write_text("err\n", encoding="utf-8")
            discord_payloads = []

            def fake_notify(method, url, label, **kwargs):
                if label == "Discord":
                    if "data" in kwargs:
                        discord_payloads.append(json.loads(kwargs["data"]["payload_json"]))
                    else:
                        discord_payloads.append(kwargs["json"])
                return True

            class FailingAPI:
                def __init__(self, _args):
                    pass
                def __enter__(self):
                    raise qbt_common.OperationError("qBittorrent login was rejected.")
                def __exit__(self, *_):
                    pass

            with patch.object(qbt_common, "load_dotenv"), \
                 patch.object(sys, "argv", [
                     "prog", "audit", "--state-dir", str(state_dir),
                     "--discord-webhook-url", "https://discord.example/hook",
                 ]), \
                 patch.object(CLI, "setup_logs", return_value=log_file), \
                 patch.object(CLI, "WebAPI", FailingAPI), \
                 patch.object(CLI, "notify_http", side_effect=fake_notify):
                rc = CLI.main()
            self.assertEqual(rc, 1)
            self.assertEqual(len(discord_payloads), 2)
            self.assertIn("qBittorrent login was rejected.", discord_payloads[1]["embeds"][0]["description"])

    def test_discord_log_truncation_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            big_log = Path(tmp) / "big.log"
            big_log.write_bytes(b"X" * (CLI.MAX_DISCORD_LOG_BYTES + 500) + b"END")
            data = CLI._read_log_for_discord(big_log)
            self.assertEqual(len(data), CLI.MAX_DISCORD_LOG_BYTES)
            self.assertTrue(data.startswith(b"[Log truncated"))
            self.assertTrue(data.endswith(b"END"))

            small_log = Path(tmp) / "small.log"
            small_log.write_text("ok\n", encoding="utf-8")
            args = type("A", (), {"discord_webhook_url": "https://discord.example/hook", "attach_log": True})()
            calls = []
            results = [False, True]
            with patch.object(CLI, "notify_http", side_effect=lambda *a, **kw: calls.append(kw) or results.pop(0)):
                CLI.discord(args, "Done", "Body", 0x00AA55, small_log)
            self.assertEqual(len(calls), 2)
            self.assertIn("files", calls[0])
            self.assertIn("json", calls[1])


if __name__ == "__main__":
    unittest.main()
