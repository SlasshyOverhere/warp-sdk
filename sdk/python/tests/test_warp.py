import json
import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
from warp_sdk import Warp, WarpError, default_data_dir  # noqa: E402

FAKE = str(HERE.with_name("fake_daemon.py"))
COMMAND = [sys.executable, FAKE]


class WarpTest(unittest.TestCase):
    def launch(self, **options):
        options.setdefault("command", COMMAND)
        warp = Warp.launch(**options)
        self.addCleanup(warp.stop)
        return warp

    def test_lifecycle(self):
        warp = self.launch()
        info = warp.info
        self.assertEqual(info["protocol"], 1)
        self.assertEqual(info["version"], "fake")
        self.assertGreater(info["pid"], 0)
        self.assertRegex(warp.socks_url, r"^socks5h://127\.0\.0\.1:\d+$")
        self.assertRegex(warp.http_url, r"^http://127\.0\.0\.1:\d+$")
        env = warp.env()
        self.assertEqual(env["ALL_PROXY"], warp.socks_url)
        self.assertEqual(env["HTTPS_PROXY"], warp.http_url)
        self.assertEqual(env["http_proxy"], warp.http_url)
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,::1")

    def test_no_http(self):
        warp = self.launch(http=False, env={"FAKE_NO_HTTP": "1"})
        self.assertIsNone(warp.http_url)
        self.assertNotIn("HTTP_PROXY", warp.env())
        self.assertEqual(warp.env()["ALL_PROXY"], warp.socks_url)

    def test_stats_rotate_egress(self):
        warp = self.launch()
        stats = warp.stats()
        self.assertEqual(stats["endpoint"], "203.0.113.10:2408")
        self.assertEqual(stats["uptime"], "1s")
        self.assertEqual(stats["recent_egress"], [])
        self.assertEqual(warp.rotate(), {"old": "203.0.113.1", "next": "203.0.113.2"})
        self.assertEqual(warp.egress(), "203.0.113.1")

    def test_stop_is_idempotent(self):
        warp = self.launch()
        warp.stop()
        self.assertIsNone(warp.info)
        warp.stop()
        with self.assertRaises(WarpError):
            _ = warp.socks_url

    def test_start_twice_is_rejected(self):
        warp = self.launch()
        with self.assertRaisesRegex(WarpError, "already started"):
            warp.start()

    def test_daemon_exit_before_ready(self):
        with self.assertRaisesRegex(WarpError, "exited before it was ready"):
            Warp.launch(command=COMMAND, env={"FAKE_FAIL": "1"})

    def test_startup_timeout(self):
        with self.assertRaisesRegex(WarpError, "was not ready after 0.3s"):
            Warp.launch(command=COMMAND, startup_timeout=0.3, env={"FAKE_NEVER_READY": "1"})

    def test_missing_binary(self):
        with self.assertRaisesRegex(WarpError, "failed to start"):
            Warp.launch(command=["definitely-not-a-warpd-binary-xyz"])

    def test_attach_does_not_stop_the_owner(self):
        owner = self.launch()
        attached = Warp.attach(owner.info["control"], owner.info["token"])
        self.assertEqual(attached.stats()["pid"], owner.info["pid"])
        self.assertTrue(attached.socks_url.startswith("socks5h://"))
        attached.stop()
        self.assertIsNone(attached.info)
        self.assertIsNotNone(owner.info)
        self.assertEqual(owner.stats()["pid"], owner.info["pid"])

    def test_from_state(self):
        with tempfile.TemporaryDirectory() as directory:
            owner = self.launch(data_dir=directory)
            pathlib.Path(directory, "warpd.json").write_text(
                json.dumps({"control": owner.info["control"], "token": owner.info["token"]}),
                encoding="utf-8",
            )
            attached = Warp.from_state(directory)
            self.addCleanup(attached.detach)
            self.assertEqual(attached.stats()["socks"], owner.info["socks"])

    def test_attach_errors(self):
        with self.assertRaisesRegex(WarpError, "no daemon state"):
            Warp.from_state(tempfile.gettempdir() + "/warp-missing-state")
        with self.assertRaisesRegex(WarpError, "control status failed"):
            Warp.attach("127.0.0.1:1", "nope")

    def test_default_data_dir(self):
        self.assertEqual(default_data_dir().name, "warpsdk")
        if os.name == "nt":
            self.assertEqual(
                pathlib.Path(default_data_dir({"APPDATA": "C:/appdata"})),
                pathlib.Path("C:/appdata/warpsdk"),
            )
        else:
            self.assertEqual(
                default_data_dir({"HOME": "/home/u", "XDG_CONFIG_HOME": "/home/u/.cfg"}),
                pathlib.Path("/home/u/.cfg/warpsdk"),
            )

    def test_context_manager(self):
        with Warp(command=COMMAND) as warp:
            self.assertIsNotNone(warp.info)
        self.assertIsNone(warp.info)


if __name__ == "__main__":
    unittest.main()
