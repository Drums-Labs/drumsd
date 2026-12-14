import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import host_config  # noqa: E402

# a host with an image layer and tuned restores, installed by an older release
OLD = {"lower": "/mnt/osworld-l1", "image_sha256": "6bf6", "max_concurrent_restores": 36, "listen": "127.0.0.1:7070",
       "py_src": "/opt/drums/src/drums-lab/benchmark", "host_usd_per_hour": 4.49808,
       "osw": {"helper": "/old/drums_osw.py"}}
NEW = {"lower": "/mnt/osworld", "image_sha256": "6bf6", "max_concurrent_restores": 24, "listen": "127.0.0.1:7070",
       "py_src": "/opt/drums/src/drumsd/python", "host_usd_per_hour": 0,
       "osw": {"helper": "/opt/drums/osw/drums_osw.py"}, "verifiers": {"store_dir": "/var/lib/drums/verifiers"}}


class Merge(unittest.TestCase):
    def test_keeps_host_settings_and_takes_release_paths(self):
        out, notes = host_config.merge("drumsd", OLD, NEW)
        self.assertEqual(out["lower"], "/mnt/osworld-l1")
        self.assertEqual(out["max_concurrent_restores"], 36)
        self.assertEqual(out["host_usd_per_hour"], 4.49808)
        self.assertEqual(out["py_src"], "/opt/drums/src/drumsd/python")
        self.assertEqual(out["osw"], {"helper": "/opt/drums/osw/drums_osw.py"})
        self.assertEqual(out["verifiers"], {"store_dir": "/var/lib/drums/verifiers"})
        self.assertTrue(any(n.startswith("lower: kept") for n in notes))
        self.assertTrue(any(n.startswith("verifiers: added") for n in notes))

    def test_a_key_this_release_no_longer_writes_is_kept(self):
        out, _ = host_config.merge("rootfs", {"lower": "/mnt/osworld-l1", "custom": 1}, {"lower": "/mnt/osworld"})
        self.assertEqual(out, {"lower": "/mnt/osworld-l1", "custom": 1})

    def test_rootfs_flags_follow_the_install(self):
        out, _ = host_config.merge("rootfs", {"harden": True, "lower": "/mnt/osworld-l1"}, {"harden": False, "lower": "/mnt/osworld"})
        self.assertEqual(out, {"harden": False, "lower": "/mnt/osworld-l1"})

    def test_cli_writes_and_refuses_a_broken_file(self):
        with tempfile.TemporaryDirectory() as d:
            ex, gen, out = (os.path.join(d, n) for n in ("ex.json", "gen.json", "out.json"))
            json.dump(OLD, open(ex, "w"))
            json.dump(NEW, open(gen, "w"))
            self.assertEqual(host_config.main(["x", "drumsd", ex, gen, out]), 0)
            self.assertEqual(json.load(open(out))["lower"], "/mnt/osworld-l1")
            open(ex, "w").write("[1]")
            self.assertEqual(host_config.main(["x", "drumsd", ex, gen, out]), 1)
            self.assertEqual(host_config.main(["x", "nope", ex, gen, out]), 2)


if __name__ == "__main__":
    unittest.main()
