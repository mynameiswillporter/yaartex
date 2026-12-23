import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class RootlessNetnsContainment(unittest.TestCase):
    """Real nft redirect, proxy worker and audit writer in a rootless network namespace (no Docker)."""

    def test_the_scoped_target_is_reachable_only_through_the_proxy(self):
        probe = subprocess.run(["unshare", "--user", "--map-users=auto", "--map-groups=auto", "--setuid", "0", "--setgid", "0",
                                "--net", "--", "true"], capture_output=True)
        if probe.returncode != 0:
            self.skipTest("unprivileged user+network namespaces with a subuid range are not available")
        out = subprocess.run([sys.executable, str(ROOT / "smoke/netns_redirect.py")], capture_output=True, text=True, timeout=240)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertNotIn("FAIL", out.stdout)
        self.assertGreaterEqual(out.stdout.count("PASS"), 14)


if __name__ == "__main__":
    unittest.main()
