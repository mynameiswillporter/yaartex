"""`scope explain` and the live proxy must reach the same decision, because they call the same plan."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scope.explain import explain  # noqa: E402
from tests import test_proxy as tp  # noqa: E402

ROWS = [
    ("GET", "/api/users/9"),
    ("DELETE", "/api/users/9"),
    ("GET", "/admin"),
    ("GET", "/admin/"),
    ("GET", "/ADMIN/x"),
    ("GET", "/%2e%2e/admin/x"),
    ("GET", "/%252e%252e/admin/x"),
    ("GET", "/a/../admin/x"),
    ("GET", "/x\\..\\admin"),
    ("GET", "/admin;a=b/x"),
    ("GET", "//admin//x"),
    ("GET", "/admin?x=1"),
    ("GET", "/%c0%ae%c0%ae/admin"),
    ("GET", "/a%00b"),
    ("GET", "/administrator"),
    ("GET", "/ok?next=/admin/x"),
    ("PUT", "/ok;x/../ok"),
]


class Parity(tp.ProxyCase):
    async def test_explain_equals_the_live_decision_for_every_row(self):
        for method, target in ROWS:
            with self.subTest((method, target)):
                self.client.drafts.clear()
                await self.send(tp.get(target, method=method, host=f"app.acme.test:{self.up.port}"))
                live = self.client.drafts
                url = f"http://app.acme.test:{self.up.port}{target}"
                explained = explain(self.plan, method, url)
                self.assertEqual(live, [explained.fields()])


if __name__ == "__main__":
    unittest.main()
