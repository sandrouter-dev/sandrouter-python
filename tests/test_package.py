"""Package-level behaviour: star imports and the lazy async client."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

PKG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sandrouter")


def _run(pkg_dir: str, code: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r)\n%s" % (pkg_dir, code)],
                          capture_output=True, text=True, timeout=60)


class PackageTest(unittest.TestCase):
    def test_star_import_and_lazy_async(self):
        r = _run(os.path.dirname(PKG), "import sys, sandrouter\n"
                 "assert 'asyncio' not in sys.modules, 'import sandrouter pulled in asyncio'\n"
                 "from sandrouter import *\n"
                 "print(AsyncClient.__name__, Client.__name__)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["AsyncClient", "Client"])

    def test_star_import_without_aio(self):
        # An older served wheel has no aio.py: star imports must still work.
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(PKG, os.path.join(d, "sandrouter"), ignore=shutil.ignore_patterns("aio.py", "__pycache__"))
            r = _run(d, "from sandrouter import *\nprint(Client.__name__, 'AsyncClient' in dir())")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.split(), ["Client", "False"])


if __name__ == "__main__":
    unittest.main()
