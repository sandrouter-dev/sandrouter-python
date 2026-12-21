"""Guards the PyPI packaging files (pypi/, D-62). Publishing happens only from
sandrouter-dev/release (board 89310): trusted publisher owner sandrouter-dev,
repo release, workflow release.yml, environment release. No stored token."""

import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PYPI = os.path.join(HERE, "..", "pypi")


@unittest.skipIf(os.environ.get("SANDROUTER_STANDALONE") == "1", "release files live in the monorepo")
class PyPIReleaseTest(unittest.TestCase):
    def read(self, name: str) -> str:
        with open(os.path.join(PYPI, name)) as f:
            return f.read()

    def test_project_and_single_version_source(self) -> None:
        p = self.read("pyproject.toml")
        self.assertRegex(p, r'(?m)^name = "sandrouter"$')
        self.assertIn('dynamic = ["version"]', p)
        self.assertIn('path = "sandrouter/__init__.py"', p)
        self.assertNotRegex(p, r'(?m)^version\s*=')  # one source: __version__
        with open(os.path.join(HERE, "..", "sandrouter", "__init__.py")) as f:
            self.assertRegex(f.read(), r'(?m)^__version__ = "\d+\.\d+\.\d+"$')

    def test_export_ships_no_publish_workflow(self) -> None:
        # The only publish path is release.yml in sandrouter-dev/release (board 89310).
        e = self.read("export.sh")
        self.assertNotIn(".github/workflows", e)
        self.assertTrue(re.search(r'pyproject\.toml" "\$dst/pyproject\.toml"', e))


if __name__ == "__main__":
    unittest.main()
