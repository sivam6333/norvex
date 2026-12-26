import contextlib
import io
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class LocalTools(unittest.TestCase):
    def test_setup_once(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "setup_env.py"
            script.write_bytes((ROOT / script.name).read_bytes())
            subprocess.run([sys.executable, str(script)], check=True, capture_output=True)
            env = script.with_name(".env")
            initial = env.read_bytes()
            self.assertTrue(initial)
            result = subprocess.run([sys.executable, str(script)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(env.read_bytes() == initial)

    def test_import_dry_run(self):
        importer = runpy.run_path(str(ROOT / "scripts/import_cicids2017.py"))
        with tempfile.TemporaryDirectory() as folder:
            for name in importer["FILES"]:
                (Path(folder) / name).write_text(
                    "Timestamp,Label\n10/07/2017 12:01,BENIGN\n10/07/2017 12:02,Example\n")
            output = io.StringIO()
            with patch.dict(importer["main"].__globals__, FOLDER=Path(folder)), patch.object(
                    sys, "argv", ["importer", "--dry-run"]), contextlib.redirect_stdout(output):
                importer["main"]()
            self.assertIn("Total records processed: 8", output.getvalue())
