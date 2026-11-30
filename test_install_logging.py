"""Tests for streamed first-boot subprocess output."""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import unittest

import install_logging


class LiveSubprocessLoggingTests(unittest.TestCase):
    def test_captured_output_is_streamed_and_still_returned_to_callers(self):
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with install_logging.live_subprocess_logging():
                result = subprocess.run(
                    [sys.executable, "-c",
                     "import sys; print('visible stdout'); print('visible stderr', file=sys.stderr)"],
                    capture_output=True, text=True, check=True)

        self.assertIn("visible stdout", stdout.getvalue())
        self.assertIn("visible stderr", stderr.getvalue())
        self.assertEqual(result.stdout, "visible stdout\n")
        self.assertEqual(result.stderr, "visible stderr\n")

    def test_nonzero_exit_preserves_captured_error_output(self):
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with install_logging.live_subprocess_logging():
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    subprocess.run([sys.executable, "-c", "print('failure detail'); raise SystemExit(7)"],
                                   capture_output=True, text=True, check=True)

        self.assertEqual(caught.exception.returncode, 7)
        self.assertIn("failure detail", caught.exception.stdout)
        self.assertIn("failure detail", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
