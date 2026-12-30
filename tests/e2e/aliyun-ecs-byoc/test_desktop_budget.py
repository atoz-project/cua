"""Verify the time budget shared by a remote Windows form and its caller."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_probe as probe  # noqa: E402
from desktop_probe_fixtures import FakeCli, FakeClock  # noqa: E402


class FormLifetimeTests(unittest.TestCase):
    def run_probe(self, cli, seconds):
        with tempfile.TemporaryDirectory() as tmp:
            return probe.probe(
                "/usr/local/bin/cua",
                "win-trial-01",
                100.0,
                cua_home=Path(tmp),
                runner=cli.run,
                spawner=cli.spawn,
                screenshot_validator=cli.validate_shot,
                clock=cli.clock,
                sleep=cli.clock.sleep,
                t3_timeout=seconds,
            )

    def test_guest_timer_covers_readiness_and_input_without_resetting_the_stage(self):
        for seconds, lifetime in ((90, 50_000), (45, 44_500)):
            with self.subTest(seconds=seconds), patch.object(
                probe, "build_textbox_form_script", wraps=probe.build_textbox_form_script
            ) as script:
                self.assertTrue(self.run_probe(FakeCli(FakeClock()), seconds).ok)
                self.assertEqual(script.call_args.kwargs["timeout_ms"], lifetime)

    def test_partial_input_can_wait_for_the_guest_timer_and_returns_empty(self):
        cli = FakeCli(FakeClock(), readback_override="")
        with patch.object(probe, "_read_t3_result", wraps=probe._read_t3_result) as read:
            result = self.run_probe(cli, 90)
        self.assertGreaterEqual(read.call_args_list[0].args[-1], 50)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, "readback_empty")

    def test_hung_remote_form_does_not_start_a_second_topmost_window(self):
        cli = FakeCli(FakeClock(), form_wait_timeout=True)
        result = self.run_probe(cli, 90)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, "readback_timeout")
        self.assertEqual(len(cli.procs), 1)
