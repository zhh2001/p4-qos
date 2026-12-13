import unittest
from unittest.mock import Mock, call, patch

from send_frames import send_batch, wait_for_midpoint


MS = 1_000_000
INTERVAL = 100 * MS


class MeterTimingTest(unittest.TestCase):
    @patch("send_frames.time")
    def test_midpoint_relative_to_switch_start(self, clock):
        for phase, delay in ((0, 50), (49, 1), (50, 0), (51, 99), (99, 51)):
            with self.subTest(phase=phase):
                clock.reset_mock()
                origin = 17 * MS
                now = origin + 7 * INTERVAL + phase * MS
                target = now + delay * MS
                clock.monotonic_ns.side_effect = [now, target]
                self.assertEqual(wait_for_midpoint(origin, INTERVAL), (target, 0))
                if delay:
                    clock.sleep.assert_called_once_with(delay / 1000)
                else:
                    clock.sleep.assert_not_called()

    @patch("send_frames.time")
    def test_late_wakeup_defers_before_first_frame(self, clock):
        clock.monotonic_ns.side_effect = [n * MS for n in (0, 80, 81, 151, 152)]
        sender = Mock()
        sender.send.return_value = 1
        timing = send_batch(sender, [b"a", b"b"], (0, INTERVAL))
        self.assertEqual(clock.sleep.call_args_list, [call(0.05), call(0.069)])
        self.assertEqual(sender.send.call_args_list, [call(b"a"), call(b"b")])
        self.assertIn("1.000 ms after estimated midpoint", timing)

    @patch("send_frames.time")
    def test_repeated_misses_fail_without_sending(self, clock):
        clock.monotonic_ns.side_effect = [n * MS for n in (0, 80, 81, 180, 181, 280)]
        sender = Mock()
        with self.assertRaisesRegex(TimeoutError, "missed three meter windows"):
            send_batch(sender, [b"a", b"b"], (0, INTERVAL))
        sender.send.assert_not_called()

    @patch("send_frames.time")
    def test_single_probe_sends_immediately(self, clock):
        sender = Mock()
        sender.send.return_value = 1
        self.assertIsNone(send_batch(sender, [b"a"], (0, INTERVAL)))
        clock.sleep.assert_not_called()
        sender.send.assert_called_once_with(b"a")

    @patch("send_frames.time")
    def test_slow_burst_is_reported_without_retransmission(self, clock):
        clock.monotonic_ns.side_effect = [0, 50 * MS, 120 * MS]
        sender = Mock()
        sender.send.return_value = 1
        timing = send_batch(sender, [b"a", b"b"], (0, INTERVAL))
        self.assertIn("sent 2 frames in 70.000 ms", timing)
        self.assertEqual(sender.send.call_args_list, [call(b"a"), call(b"b")])


if __name__ == "__main__":
    unittest.main()
