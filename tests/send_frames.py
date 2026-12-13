"""Send one batch of raw frames inside a P4Net host namespace."""

import argparse
import socket
import time


def wait_for_midpoint(origin_ns, interval_ns):
    """Aim for the middle of an estimated BMv2 token interval."""
    for _ in range(3):
        now = time.monotonic_ns()
        delay = (origin_ns + interval_ns // 2 - now) % interval_ns
        target = now + delay
        if delay:
            time.sleep(delay / 1_000_000_000)
        started = time.monotonic_ns()
        # If scheduling consumed most of the margin, wait for the next
        # midpoint before sending anything. Never retry a transmitted burst.
        if started - target <= interval_ns // 4:
            return started, started - target
    raise TimeoutError(
        f"missed three meter windows, last wake-up {(started - target) / 1e6:.3f} ms late"
    )


def send_batch(sender, frames, meter_window=None):
    timed = meter_window is not None and len(frames) > 1
    if timed:
        started, lateness = wait_for_midpoint(*meter_window)
    for frame in frames:
        written = sender.send(frame)
        if written != len(frame):
            raise OSError(f"sent {written} of {len(frame)} bytes")
    if timed:
        duration = time.monotonic_ns() - started
        return (
            f"started {lateness / 1e6:.3f} ms after estimated midpoint, "
            f"sent {len(frames)} frames in {duration / 1e6:.3f} ms"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--meter-window", nargs=2, type=int, metavar=("ORIGIN_NS", "INTERVAL_NS")
    )
    parser.add_argument("interface")
    parser.add_argument("frames", nargs="+", type=bytes.fromhex)
    args = parser.parse_args()
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        sender.bind((args.interface, 0))
        timing = send_batch(sender, args.frames, args.meter_window)
    if timing:
        print(timing)


if __name__ == "__main__":
    main()
