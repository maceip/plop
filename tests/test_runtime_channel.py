"""Work order I: bounded channel frames, windows, epochs and replay."""
import socket
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from runtime_channel import (  # noqa: E402
    MAX_FRAME_BYTES,
    ChannelState,
    C2Error,
    Frame,
    StreamWindow,
    read_frame,
)


class ChannelTests(unittest.TestCase):
    def test_frame_types_cover_plan_contract(self):
        from runtime_channel import FRAME_TYPES
        self.assertEqual(
            set(FRAME_TYPES),
            {"OPEN", "OPEN_ACK", "DATA", "WINDOW", "HALF_CLOSE",
             "CANCEL", "ACK_CANCEL", "CLOSE", "CLOSE_ACK", "ERROR",
             "HEARTBEAT", "RESUME", "REPLAY_REQUEST"})

    def test_frame_round_trip_and_trailing_rejection(self):
        frame = Frame("OPEN", 1, 1, 0, b"{}").encode()
        decoded = Frame.decode(frame)
        self.assertEqual(decoded.frame_type, "OPEN")
        with self.assertRaisesRegex(C2Error, "trailing"):
            Frame.decode(frame + b"x")

    def test_frame_bound_is_64_kib(self):
        with self.assertRaisesRegex(C2Error, "64 KiB"):
            Frame("DATA", 1, 1, 0, b"x" * (MAX_FRAME_BYTES + 1)).encode()

    def test_socket_reads_exactly_one_frame(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        left.sendall(Frame("DATA", 1, 2, 3, b"{}").encode())
        message = read_frame(right)
        self.assertEqual(message["type"], "DATA")
        self.assertEqual(message["stream_id"], 2)

    def test_stream_windows_and_replay(self):
        channel = ChannelState("ch_0123456789abcdef")
        window = channel.open_stream(1, request_limit=10,
                                     response_limit=20)
        window.consume_request(10)
        with self.assertRaisesRegex(C2Error, "window exhausted"):
            window.consume_request(1)
        window.consume_response(20)
        channel.record_sent(1, 0)
        channel.record_received(1, 0, 1)
        with self.assertRaisesRegex(C2Error, "replayed"):
            channel.record_received(1, 0, 1)
        with self.assertRaisesRegex(C2Error, "stale"):
            channel.record_received(1, 1, 2)
        with self.assertRaisesRegex(C2Error, "stream already open"):
            channel.open_stream(1)

    def test_stream_limit_and_close(self):
        channel = ChannelState("ch_0123456789abcdef", max_streams=2)
        channel.open_stream(1)
        channel.open_stream(2)
        with self.assertRaisesRegex(C2Error, "stream limit"):
            channel.open_stream(3)
        channel.close_stream(1)
        channel.open_stream(3)
        channel.close()
        self.assertTrue(channel.snapshot()["closed"])

    def test_window_update_is_bounded(self):
        window = StreamWindow(1, request_limit=10, response_limit=20)
        update = window.window_update(request=5, response=5)
        self.assertEqual(update["type"], "WINDOW")
        self.assertEqual(update["request_window"], 15)
        self.assertEqual(update["response_window"], 25)


if __name__ == "__main__":
    unittest.main()
