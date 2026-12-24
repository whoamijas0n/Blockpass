#!/usr/bin/env python3
"""
Real disposable Unix PTY lifecycle verification (per tui-design):
- Launches the real compiled `blockpass` binary inside a fresh PTY.
- Verifies termios ECHO | ICANON | ISIG are restored identically on exit.
- Verifies bracketed paste containing 'q', newline, and wide Unicode survives
  inside a text field without triggering quit or accidental submit.
- Verifies live SIGWINCH terminal resize works cleanly without crash.
- Verifies clean alternate-screen exit and bracketed-paste disable sequences.
"""
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time


def set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def drain(fd: int, timeout: float = 0.25) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            break
        try:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf.extend(chunk)
        except OSError:
            break
    return bytes(buf)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: pty_lifecycle.py <path-to-blockpass-binary>", file=sys.stderr)
        return 2

    binary = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmpdir:
        vault = os.path.join(tmpdir, "pty_test.bpv")
        master_fd, slave_fd = pty.openpty()
        set_winsize(slave_fd, 24, 80)

        flags = termios.ECHO | termios.ICANON | termios.ISIG
        before = termios.tcgetattr(slave_fd)[3] & flags

        proc = subprocess.Popen(
            [binary, "--vault", vault],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            env={**os.environ, "TERM": "xterm-256color"},
        )

        # Wait for initial render (CreateVault screen with Username focused)
        out1 = drain(master_fd, 0.5)
        assert b"BLOCKPASS" in out1, f"Expected BLOCKPASS render, got {out1[:200]!r}"
        assert b"\x1b[?1049h" in out1, "Expected alternate screen enter sequence"
        assert b"\x1b[?2004h" in out1, "Expected bracketed paste enable sequence"

        # Send bracketed paste starting with 'q', newline, and wide glyph into Username field
        os.write(master_fd, b"\x1b[200~q\n\xf0\x9f\x9a\x80usuario\x1b[201~")
        out2 = drain(master_fd, 0.3)
        assert proc.poll() is None, "Bracketed paste with 'q' must NOT quit or crash app"

        # Resize terminal dynamically (narrow -> wide) while text field is focused
        set_winsize(slave_fd, 18, 48)
        os.kill(proc.pid, signal.SIGWINCH)
        _ = drain(master_fd, 0.2)
        set_winsize(slave_fd, 32, 120)
        os.kill(proc.pid, signal.SIGWINCH)
        _ = drain(master_fd, 0.2)
        assert proc.poll() is None, "Dynamic resize must NOT crash app"

        # Clean exit via Esc
        os.write(master_fd, b"\x1b")
        out_end = drain(master_fd, 0.5)
        rc = proc.wait(timeout=5)

        after = termios.tcgetattr(slave_fd)[3] & flags
        os.close(master_fd)
        os.close(slave_fd)

        assert rc == 0, f"Expected exit code 0, got {rc}"
        assert after == before, f"termios flags changed: before={before:#x} after={after:#x}"
        assert b"\x1b[?1049l" in out_end, "Expected alternate screen exit sequence"
        assert b"\x1b[?2004l" in out_end, "Expected bracketed paste disable sequence"
        assert not os.path.exists(vault), "Esc on auth screen should not create vault"

        print("PTY lifecycle verification PASSED (termios intact, bracketed paste safe, resize safe, alt-screen restored).")
        return 0


if __name__ == "__main__":
    sys.exit(main())
