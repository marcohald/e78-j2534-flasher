"""Python client for the 32-bit SAE J2534 raw CAN + ISO-TP flashing bridge.

Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

BRIDGE_EXE = "e78flash_bridge.exe"


class TransportError(RuntimeError):
    pass


class TimeoutError_(TransportError):
    """ECU did not reply within the requested timeout."""


class E78IsoTpTransport:
    """Thin ISO-TP transport over ``e78flash_bridge.exe`` (32-bit SAE J2534)."""

    def __init__(
        self,
        bridge_dir: Path | None = None,
        tx_id: int = 0x7E0,
        rx_id: int = 0x7E8,
        baud: int = 500000,
        stmin_floor_ms: int = 0,
        dll_path: str | None = None,
    ) -> None:
        if bridge_dir is None:
            bridge_dir = Path(__file__).resolve().parents[1] / "bridge"
        exe = Path(bridge_dir) / BRIDGE_EXE
        if not exe.exists():
            raise TransportError(
                f"Bridge executable not found: {exe}. Run .\\build_bridge.ps1 first."
            )

        self.tx_id = tx_id
        self.rx_id = rx_id
        cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        args = [
            str(exe),
            f"--baud={baud}",
            f"--rxid={rx_id:X}",
            f"--stmin-floor={stmin_floor_ms}",
        ]
        if dll_path:
            args.append(f"--dll={dll_path}")

        self._proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            cwd=str(bridge_dir),
            creationflags=cflags,
        )
        line = self._readline()
        if not line.startswith("OK OPEN"):
            self.close()
            raise TransportError(f"Bridge failed to open J2534 channel: {line!r}")

    def _readline(self) -> str:
        assert self._proc.stdout is not None
        line = self._proc.stdout.readline()
        if line == "":
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise TransportError(f"Bridge process exited unexpectedly: {err.strip()}")
        return line.strip()

    def _cmd(self, text: str) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(text + "\n")
        self._proc.stdin.flush()

    def vbatt_mv(self) -> int:
        self._cmd("VBATT")
        line = self._readline()
        if not line.startswith("OK VBATT "):
            raise TransportError(f"VBATT failed: {line!r}")
        return int(line.split()[2])

    def flush(self) -> int:
        self._cmd("FLUSH")
        line = self._readline()
        if not line.startswith("OK FLUSH "):
            raise TransportError(f"FLUSH failed: {line!r}")
        return int(line.split()[2])

    def send(self, payload: bytes) -> None:
        if not payload or len(payload) > 4095:
            raise ValueError(f"Invalid ISO-TP payload size: {len(payload)}")
        self._cmd(f"SEND {self.tx_id:X} {self.rx_id:X} " + payload.hex(" ").upper())
        line = self._readline()
        if line == "OK SEND":
            return
        if line.startswith("ERR 9"):
            raise TimeoutError_(f"ISO-TP TX flow-control timeout: {line}")
        raise TransportError(f"ISO-TP TX failed: {line!r}")

    def recv(self, timeout_ms: int = 1000) -> bytes:
        self._cmd(f"RECV {self.rx_id:X} {self.tx_id:X} {int(timeout_ms)}")
        payload: bytes | None = None
        while True:
            line = self._readline()
            if line == "OK RECV":
                if payload is None:
                    raise TransportError("Bridge returned OK RECV with no RX payload")
                return payload
            if line.startswith("RX "):
                _, _cid, *hex_bytes = line.split(" ")
                payload = bytes.fromhex("".join(hex_bytes))
                continue
            if line.startswith("ERR 9"):
                raise TimeoutError_(f"ISO-TP RX timeout ({timeout_ms} ms)")
            raise TransportError(f"ISO-TP RX failed: {line!r}")

    def request(self, payload: bytes, timeout_ms: int = 1000, wait_pending: bool = True) -> bytes:
        """Send one ISO-TP request and return the final ISO-TP response.

        When ``wait_pending`` is True, automatically continues waiting across
        UDS ``7F <sid> 78`` (responsePending) messages.
        """
        self.send(payload)
        req_sid = payload[0]
        while True:
            resp = self.recv(timeout_ms=timeout_ms)
            if wait_pending and len(resp) >= 3 and resp[0] == 0x7F and resp[1] == req_sid and resp[2] == 0x78:
                continue
            return resp

    def close(self) -> None:
        try:
            if self._proc.poll() is None:
                try:
                    self._cmd("QUIT")
                    self._readline()
                except Exception:
                    pass
        finally:
            if self._proc.poll() is None:
                self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            for s in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def __enter__(self) -> "E78IsoTpTransport":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
