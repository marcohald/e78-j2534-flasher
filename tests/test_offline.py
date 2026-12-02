"""Standalone offline unit & mock-ECU integration tests for e78-j2534-flasher.

Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE.
"""

from __future__ import annotations

import hashlib
import io
import struct
import sys
import tempfile
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from e78flash.cli import _ProgressBar
from e78flash.protocol import (
    FLASH_BLOCKS,
    FLASH_SIZE,
    KERNEL_LOAD_ADDR,
    SHADOW_ADDR,
    SHADOW_SIZE,
    E78Flasher,
    ProtocolError,
    hash_block,
    mask_ecc_holes,
    verify_bam_password,
)
from e78flash.seedkey import aes128_encrypt_block, e78_level1_key
from e78flash.transport import TimeoutError_


class MockE78Transport:
    """In-memory mock implementing stock E78 app + bootloader + KernelMPC5566."""

    def __init__(self, initial_flash: bytes, seed: bytes = b"\x1A\x7C", vbatt_mv: int = 12600) -> None:
        self.flash = bytearray(initial_flash)
        self.shadow = bytearray(b"\xFF" * SHADOW_SIZE)
        self.shadow[0x1D8:0x1E0] = bytes.fromhex("FEEDFACECAFEBEEF")
        self.shadow[0x1E0:0x1E4] = bytes.fromhex("55AA55AA")
        self.seed = seed
        self.expected_key = e78_level1_key(seed)
        self._vbatt_mv = vbatt_mv

        self.state = "APP"  # APP -> BOOTLOADER -> KERNEL
        self.unlocked = False
        self.ram = bytearray(0x20000)
        self.bl_expected_len = 0
        self.bl_received_len = 0
        self.rx_queue: deque[bytes] = deque()

        # Kernel transfer states
        self.up_active = False
        self.up_addr = 0
        self.up_size = 0
        self.up_pos = 0
        self.up_seq = 1

        self.dn_active = False
        self.dn_addr = 0
        self.dn_size = 0
        self.dn_pos = 0
        self.dn_seq = 1
        self.dn_busy_injected = False
        self.exit_busy_injected = False
        self.erased_blocks: list[int] = []

    def vbatt_mv(self) -> int:
        return self._vbatt_mv

    def flush(self) -> int:
        n = len(self.rx_queue)
        self.rx_queue.clear()
        return n

    def send(self, payload: bytes) -> None:
        sid = payload[0]
        if self.state == "APP":
            self._handle_app(sid, payload)
        elif self.state == "BOOTLOADER":
            self._handle_bootloader(sid, payload)
        elif self.state == "KERNEL":
            self._handle_kernel(sid, payload)

    def recv(self, timeout_ms: int = 1000) -> bytes:
        if not self.rx_queue:
            raise TimeoutError_(f"mock timeout ({timeout_ms} ms)")
        return self.rx_queue.popleft()

    def request(self, payload: bytes, timeout_ms: int = 1000, wait_pending: bool = True) -> bytes:
        self.send(payload)
        req_sid = payload[0]
        while True:
            resp = self.recv(timeout_ms=timeout_ms)
            if wait_pending and len(resp) >= 3 and resp[0] == 0x7F and resp[1] == req_sid and resp[2] == 0x78:
                continue
            return resp

    def _handle_app(self, sid: int, p: bytes) -> None:
        if sid == 0x1A and p[1:] in (b"\xC1", b"\xC9"):
            self.rx_queue.append(bytes([0x5A, p[1]]) + struct.pack(">I", 12644082))
        elif sid == 0x1A and p[1:] == b"\x90":
            self.rx_queue.append(b"\x5A\x90" + b"1G1PE5SB5E7000001")
        elif sid == 0x23:
            self.rx_queue.append(b"\x7F\x23\x11")
        elif sid == 0x27 and p[1:] == b"\x01":
            if self.unlocked:
                self.rx_queue.append(b"\x67\x01" + b"\x00" * len(self.seed))
            else:
                self.rx_queue.append(b"\x67\x01" + self.seed)
        elif sid == 0x27 and len(p) >= 2 and p[1] == 0x02:
            if p[2:] == self.expected_key:
                self.unlocked = True
                self.rx_queue.append(b"\x67\x02")
            else:
                self.rx_queue.append(b"\x7F\x27\x35")
        elif sid == 0x28:
            self.rx_queue.append(b"\x68")
        elif sid == 0x10 and p == b"\x10\x02":
            assert self.unlocked, "10 02 sent before unlock!"
            self.rx_queue.append(b"\x50")
        elif sid == 0xA5 and p == b"\xA5\x01":
            self.rx_queue.append(b"\xE5")
        elif sid == 0xA5 and p == b"\xA5\x03":
            self.state = "BOOTLOADER"
        else:
            self.rx_queue.append(bytes([0x7F, sid, 0x11]))

    def _handle_bootloader(self, sid: int, p: bytes) -> None:
        if sid == 0x34 and p[1] == 0x00 and len(p) == 5:
            self.bl_expected_len = (p[2] << 16) | (p[3] << 8) | p[4]
            self.bl_received_len = 0
            self.rx_queue.append(b"\x7F\x34\x78")
            self.rx_queue.append(b"\x74")
        elif sid == 0x36 and p[1] == 0x00:
            addr = struct.unpack(">I", p[2:6])[0]
            data = p[6:]
            assert 0x40000000 <= addr and addr + len(data) <= 0x40020000
            self.ram[addr - 0x40000000 : addr - 0x40000000 + len(data)] = data
            self.bl_received_len += len(p)
            self.rx_queue.append(b"\x76")
        elif sid == 0x36 and p[1] == 0x80:
            entry = struct.unpack(">I", p[2:6])[0]
            assert entry == KERNEL_LOAD_ADDR
            assert self.bl_received_len == self.bl_expected_len
            self.state = "KERNEL"
            self.rx_queue.append(b"\x99")
        elif sid == 0x20:
            self.state = "APP"
            self.unlocked = False
            # Bootloader resets immediately without reply
        else:
            self.rx_queue.append(bytes([0x7F, sid, 0x11]))

    def _handle_kernel(self, sid: int, p: bytes) -> None:
        if sid == 0x10 and p == b"\x10\x02":
            self.state = "BOOTLOADER"
            self.rx_queue.append(b"\x50")
        elif sid == 0x23 and p[1] == 0x44:
            addr, length = struct.unpack(">II", p[2:10])
            if addr == SHADOW_ADDR and length == SHADOW_SIZE:
                self.rx_queue.append(b"\x63" + bytes(self.shadow))
            elif addr + length <= FLASH_SIZE:
                self.rx_queue.append(b"\x63" + mask_ecc_holes(addr, bytes(self.flash[addr : addr + length])))
            else:
                self.rx_queue.append(b"\x63" + b"\xFF" * length)
        elif sid == 0x31 and p == b"\x31\x01\xFF\x00":
            self.rx_queue.append(b"\x7F\x31\x78")
            for bid, addr, length, _ in FLASH_BLOCKS:
                h = hash_block(addr, bytes(self.flash[addr : addr + length]))
                self.rx_queue.append(b"\x71\x01\xFF\x00" + bytes([28, bid]) + struct.pack(">II", addr, length) + h)
        elif sid == 0x31 and len(p) == 5 and p[:4] == b"\x31\x01\xFF\x01":
            bid = p[4]
            _, addr, length, _ = FLASH_BLOCKS[bid]
            self.flash[addr : addr + length] = b"\xFF" * length
            self.erased_blocks.append(bid)
            self.rx_queue.append(bytes([0x71, 0x01, 0xFF, 0x01, bid, 0x00]))
            self.rx_queue.append(bytes([0x71, 0x01, 0xFF, 0x01, bid, 0x01]))
            self.rx_queue.append(bytes([0x71, 0x01, 0xFF, 0x01, bid, 0x02]))
        elif sid == 0x35 and p[1:3] == b"\x00\x44":
            self.up_addr, self.up_size = struct.unpack(">II", p[3:11])
            self.up_pos = 0
            self.up_seq = 1
            self.up_active = True
            self.rx_queue.append(b"\x75\x20\x0F\xFF")
        elif sid == 0x34 and p[1:3] == b"\x00\x44":
            self.dn_addr, self.dn_size = struct.unpack(">II", p[3:11])
            self.dn_pos = 0
            self.dn_seq = 1
            self.dn_active = True
            self.dn_busy_injected = False
            self.exit_busy_injected = False
            self.rx_queue.append(b"\x74\x20\x0F\xFA")
        elif sid == 0x36:
            seq = p[1]
            if self.up_active:
                assert seq == self.up_seq
                chunk_len = min(4093, self.up_size - self.up_pos)
                data = mask_ecc_holes(
                    self.up_addr + self.up_pos,
                    bytes(self.flash[self.up_addr + self.up_pos : self.up_addr + self.up_pos + chunk_len]),
                )
                self.up_pos += chunk_len
                self.up_seq = (self.up_seq + 1) & 0xFF
                self.rx_queue.append(bytes([0x76, seq]) + data)
            elif self.dn_active:
                if not self.dn_busy_injected:
                    self.dn_busy_injected = True
                    self.rx_queue.append(b"\x7F\x36\x21")
                    return
                assert seq == self.dn_seq
                data = p[2:]
                assert len(data) <= 4088 and len(data) % 8 == 0
                dst = self.dn_addr + self.dn_pos
                self.flash[dst : dst + len(data)] = data
                self.dn_pos += len(data)
                self.dn_seq = (self.dn_seq + 1) & 0xFF
                self.rx_queue.append(bytes([0x76, seq]))
        elif sid == 0x37:
            if self.dn_active:
                assert self.dn_pos == self.dn_size
                if not self.exit_busy_injected:
                    self.exit_busy_injected = True
                    self.rx_queue.append(b"\x7F\x37\x21")
                    return
                self.dn_active = False
            if self.up_active:
                assert self.up_pos == self.up_size
                self.up_active = False
            self.rx_queue.append(b"\x77")
        else:
            self.rx_queue.append(bytes([0x7F, sid, 0x11]))


def _make_synthetic_flash(seed_tag: bytes) -> bytearray:
    """Create a deterministic 3 MiB synthetic flash image with distinct per-block patterns."""
    buf = bytearray(FLASH_SIZE)
    for bid, addr, length, _ in FLASH_BLOCKS:
        pattern = hashlib.sha256(seed_tag + bytes([bid])).digest()
        reps = (length + len(pattern) - 1) // len(pattern)
        buf[addr : addr + length] = (pattern * reps)[:length]
    return buf


def test_seedkey() -> None:
    # 1. NIST FIPS-197 Appendix B AES-128 test vector
    k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    expected_ct = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    got_ct = aes128_encrypt_block(k, pt)
    assert got_ct == expected_ct, f"AES-128 FIPS-197 mismatch: {got_ct.hex()} != {expected_ct.hex()}"

    # 2. E78 2-byte GMLAN 0xDB verified vectors
    assert e78_level1_key(bytes.fromhex("1A7C")) == bytes.fromhex("B5F3")
    assert e78_level1_key(bytes.fromhex("9C38")) == bytes.fromhex("F6D1")

    # 3. E78 5-byte seed-key sanity check
    k5 = e78_level1_key(bytes.fromhex("1122334405"))
    assert len(k5) == 5
    assert k5 == e78_level1_key(bytes.fromhex("1122334405"))
    print("[PASS] test_seedkey")


def test_ecc_hole_masking() -> None:
    blk0 = bytearray(0x4000)
    blk0[-32:] = b"\xAA" * 32
    masked0 = mask_ecc_holes(0x000000, bytes(blk0))
    assert masked0[:-32] == b"\x00" * (0x4000 - 32)
    assert masked0[-32:] == b"\xFF" * 32

    blk3 = bytearray(0x4000)
    blk3[-32:] = b"\x55" * 32
    masked3 = mask_ecc_holes(0x01C000, bytes(blk3))
    assert masked3[-32:] == b"\xFF" * 32
    print("[PASS] test_ecc_hole_masking")


def test_full_mock_flow() -> None:
    orig_img = _make_synthetic_flash(b"stock-e78")
    # Put non-0xFF bytes in ECC holes to confirm masking matches kernel behavior
    orig_img[0x003FE0:0x004000] = b"\x12" * 32
    orig_img[0x01FFE0:0x020000] = b"\x34" * 32

    target_img = bytearray(orig_img)
    # Modify NVRAM (0, 3), bootloader (1), calibration (5), and OS (10, 24)
    target_img[0x000100:0x000110] = b"\xEE" * 16  # block 0 (nvram0)
    target_img[0x004100:0x004110] = b"\xDD" * 16  # block 1 (bootloader1)
    target_img[0x01C100:0x01C110] = b"\xCC" * 16  # block 3 (nvram1)
    target_img[0x030100:0x030110] = b"\xBB" * 16  # block 5 (cal_seg4_5)
    target_img[0x0C0100:0x0C0110] = b"\xAA" * 16  # block 10 (os_02)
    target_img[0x280100:0x280110] = b"\x99" * 16  # block 24 (os_16)

    # 1. Verify 5-byte seed unlock
    mock5 = MockE78Transport(bytes(orig_img), seed=bytes.fromhex("AABBCCDD03"))
    f5 = E78Flasher(mock5, log=lambda _: None)
    f5.unlock()
    assert mock5.unlocked

    # 2. Full 2-byte end-to-end flow
    mock = MockE78Transport(bytes(orig_img), seed=bytes.fromhex("1A7C"))
    flasher = E78Flasher(mock, log=lambda _: None)

    info = flasher.probe()
    assert info["osid"] == 12644082
    assert info["vin"] == "1G1PE5SB5E7000001"
    assert info["seed"] == bytes.fromhex("1A7C")
    assert info["key"] == bytes.fromhex("B5F3")

    # Synthetic ~33 KiB kernel binary (unaligned tail to test descending chunking)
    synth_kernel = bytes((i * 37 + 13) & 0xFF for i in range(33019))
    kernel_prog: list[tuple[int, int]] = []
    with tempfile.TemporaryDirectory() as td:
        kpath = Path(td) / "Kernel-E78.bin"
        kpath.write_bytes(synth_kernel)
        flasher.boot_kernel(kpath, progress=lambda d, t: kernel_prog.append((d, t)))
    assert kernel_prog and kernel_prog[-1] == (len(synth_kernel), len(synth_kernel))

    assert mock.state == "KERNEL"
    assert bytes(mock.ram[0x14000 : 0x14000 + len(synth_kernel)]) == synth_kernel

    # Shadow read
    sh = flasher.read_shadow()
    assert len(sh) == SHADOW_SIZE
    assert sh[0x1D8:0x1E0] == bytes.fromhex("FEEDFACECAFEBEEF")
    assert sh[0x1E0:0x1E4] == bytes.fromhex("55AA55AA")

    # Full 3 MiB dump + 28/28 SHA-256 verification
    inv_prog: list[tuple[int, int]] = []
    inv = flasher.inventory(progress=lambda d, t: inv_prog.append((d, t)))
    assert len(inv) == 28
    assert inv_prog[-1] == (28, 28)
    dumped = flasher.read_flash(0, FLASH_SIZE)
    assert len(dumped) == FLASH_SIZE
    for b in inv:
        assert hash_block(b.address, dumped[b.address : b.address + b.length]) == b.sha256

    # Guardrail: low battery voltage refuses to write
    mock._vbatt_mv = 10900
    try:
        flasher.write_image(bytes(target_img), dry_run=False)
        raise AssertionError("Expected ProtocolError on low battery voltage")
    except ProtocolError:
        pass
    mock._vbatt_mv = 12600

    # Dry-run writes nothing and erases nothing
    dry_written = flasher.write_image(bytes(target_img), clone_nvram=False, allow_bootloader=False, dry_run=True)
    assert dry_written == []
    assert mock.erased_blocks == []

    # Real write (default): writes only cal + OS blocks; protects bootloader & NVRAM
    written = flasher.write_image(bytes(target_img), clone_nvram=False, allow_bootloader=False, dry_run=False)
    assert written == [5, 10, 24]
    assert mock.erased_blocks == [5, 10, 24]
    for bid in written:
        _, addr, length, _ = FLASH_BLOCKS[bid]
        assert bytes(mock.flash[addr : addr + length]) == bytes(target_img[addr : addr + length])
    # Bootloader & NVRAM untouched
    assert bytes(mock.flash[0x004100:0x004110]) == bytes(orig_img[0x004100:0x004110])
    assert bytes(mock.flash[0x000100:0x000110]) == bytes(orig_img[0x000100:0x000110])

    # Second default write sees 0 eligible changed blocks
    assert flasher.write_image(bytes(target_img), clone_nvram=False, allow_bootloader=False, dry_run=False) == []

    # Clone-NVRAM write: writes blocks 0 & 3 while still keeping bootloader block 1 untouched
    written_nv = flasher.write_image(bytes(target_img), clone_nvram=True, allow_bootloader=False, dry_run=False)
    assert written_nv == [0, 3]
    assert bytes(mock.flash[0x000100:0x000110]) == b"\xEE" * 16
    assert bytes(mock.flash[0x01C100:0x01C110]) == b"\xCC" * 16
    assert bytes(mock.flash[0x004100:0x004110]) == bytes(orig_img[0x004100:0x004110])

    # Software reset from Kernel -> stock bootloader (10 02) -> normal APP (20)
    osid_after = flasher.reset_ecu(wait_boot_s=2.0)
    assert mock.state == "APP"
    assert osid_after == 12644082

    print("[PASS] test_full_mock_flow")


def test_progress_bar() -> None:
    buf = io.StringIO()
    bar = _ProgressBar("Flash dump", unit="KiB", width=20, stream=buf)
    bar.update(0, 1024 * 100)
    bar.update(1024 * 50, 1024 * 100)
    bar.update(1024 * 100, 1024 * 100)
    bar.finish()
    out = buf.getvalue()
    assert "Flash dump" in out
    assert "50.0%" in out
    assert "100.0%" in out
    assert "Done in" in out

    # Also test TTY carriage-return mode
    class FakeTty(io.StringIO):
        def isatty(self) -> bool:
            return True

    tty = FakeTty()
    tbar = _ProgressBar("Block hashes", unit="blocks", width=10, stream=tty)
    tbar.update(14, 28)
    tbar.update(28, 28)
    tbar.finish()
    tout = tty.getvalue()
    assert "\r" in tout
    assert "14/28 blocks" in tout
    assert "28/28 blocks" in tout
    print("[PASS] test_progress_bar")


def test_bam_verify() -> None:
    class MockBamTransport:
        def __init__(self, expected_pwd: bytes) -> None:
            self.expected_pwd = expected_pwd
            self.unlocked = False
            self.rx: deque[tuple[int, bytes]] = deque()

        def flush(self) -> int:
            self.rx.clear()
            return 0

        def raw_send(self, can_id: int, frame: bytes) -> None:
            if can_id == 0x011:
                self.unlocked = (frame == self.expected_pwd)
                self.rx.append((0x001, frame))
            elif can_id == 0x012 and self.unlocked:
                self.rx.append((0x002, frame))

        def raw_recv(self, can_id: int | None = None, timeout_ms: int = 400) -> tuple[int, bytes]:
            while self.rx:
                cid, data = self.rx.popleft()
                if can_id is None or cid == can_id:
                    return cid, data
            raise TimeoutError_("mock bam timeout")

    pwd = bytes.fromhex("FEEDFACECAFEBEEF")
    ok_resp, ok_acc = verify_bam_password(MockBamTransport(pwd), pwd, log=lambda _: None)
    assert ok_resp and ok_acc

    bad_resp, bad_acc = verify_bam_password(MockBamTransport(pwd), bytes.fromhex("0011223344556677"), log=lambda _: None)
    assert bad_resp and not bad_acc
    print("[PASS] test_bam_verify")


if __name__ == "__main__":
    test_seedkey()
    test_ecc_hole_masking()
    test_progress_bar()
    test_bam_verify()
    test_full_mock_flow()
    print("ALL TESTS PASSED.")
