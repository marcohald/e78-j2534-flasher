"""High-level GM ACDelco E78 (MPC5566) protocol & KernelMPC5566 flasher.

Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE.

Implements the host side of:
  - FL0WL0W/ESP32-ECU-Flasher (stock E78 unlock, bootloader handoff, SRAM upload)
  - FL0WL0W/KernelMPC5566     (UDS shadow read, 28-block SHA-256 inventory,
                               3 MiB upload, block erase, 8-byte aligned download)
"""

from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .seedkey import e78_level1_key
from .transport import E78IsoTpTransport, TimeoutError_

FLASH_SIZE = 0x300000  # 3 MiB
SHADOW_ADDR = 0x00FFFC00
SHADOW_SIZE = 0x400    # 1 KiB
KERNEL_LOAD_ADDR = 0x40014000
DEFAULT_KERNEL_PATH = Path(__file__).resolve().parents[1] / "Kernel-E78.bin"

# Physical MPC5566 28-block layout (matches KernelMPC5566 MPC5566FlashService.cpp)
FLASH_BLOCKS: tuple[tuple[int, int, int, str], ...] = (
    (0,  0x000000, 0x004000, "nvram0"),
    (1,  0x004000, 0x00C000, "bootloader1"),
    (2,  0x010000, 0x00C000, "bootloader2"),
    (3,  0x01C000, 0x004000, "nvram1"),
    (4,  0x020000, 0x010000, "cal_seg1_4"),
    (5,  0x030000, 0x010000, "cal_seg4_5"),
    (6,  0x040000, 0x020000, "cal_seg5_a"),
    (7,  0x060000, 0x020000, "cal_seg5_b"),
    *((i, 0x080000 + (i - 8) * 0x020000, 0x020000, f"os_{i - 8:02d}") for i in range(8, 28)),
)

BOOTLOADER_BLOCK_IDS = frozenset({1, 2})
NVRAM_BLOCK_IDS = frozenset({0, 3})

# Reserved 32-byte regions without valid flash ECC (represented as 0xFF by kernel)
ECC_HOLE_RANGES = (
    (0x00003FE0, 0x00004000),
    (0x0001FFE0, 0x00020000),
)


class ProtocolError(RuntimeError):
    pass


@dataclass
class BlockInfo:
    block_id: int
    address: int
    length: int
    sha256: bytes


def mask_ecc_holes(block_addr: int, data: bytes) -> bytes:
    """Force the two MPC5566 non-ECC 32-byte holes to 0xFF if covered by data."""
    buf = bytearray(data)
    end = block_addr + len(buf)
    for h_start, h_end in ECC_HOLE_RANGES:
        lo = max(block_addr, h_start)
        hi = min(end, h_end)
        if lo < hi:
            buf[lo - block_addr : hi - block_addr] = b"\xFF" * (hi - lo)
    return bytes(buf)


def hash_block(block_addr: int, data: bytes) -> bytes:
    """Compute SHA-256 of one flash block identically to KernelMPC5566."""
    return hashlib.sha256(mask_ecc_holes(block_addr, data)).digest()


def verify_bam_password(
    transport: E78IsoTpTransport,
    password: bytes,
    timeout_ms: int = 400,
    log: Callable[[str], None] = print,
) -> tuple[bool, bool]:
    """Non-destructively verify a 64-bit MPC5566 BAM FlexCAN password.

    Sends CAN ID 0x011 (8-byte NVPWD) and checks for the 0x001 echo, then sends
    CAN ID 0x012 (SRAM 0x40000000, len 8, VLE=0) and checks for the 0x002 echo.
    MPC5566 BAM always echoes 0x001, but ONLY echoes 0x002 if the password is
    accepted. No 0x013 payload is sent and nothing executes or touches flash.

    Returns ``(bam_responded, password_accepted)``.
    """
    if len(password) != 8:
        raise ValueError(f"BAM password must be 8 bytes, got {len(password)}")

    transport.flush()
    transport.raw_send(0x011, password)
    log(f"  TX 0x011 (NVPWD)   : {password.hex(' ').upper()}")
    try:
        cid, echo1 = transport.raw_recv(0x001, timeout_ms=timeout_ms)
    except TimeoutError_:
        return False, False
    log(f"  RX 0x{cid:03X} (echo)    : {echo1.hex(' ').upper()}")

    probe_hdr = b"\x40\x00\x00\x00\x00\x00\x00\x08"
    transport.raw_send(0x012, probe_hdr)
    log(f"  TX 0x012 (addr/len): {probe_hdr.hex(' ').upper()}")
    try:
        cid2, echo2 = transport.raw_recv(0x002, timeout_ms=timeout_ms)
    except TimeoutError_:
        return True, False
    log(f"  RX 0x{cid2:03X} (ACCEPTED): {echo2.hex(' ').upper()}")
    return True, echo2 == probe_hdr


class E78Flasher:
    """Drives stock E78 bootloader unlock + KernelMPC5566 full flash operations."""

    def __init__(self, transport: E78IsoTpTransport, log: Callable[[str], None] = print) -> None:
        self.tx = transport
        self.log = log

    # ------------------------------------------------------------------ info
    def vbatt_v(self) -> float:
        return self.tx.vbatt_mv() / 1000.0

    def read_osid(self) -> int | None:
        """Read GM SEG0 OSID via GMLAN 1A C1 (fallback 1A C9; returns None if not in stock app)."""
        for did in (0xC1, 0xC9):
            try:
                resp = self.tx.request(bytes([0x1A, did]), timeout_ms=500)
            except TimeoutError_:
                return None
            if len(resp) >= 6 and resp[0] == 0x5A and resp[1] == did:
                return struct.unpack(">I", resp[2:6])[0]
        return None

    def read_vin(self) -> str | None:
        """Read VIN via GMLAN 1A 90."""
        try:
            resp = self.tx.request(b"\x1A\x90", timeout_ms=500)
            if len(resp) >= 19 and resp[0] == 0x5A and resp[1] == 0x90:
                return resp[2:19].decode("ascii", "replace").strip()
        except TimeoutError_:
            pass
        return None

    def is_kernel_running(self) -> bool:
        """Check whether KernelMPC5566 is already active in SRAM."""
        try:
            resp = self.tx.request(b"\x23\x44\x00\x00\x00\x00\x00\x00\x00\x04", timeout_ms=400)
            return len(resp) == 5 and resp[0] == 0x63
        except TimeoutError_:
            return False

    def request_seed(self, max_retries: int = 12) -> bytes:
        """Send 27 01, retrying on 7F 27 37 (requiredTimeDelayNotExpired)."""
        for attempt in range(1, max_retries + 1):
            resp = self.tx.request(b"\x27\x01", timeout_ms=1000)
            if len(resp) >= 4 and resp[0] == 0x67 and resp[1] == 0x01:
                seed = resp[2:]
                if len(seed) in (2, 5):
                    return seed
                raise ProtocolError(f"Unexpected seed length ({len(seed)} B): {resp.hex(' ')}")
            if len(resp) >= 3 and resp[0] == 0x7F and resp[1] == 0x27 and resp[2] == 0x37:
                self.log(f"  [27 01] Security lockout active (NRC 0x37), waiting 1 s ({attempt}/{max_retries})...")
                time.sleep(1.0)
                continue
            raise ProtocolError(f"27 01 rejected: {resp.hex(' ')}")
        raise ProtocolError("27 01 timed out waiting for lockout delay (NRC 0x37)")

    def probe(self) -> dict:
        """Read-only probe: battery voltage, ECU state, OSID, VIN, seed + computed key."""
        self.tx.flush()
        vbatt = self.vbatt_v()
        kernel_up = self.is_kernel_running()
        osid = None if kernel_up else self.read_osid()
        vin = None if kernel_up else self.read_vin()
        seed = self.request_seed()
        already_unlocked = all(b == 0 for b in seed)
        key = b"\x00" * len(seed) if already_unlocked else e78_level1_key(seed)
        return {
            "vbatt_v": vbatt,
            "kernel_running": kernel_up,
            "osid": osid,
            "vin": vin,
            "seed": seed,
            "key": key,
            "already_unlocked": already_unlocked,
        }

    # -------------------------------------------------------- unlock & boot
    def unlock(self) -> bytes:
        """Unlock stock E78 Level 1 security access (27 01 -> 27 02)."""
        seed = self.request_seed()
        if all(b == 0 for b in seed):
            self.log(f"  ECU already unlocked (seed={seed.hex().upper()})")
            return seed
        key = e78_level1_key(seed)
        self.log(f"  Seed ({len(seed)} B): {seed.hex().upper()} -> Key: {key.hex().upper()}")
        resp = self.tx.request(b"\x27\x02" + key, timeout_ms=1000)
        if len(resp) >= 2 and resp[0] == 0x67 and resp[1] == 0x02:
            self.log("  Security unlock OK (67 02)")
            return seed
        raise ProtocolError(f"27 02 key rejected: {resp.hex(' ')}")

    def enter_bootloader(self) -> None:
        """Transition stock E78 application into the stock CAN bootloader."""
        try:
            r28 = self.tx.request(b"\x28", timeout_ms=300)
            if r28 and r28[0] == 0x68:
                self.log("  Broadcast traffic suppressed (68)")
        except TimeoutError_:
            pass

        r10 = self.tx.request(b"\x10\x02", timeout_ms=1000)
        if not r10 or r10[0] != 0x50:
            raise ProtocolError(f"10 02 failed: {r10.hex(' ')}")
        self.log("  Programming session OK (50)")

        try:
            ra1 = self.tx.request(b"\xA5\x01", timeout_ms=500)
            if ra1[0] == 0x7F:
                raise ProtocolError(f"A5 01 rejected: {ra1.hex(' ')}")
            self.log(f"  A5 01 OK ({ra1.hex(' ')})")
        except TimeoutError_:
            self.log("  A5 01 sent (no reply, continuing)")

        try:
            ra3 = self.tx.request(b"\xA5\x03", timeout_ms=500)
            if ra3[0] == 0x7F:
                raise ProtocolError(f"A5 03 rejected: {ra3.hex(' ')}")
            self.log(f"  A5 03 OK ({ra3.hex(' ')})")
        except TimeoutError_:
            self.log("  A5 03 sent (entered bootloader)")

        time.sleep(0.15)
        self.tx.flush()

    def upload_ram_bootloader(
        self,
        load_addr: int,
        data: bytes,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        """Upload raw binary into SRAM via stock E78 bootloader 0x34 / 0x36 framing."""
        block_size = 2042
        total_blocks = len(data) // block_size
        rem = len(data) % block_size
        total_with_headers = total_blocks * (block_size + 6) + (rem + 6 if rem else 0)
        if total_with_headers > 0xFFFFFF:
            raise ValueError(f"Payload too large for 24-bit 0x34 length: {total_with_headers}")

        req34 = bytes([
            0x34, 0x00,
            (total_with_headers >> 16) & 0xFF,
            (total_with_headers >> 8) & 0xFF,
            total_with_headers & 0xFF,
        ])
        r34 = self.tx.request(req34, timeout_ms=3000)
        if not r34 or r34[0] != 0x74:
            raise ProtocolError(f"Bootloader 34 failed: {r34.hex(' ')}")

        chunks: list[tuple[int, bytes]] = []
        if rem > 0:
            off = total_blocks * block_size
            chunks.append((load_addr + off, data[off : off + rem]))
        for i in range(total_blocks - 1, -1, -1):
            off = i * block_size
            chunks.append((load_addr + off, data[off : off + block_size]))

        sent_bytes = 0
        total_bytes = len(data)
        for idx, (addr, chunk) in enumerate(chunks, 1):
            pkt = b"\x36\x00" + struct.pack(">I", addr) + chunk
            r36 = self.tx.request(pkt, timeout_ms=3000)
            if not r36 or r36[0] != 0x76:
                raise ProtocolError(f"Bootloader 36 chunk {idx}/{len(chunks)} @0x{addr:08X} failed: {r36.hex(' ')}")
            sent_bytes += len(chunk)
            if progress is not None:
                progress(sent_bytes, total_bytes)
            else:
                self.log(f"  Kernel upload {idx}/{len(chunks)} (0x{addr:08X}, {len(chunk)} B)")

    def execute_ram(self, entry_addr: int) -> None:
        """Send 36 80 <entry_addr:4> and wait for unsolicited 0x99 kernel ready byte."""
        cmd = b"\x36\x80" + struct.pack(">I", entry_addr)
        self.tx.send(cmd)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            rem_ms = max(100, int((deadline - time.monotonic()) * 1000))
            resp = self.tx.recv(timeout_ms=rem_ms)
            if resp == b"\x99":
                self.log("  KernelMPC5566 ready (0x99 received)!")
                return
            if len(resp) >= 3 and resp[0] == 0x7F and resp[1] == 0x36:
                if resp[2] == 0x78:
                    continue
                raise ProtocolError(f"Execute 36 80 rejected: {resp.hex(' ')}")
            self.log(f"  [execute] ignoring unexpected message: {resp.hex(' ')}")
        raise TimeoutError_("Timed out waiting for 0x99 kernel ready indication")

    def boot_kernel(
        self,
        kernel_path: Path = DEFAULT_KERNEL_PATH,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        """Ensure KernelMPC5566 is running in SRAM (idempotent if already booted)."""
        self.tx.flush()
        if self.is_kernel_running():
            self.log("KernelMPC5566 is already running in SRAM.")
            return

        if not Path(kernel_path).exists():
            raise FileNotFoundError(
                f"Kernel binary not found: {kernel_path}. "
                "Run `python -m e78flash fetch-kernel` or pass --kernel <path>."
            )

        kernel_bytes = Path(kernel_path).read_bytes()
        if len(kernel_bytes) == 0 or len(kernel_bytes) > 48 * 1024:
            raise ProtocolError(f"Invalid kernel size: {len(kernel_bytes)} bytes")

        osid = self.read_osid()
        if osid is not None:
            self.log(f"Stock application detected (OSID {osid}). Unlocking & entering bootloader...")
            self.unlock()
            self.enter_bootloader()
        else:
            seed = self.request_seed()
            if not all(b == 0 for b in seed):
                self.log("ECU answered 27 01 with non-zero seed; unlocking & entering bootloader...")
                self.unlock()
                self.enter_bootloader()
            else:
                self.log("ECU appears to be already in stock bootloader (67 01 00 00).")

        self.log(f"Uploading {Path(kernel_path).name} ({len(kernel_bytes)} bytes) to 0x{KERNEL_LOAD_ADDR:08X}...")
        self.upload_ram_bootloader(KERNEL_LOAD_ADDR, kernel_bytes, progress=progress)
        self.execute_ram(KERNEL_LOAD_ADDR)

    # ------------------------------------------------------- kernel services
    def inventory(
        self,
        progress: Callable[[int, int], None] | None = None,
    ) -> list[BlockInfo]:
        """Run routine FF00 and return all 28 physical flash block records + SHA-256 hashes."""
        self.tx.flush()
        self.tx.send(b"\x31\x01\xFF\x00")
        blocks: dict[int, BlockInfo] = {}
        expected_total = 28
        deadline = time.monotonic() + 30.0

        while len(blocks) < expected_total:
            if time.monotonic() >= deadline:
                raise TimeoutError_(f"Inventory timed out ({len(blocks)}/{expected_total} blocks received)")
            resp = self.tx.recv(timeout_ms=5000)
            if len(resp) >= 3 and resp[0] == 0x7F and resp[1] == 0x31:
                if resp[2] == 0x78:
                    continue
                raise ProtocolError(f"Inventory 31 01 FF 00 failed: {resp.hex(' ')}")
            if len(resp) == 46 and resp[:4] == b"\x71\x01\xFF\x00":
                expected_total = resp[4]
                bid = resp[5]
                addr, length = struct.unpack(">II", resp[6:14])
                digest = resp[14:46]
                blocks[bid] = BlockInfo(bid, addr, length, digest)
                if progress is not None:
                    progress(len(blocks), expected_total)
            else:
                self.log(f"  [inventory] ignoring unexpected message: {resp[:16].hex(' ')} ({len(resp)} B)")

        return [blocks[i] for i in range(expected_total)]

    def read_memory_23(self, address: int, length: int) -> bytes:
        """Read memory via UDS 0x23 (chunks <= 4094 bytes)."""
        out = bytearray()
        cursor = address
        remaining = length
        while remaining > 0:
            chunk_len = min(remaining, 4094)
            req = b"\x23\x44" + struct.pack(">II", cursor, chunk_len)
            resp = self.tx.request(req, timeout_ms=3000)
            if not resp or resp[0] != 0x63 or len(resp) != 1 + chunk_len:
                raise ProtocolError(f"23 read @0x{cursor:08X} ({chunk_len} B) failed: {resp[:16].hex(' ')}")
            out.extend(resp[1:])
            cursor += chunk_len
            remaining -= chunk_len
        return bytes(out)

    def read_shadow(self) -> bytes:
        """Read the 1 KiB MPC5566 Shadow Flash (0x00FFFC00..0x00FFFFFF)."""
        return self.read_memory_23(SHADOW_ADDR, SHADOW_SIZE)

    def read_flash(
        self,
        address: int = 0,
        length: int = FLASH_SIZE,
        progress: Callable[[int, int], None] | None = None,
    ) -> bytes:
        """Stream-read flash via uncompressed RequestUpload (0x35 / 0x36 / 0x37)."""
        self.tx.flush()
        req35 = b"\x35\x00\x44" + struct.pack(">II", address, length)
        r35 = self.tx.request(req35, timeout_ms=3000)
        if len(r35) < 4 or r35[0] != 0x75:
            raise ProtocolError(f"35 RequestUpload failed: {r35.hex(' ')}")

        out = bytearray()
        seq = 1
        while len(out) < length:
            resp = None
            for retry in range(3):
                try:
                    r = self.tx.request(bytes([0x36, seq]), timeout_ms=3000)
                except TimeoutError_:
                    if retry == 2:
                        raise
                    self.log(f"  [read] timeout on seq=0x{seq:02X}, retrying ({retry + 1}/3)...")
                    continue
                if len(r) >= 2 and r[0] == 0x76 and r[1] == seq:
                    resp = r[2:]
                    break
                raise ProtocolError(f"36 Upload seq=0x{seq:02X} failed: {r[:16].hex(' ')}")
            assert resp is not None
            out.extend(resp)
            seq = (seq + 1) & 0xFF
            if progress:
                progress(len(out), length)

        r37 = self.tx.request(b"\x37", timeout_ms=3000)
        if not r37 or r37[0] != 0x77:
            raise ProtocolError(f"37 TransferExit failed: {r37.hex(' ')}")

        if len(out) != length:
            raise ProtocolError(f"Read length mismatch: got {len(out)}, expected {length}")
        return bytes(out)

    def erase_block(self, block_id: int) -> None:
        """Erase one physical flash block via routine FF01 and wait for status 0x02."""
        self.tx.send(bytes([0x31, 0x01, 0xFF, 0x01, block_id]))
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            resp = self.tx.recv(timeout_ms=5000)
            if len(resp) >= 3 and resp[0] == 0x7F and resp[1] == 0x31:
                if resp[2] == 0x78:
                    continue
                raise ProtocolError(f"Erase block {block_id} rejected: {resp.hex(' ')}")
            if len(resp) == 6 and resp[:4] == b"\x71\x01\xFF\x01" and resp[4] == block_id:
                st = resp[5]
                if st in (0x00, 0x01):
                    continue
                if st == 0x02:
                    return
                raise ProtocolError(f"Erase block {block_id} FAILED (status=0x{st:02X})")
            self.log(f"  [erase] ignoring unexpected message: {resp.hex(' ')}")
        raise TimeoutError_(f"Erase block {block_id} timed out")

    def write_block(
        self,
        block_id: int,
        address: int,
        data: bytes,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        """Erase and program one complete physical flash block."""
        payload = mask_ecc_holes(address, data)
        if len(payload) % 8 != 0 or address % 8 != 0:
            raise ValueError("Flash address and length must be 8-byte aligned")

        self.erase_block(block_id)

        req34 = b"\x34\x00\x44" + struct.pack(">II", address, len(payload))
        r34 = self.tx.request(req34, timeout_ms=3000)
        if len(r34) < 4 or r34[0] != 0x74:
            raise ProtocolError(f"34 RequestDownload block {block_id} failed: {r34.hex(' ')}")

        chunk_size = 4088
        seq = 1
        off = 0
        while off < len(payload):
            chunk = payload[off : off + chunk_size]
            pkt = bytes([0x36, seq]) + chunk
            busy_retries = 0
            timeout_retries = 0
            while True:
                try:
                    r36 = self.tx.request(pkt, timeout_ms=5000)
                except TimeoutError_:
                    timeout_retries += 1
                    if timeout_retries > 3:
                        raise
                    self.log(f"  [write] timeout on block {block_id} seq=0x{seq:02X}, retrying ({timeout_retries}/3)...")
                    self.tx.flush()
                    time.sleep(0.1)
                    continue
                if len(r36) >= 2 and r36[0] == 0x76 and r36[1] == seq:
                    break
                if len(r36) >= 3 and r36[0] == 0x7F and r36[1] == 0x36 and r36[2] == 0x21:
                    busy_retries += 1
                    if busy_retries > 250:
                        raise ProtocolError(f"Block {block_id} stayed busy (7F 36 21) too long")
                    time.sleep(0.02)
                    continue
                raise ProtocolError(f"36 Download block {block_id} @0x{address + off:06X} failed: {r36.hex(' ')}")
            off += len(chunk)
            seq = (seq + 1) & 0xFF
            if progress is not None:
                progress(off, len(payload))

        exit_deadline = time.monotonic() + 15.0
        while True:
            r37 = self.tx.request(b"\x37", timeout_ms=3000)
            if r37 and r37[0] == 0x77:
                return
            if len(r37) >= 3 and r37[0] == 0x7F and r37[1] == 0x37 and r37[2] == 0x21:
                if time.monotonic() >= exit_deadline:
                    raise TimeoutError_(f"37 TransferExit block {block_id} stayed busy")
                time.sleep(0.025)
                continue
            raise ProtocolError(f"37 TransferExit block {block_id} failed: {r37.hex(' ')}")

    def diff_image(self, image: bytes, inv: list[BlockInfo] | None = None) -> list[tuple[BlockInfo, bytes, bool]]:
        """Compare a 3 MiB image against live ECU block hashes."""
        if len(image) != FLASH_SIZE:
            raise ValueError(f"Expected {FLASH_SIZE}-byte (3 MiB) image, got {len(image)} bytes")
        if inv is None:
            inv = self.inventory()
        out = []
        for b in inv:
            want = hash_block(b.address, image[b.address : b.address + b.length])
            out.append((b, want, b.sha256 != want))
        return out

    def write_image(
        self,
        image: bytes,
        *,
        clone_nvram: bool = False,
        allow_bootloader: bool = False,
        min_vbatt_v: float = 11.8,
        dry_run: bool = False,
        block_progress: Callable[[int, int, int], None] | None = None,
    ) -> list[int]:
        """Safely diff-flash only changed physical blocks and verify SHA-256 afterwards."""
        if len(image) != FLASH_SIZE:
            raise ValueError(f"Expected {FLASH_SIZE}-byte (3 MiB) image, got {len(image)} bytes")

        vbatt = self.vbatt_v()
        if not dry_run and vbatt < min_vbatt_v:
            raise ProtocolError(
                f"Battery voltage too low ({vbatt:.2f} V < {min_vbatt_v:.2f} V). "
                "Connect a stable >=12 V power supply before flashing."
            )

        inv = self.inventory()
        diffs = self.diff_image(image, inv)
        to_write: list[tuple[BlockInfo, bytes]] = []
        skipped_protected: list[tuple[int, str]] = []

        block_names = {bid: name for bid, _, _, name in FLASH_BLOCKS}
        for b, want_hash, changed in diffs:
            if not changed:
                continue
            if b.block_id in BOOTLOADER_BLOCK_IDS and not allow_bootloader:
                skipped_protected.append((b.block_id, f"{block_names.get(b.block_id)} (pass --allow-bootloader to include)"))
                continue
            if b.block_id in NVRAM_BLOCK_IDS and not clone_nvram:
                skipped_protected.append((b.block_id, f"{block_names.get(b.block_id)} (pass --clone-nvram to include)"))
                continue
            to_write.append((b, want_hash))

        self.log(f"Battery: {vbatt:.2f} V | Changed blocks selected for write: {len(to_write)}/28")
        for b, _ in to_write:
            self.log(f"  WRITE block {b.block_id:2d} ({block_names.get(b.block_id, '?'):12s}) 0x{b.address:06X}..0x{b.address + b.length - 1:06X} ({b.length // 1024} KiB)")
        for bid, reason in skipped_protected:
            self.log(f"  SKIP  block {bid:2d} ({reason}) -- DIFFERS but protected!")

        if dry_run or not to_write:
            return []

        written_ids: list[int] = []
        for idx, (b, _) in enumerate(to_write, 1):
            self.log(f"[{idx}/{len(to_write)}] Erasing & programming block {b.block_id:2d} (0x{b.address:06X}, {b.length // 1024} KiB)...")
            t0 = time.monotonic()
            cb = (lambda d, t, _bid=b.block_id: block_progress(_bid, d, t)) if block_progress else None
            self.write_block(b.block_id, b.address, image[b.address : b.address + b.length], progress=cb)
            dt = time.monotonic() - t0
            self.log(f"  Block {b.block_id:2d} done in {dt:.1f} s")
            written_ids.append(b.block_id)

        self.log("Verifying all written blocks via live kernel SHA-256 inventory...")
        post_inv = {b.block_id: b for b in self.inventory()}
        mismatches = []
        for b, want_hash in to_write:
            got_hash = post_inv[b.block_id].sha256
            if got_hash != want_hash:
                mismatches.append(b.block_id)
                self.log(f"  VERIFY FAIL block {b.block_id:2d}: got={got_hash.hex()[:16]} want={want_hash.hex()[:16]}")
            else:
                self.log(f"  VERIFY OK   block {b.block_id:2d}: {got_hash.hex()[:16]}")
        if mismatches:
            raise ProtocolError(f"Post-write SHA-256 verification FAILED on blocks: {mismatches}")

        self.log(f"ALL {len(written_ids)} written block(s) verified OK! Power-cycle or run `reset` to boot normal firmware.")
        return written_ids

    def reset_ecu(self, wait_boot_s: float = 3.0) -> int | None:
        """Exit KernelMPC5566 (if active) via 10 02 and reboot to normal OS via GMLAN 0x20.

        Returns the booted application's OSID (1A C1/C9) if it answers within
        ``wait_boot_s``, or ``None`` if the ECU did not respond yet.
        """
        self.tx.flush()
        if self.is_kernel_running():
            self.log("Exiting KernelMPC5566 to stock bootloader (10 02)...")
            r10 = self.tx.request(b"\x10\x02", timeout_ms=1000)
            if not r10 or r10[0] != 0x50:
                raise ProtocolError(f"Kernel exit 10 02 failed: {r10.hex(' ')}")
            time.sleep(0.3)
            self.tx.flush()

        self.log("Sending GMLAN ReturnToNormalMode (0x20) to reboot ECU...")
        try:
            r20 = self.tx.request(b"\x20", timeout_ms=600)
            if r20 and r20[0] == 0x7F:
                raise ProtocolError(f"GMLAN 0x20 rejected: {r20.hex(' ')}")
        except TimeoutError_:
            pass  # Expected: stock bootloader resets immediately without replying

        deadline = time.monotonic() + wait_boot_s
        time.sleep(0.8)
        while time.monotonic() < deadline:
            self.tx.flush()
            osid = self.read_osid()
            if osid is not None:
                self.log(f"ECU rebooted into normal application (OSID {osid}).")
                return osid
            time.sleep(0.25)
        self.log("Reset sent, but application OS did not answer yet (try a key-cycle if needed).")
        return None
