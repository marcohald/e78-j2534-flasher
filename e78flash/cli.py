"""CLI for GM ACDelco E78 full flash read/write/clone via SAE J2534 + KernelMPC5566.

Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

from .protocol import (
    BOOTLOADER_BLOCK_IDS,
    DEFAULT_KERNEL_PATH,
    FLASH_BLOCKS,
    FLASH_SIZE,
    NVRAM_BLOCK_IDS,
    SHADOW_SIZE,
    E78Flasher,
    hash_block,
    verify_bam_password,
)
from .transport import E78IsoTpTransport, TransportError

KERNEL_RELEASE_API = "https://api.github.com/repos/FL0WL0W/KernelMPC5566/releases/latest"


def _fmt_duration(seconds: float) -> str:
    sec = max(0, int(round(seconds)))
    mins, rem = divmod(sec, 60)
    return f"{mins:02d}:{rem:02d}"


class _ProgressBar:
    """Zero-dependency CLI progress bar with live rate and ETA."""

    def __init__(self, label: str, unit: str = "KiB", width: int = 28, stream=None) -> None:
        self.label = label
        self.unit = unit
        self.width = width
        self.stream = stream if stream is not None else sys.stdout
        self.is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.t0 = time.monotonic()
        self._last_pct_logged = -10
        self._finished = False
        self._last_len = 0

    def update(self, done: int, total: int) -> None:
        if total <= 0:
            return
        done = min(done, total)
        frac = done / total
        pct = frac * 100.0
        elapsed = max(0.001, time.monotonic() - self.t0)
        is_done = done >= total

        if not self.is_tty and not is_done:
            if pct < self._last_pct_logged + 5.0:
                return
            self._last_pct_logged = int(pct // 5) * 5

        filled = int(round(frac * self.width))
        bar = "#" * filled + "-" * (self.width - filled)

        if self.unit == "KiB":
            done_u = done / 1024.0
            total_u = total / 1024.0
            rate = done_u / elapsed
            if total_u >= 100.0:
                qty = f"{done_u:6.1f}/{total_u:6.1f} KiB"
            else:
                qty = f"{done_u:5.1f}/{total_u:5.1f} KiB"
            rate_str = f"{rate:5.1f} KiB/s"
        else:
            qty = f"{done:2d}/{total:2d} {self.unit}"
            rate = done / elapsed
            rate_str = f"{rate:4.1f} {self.unit}/s"

        if is_done:
            tail = f"Done in {_fmt_duration(elapsed)}"
        elif done > 0:
            eta = elapsed * (total - done) / done
            tail = f"ETA {_fmt_duration(eta)}"
        else:
            tail = "ETA --:--"

        line = f"  {self.label:<14s} [{bar}] {pct:5.1f}%  {qty}  {rate_str}  {tail}"
        if self.is_tty:
            pad = " " * max(0, self._last_len - len(line))
            self.stream.write("\r" + line + pad + ("\n" if is_done else ""))
            self._last_len = 0 if is_done else len(line)
        else:
            self.stream.write(line + "\n")
        self.stream.flush()
        if is_done:
            self._finished = True

    def finish(self) -> None:
        if self.is_tty and not self._finished and self._last_len > 0:
            self.stream.write("\n")
            self.stream.flush()
            self._finished = True


def _fmt_shadow_summary(shadow: bytes) -> str:
    pwd = shadow[0x1D8:0x1E0]
    nvsc = shadow[0x1E0:0x1E4]
    return (
        f"  Shadow 0x00FFFDD8 (NVPWD / BAM password): {pwd.hex(' ').upper()}\n"
        f"  Shadow 0x00FFFDE0 (NVSC censorship word): {nvsc.hex(' ').upper()}"
    )


def _open_transport(args: argparse.Namespace) -> E78IsoTpTransport:
    return E78IsoTpTransport(
        baud=args.baud,
        stmin_floor_ms=args.stmin_floor,
        dll_path=args.dll,
    )


def cmd_fetch_kernel(args: argparse.Namespace) -> int:
    dst = Path(args.output)
    req = urllib.request.Request(KERNEL_RELEASE_API, headers={"User-Agent": "e78-j2534-flasher"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        rel = json.loads(resp.read().decode("utf-8"))
    tag = rel.get("tag_name", "unknown")
    asset = next((a for a in rel.get("assets", []) if a.get("name") == "Kernel-E78.bin"), None)
    if asset is None:
        print(f"ERROR: No Kernel-E78.bin asset found in release {tag}", file=sys.stderr)
        return 1
    url = asset["browser_download_url"]
    print(f"Downloading Kernel-E78.bin ({tag}) from {url}...")
    dl_req = urllib.request.Request(url, headers={"User-Agent": "e78-j2534-flasher"})
    with urllib.request.urlopen(dl_req, timeout=30) as resp:
        data = resp.read()
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    print(f"Saved {dst} ({len(data)} bytes, sha256={hashlib.sha256(data).hexdigest()})")
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    with _open_transport(args) as tr:
        f = E78Flasher(tr)
        info = f.probe()
        print(f"Battery Voltage : {info['vbatt_v']:.2f} V")
        print(f"Kernel Running  : {info['kernel_running']}")
        print(f"OSID (1A C1)    : {info['osid']}")
        print(f"VIN  (1A 90)    : {info['vin']}")
        print(f"Seed ({len(info['seed'])} B)      : {info['seed'].hex(' ').upper()}")
        if info["already_unlocked"]:
            print("Security State  : ALREADY UNLOCKED (seed = 00..00)")
        else:
            print(f"Computed L1 Key : {info['key'].hex(' ').upper()}")
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    with _open_transport(args) as tr:
        f = E78Flasher(tr)
        print(f"Battery Voltage: {f.vbatt_v():.2f} V")
        f.unlock()
    return 0


def cmd_dump(args: argparse.Namespace) -> int:
    out_path = Path(args.output)
    shadow_path = Path(args.shadow) if args.shadow else out_path.with_suffix(".shadow.bin")

    with _open_transport(args) as tr:
        f = E78Flasher(tr)
        print(f"Battery Voltage: {f.vbatt_v():.2f} V", flush=True)

        print("[1/4] Booting KernelMPC5566 into SRAM...", flush=True)
        kbar = _ProgressBar("Kernel upload", unit="KiB")
        try:
            f.boot_kernel(Path(args.kernel), progress=kbar.update)
        finally:
            kbar.finish()

        print("[2/4] Reading 1 KiB Shadow Flash (0x00FFFC00..0x00FFFFFF)...", flush=True)
        shadow = f.read_shadow()
        shadow_path.parent.mkdir(parents=True, exist_ok=True)
        shadow_path.write_bytes(shadow)
        print(f"Saved Shadow Flash -> {shadow_path} ({len(shadow)} bytes)", flush=True)
        print(_fmt_shadow_summary(shadow), flush=True)

        print("[3/4] Requesting 28-block SHA-256 inventory (31 01 FF 00)...", flush=True)
        ibar = _ProgressBar("Block hashes", unit="blocks")
        try:
            inv = f.inventory(progress=ibar.update)
        finally:
            ibar.finish()

        print("[4/4] Streaming full 3 MiB Internal Flash (0x000000..0x2FFFFF)...", flush=True)
        t0 = time.monotonic()
        fbar = _ProgressBar("Flash dump", unit="KiB")
        try:
            data = f.read_flash(0, FLASH_SIZE, progress=fbar.update)
        finally:
            fbar.finish()
        dt = time.monotonic() - t0
        print(f"Read complete in {dt:.1f} s ({len(data)} bytes). Verifying 28/28 block hashes...", flush=True)

        bad = []
        for b in inv:
            local_h = hash_block(b.address, data[b.address : b.address + b.length])
            if local_h != b.sha256:
                bad.append(b.block_id)
                print(f"  HASH MISMATCH block {b.block_id:2d} (0x{b.address:06X})", flush=True)
        if bad:
            print(f"ERROR: {len(bad)} block(s) failed SHA-256 verification: {bad}", file=sys.stderr)
            return 2

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)
        print(f"28/28 block SHA-256 hashes verified OK! Saved full dump -> {out_path}", flush=True)
        if args.reset:
            f.reset_ecu()
        else:
            print("Run `python -m e78flash reset` or power-cycle the ECU to exit SRAM kernel.", flush=True)
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    img_path = Path(args.image)
    image = img_path.read_bytes()
    if len(image) != FLASH_SIZE:
        print(f"ERROR: {img_path} is {len(image)} bytes (expected {FLASH_SIZE} bytes / 3 MiB)", file=sys.stderr)
        return 2

    block_names = {bid: name for bid, _, _, name in FLASH_BLOCKS}
    with _open_transport(args) as tr:
        f = E78Flasher(tr)
        print(f"Battery Voltage: {f.vbatt_v():.2f} V", flush=True)
        kbar = _ProgressBar("Kernel upload", unit="KiB")
        try:
            f.boot_kernel(Path(args.kernel), progress=kbar.update)
        finally:
            kbar.finish()
        ibar = _ProgressBar("Block hashes", unit="blocks")
        try:
            inv = f.inventory(progress=ibar.update)
        finally:
            ibar.finish()
        diffs = f.diff_image(image, inv=inv)
        n_changed = sum(1 for _, _, ch in diffs if ch)
        print(f"Comparing {img_path} against live ECU ({n_changed}/28 blocks differ):")
        for b, want, changed in diffs:
            if not changed and not args.all:
                continue
            tag = "DIFF" if changed else "SAME"
            prot = ""
            if b.block_id in BOOTLOADER_BLOCK_IDS:
                prot = " [BOOTLOADER]"
            elif b.block_id in NVRAM_BLOCK_IDS:
                prot = " [NVRAM/IMMO]"
            print(
                f"  [{tag}] blk {b.block_id:2d} ({block_names.get(b.block_id, '?'):12s}) "
                f"0x{b.address:06X}..0x{b.address + b.length - 1:06X}{prot} "
                f"ecu={b.sha256.hex()[:12]} file={want.hex()[:12]}"
            )
    return 0


def cmd_write(args: argparse.Namespace) -> int:
    img_path = Path(args.image)
    image = img_path.read_bytes()
    if len(image) != FLASH_SIZE:
        print(f"ERROR: {img_path} is {len(image)} bytes (expected {FLASH_SIZE} bytes / 3 MiB)", file=sys.stderr)
        return 2

    with _open_transport(args) as tr:
        f = E78Flasher(tr)
        kbar = _ProgressBar("Kernel upload", unit="KiB")
        try:
            f.boot_kernel(Path(args.kernel), progress=kbar.update)
        finally:
            kbar.finish()

        if args.save_shadow:
            shadow = f.read_shadow()
            sp = Path(args.save_shadow)
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_bytes(shadow)
            print(f"Saved pre-flash Shadow Flash -> {sp}")
            print(_fmt_shadow_summary(shadow))

        dry_run = not args.yes
        if dry_run:
            print("=== DRY RUN (pass --yes to actually erase & program flash) ===")

        active_bars: dict[int, _ProgressBar] = {}

        def on_block_progress(bid: int, done: int, total: int) -> None:
            bar = active_bars.get(bid)
            if bar is None:
                bar = _ProgressBar(f"Write blk {bid:02d}", unit="KiB")
                active_bars[bid] = bar
            bar.update(done, total)

        try:
            f.write_image(
                image,
                clone_nvram=args.clone_nvram,
                allow_bootloader=args.allow_bootloader,
                min_vbatt_v=0.0 if args.ignore_vbatt else args.min_vbatt,
                dry_run=dry_run,
                block_progress=on_block_progress,
            )
        finally:
            for bar in active_bars.values():
                bar.finish()

        if args.reset and not dry_run:
            f.reset_ecu()
    return 0


def cmd_reset(args: argparse.Namespace) -> int:
    with _open_transport(args) as tr:
        f = E78Flasher(tr)
        print(f"Battery Voltage: {f.vbatt_v():.2f} V", flush=True)
        osid = f.reset_ecu()
        if osid is None:
            return 1
        vin = f.read_vin()
        if vin:
            print(f"VIN (1A 90)    : {vin}")
    return 0


def cmd_bam_verify(args: argparse.Namespace) -> int:
    if args.shadow:
        shadow = Path(args.shadow).read_bytes()
        if len(shadow) != SHADOW_SIZE:
            print(f"ERROR: {args.shadow} is {len(shadow)} bytes (expected {SHADOW_SIZE} bytes)", file=sys.stderr)
            return 2
        password = shadow[0x1D8:0x1E0]
        print(f"Loaded Shadow Flash: {args.shadow}")
        print(_fmt_shadow_summary(shadow))
    else:
        cleaned = args.password.replace(" ", "").replace("-", "").replace(":", "")
        try:
            password = bytes.fromhex(cleaned)
        except ValueError:
            print(f"ERROR: Invalid hex password: {args.password!r}", file=sys.stderr)
            return 2
        if len(password) != 8:
            print(f"ERROR: BAM password must be 8 bytes (16 hex chars), got {len(password)} bytes", file=sys.stderr)
            return 2

    if args.bam_baud == "auto":
        bauds = [200000, 500000, 250000, 125000, 100000]
    else:
        bauds = [int(args.bam_baud)]

    for baud in bauds:
        print(f"\nTrying MPC5566 BAM FlexCAN @ {baud} bps...", flush=True)
        try:
            with E78IsoTpTransport(
                rx_id=None,
                baud=baud,
                stmin_floor_ms=args.stmin_floor,
                dll_path=args.dll,
            ) as tr:
                print(f"  Battery Voltage    : {tr.vbatt_mv() / 1000.0:.2f} V", flush=True)
                responded, accepted = verify_bam_password(tr, password, timeout_ms=args.timeout_ms)
                if accepted:
                    print(
                        f"\nSUCCESS: MPC5566 BAM ACCEPTED password {password.hex(' ').upper()} @ {baud} bps!\n"
                        "Nothing was written to flash or executed. Power-cycle after removing boot resistor/bridge."
                    )
                    return 0
                if responded:
                    print(
                        f"\nFAILED: BAM responded on 0x001 @ {baud} bps, but did NOT echo 0x002.\n"
                        "Password was rejected (or the external watchdog reset the ECU mid-handshake).",
                        file=sys.stderr,
                    )
                    return 1
        except TransportError as exc:
            print(f"  Skipping {baud} bps ({exc})")

    print(
        "\nNO BAM RESPONSE on any tested baud rate. Check that:\n"
        "  1. Power was cycled AFTER connecting the E78 BAM boot resistor & bridge\n"
        "  2. 12 V bench power + GND + CAN-H / CAN-L are connected\n"
        "  3. The stock OS is NOT running (in BAM mode 0x7E0 stays silent)",
        file=sys.stderr,
    )
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m e78flash",
        description="GM ACDelco E78 (MPC5566) full flash reader/writer via SAE J2534 + KernelMPC5566",
    )
    p.add_argument("--baud", type=int, default=500000, help="CAN baud rate (default: 500000)")
    p.add_argument("--stmin-floor", type=int, default=0, help="Minimum ISO-TP CF delay in ms (default: 0)")
    p.add_argument("--dll", default=None, help="Path to 32-bit J2534 PassThru DLL (auto-discovered if omitted)")
    p.add_argument("--kernel", default=str(DEFAULT_KERNEL_PATH), help=f"Path to Kernel-E78.bin (default: {DEFAULT_KERNEL_PATH})")

    sub = p.add_subparsers(dest="cmd", required=True)

    sfk = sub.add_parser("fetch-kernel", help="Download latest official Kernel-E78.bin from FL0WL0W/KernelMPC5566")
    sfk.add_argument("--output", default=str(DEFAULT_KERNEL_PATH), help="Destination path (default: ./Kernel-E78.bin)")
    sfk.set_defaults(func=cmd_fetch_kernel)

    sp = sub.add_parser("probe", help="Read-only check: VBATT, OSID, VIN, 27 01 seed & computed key")
    sp.set_defaults(func=cmd_probe)

    su = sub.add_parser("unlock", help="Test Level 1 security unlock (27 01 -> 27 02) only")
    su.set_defaults(func=cmd_unlock)

    sd = sub.add_parser("dump", help="Boot kernel, dump 1 KiB Shadow Flash + full 3 MiB flash with SHA-256 verify")
    sd.add_argument("output", help="Output path for 3 MiB .bin dump")
    sd.add_argument("--shadow", default=None, help="Output path for 1 KiB Shadow Flash (default: <output>.shadow.bin)")
    sd.add_argument("--reset", action="store_true", help="Exit kernel and software-reboot ECU to normal OS after dump")
    sd.set_defaults(func=cmd_dump)

    sf = sub.add_parser("diff", help="Boot kernel and compare a 3 MiB .bin against live ECU block SHA-256 hashes")
    sf.add_argument("image", help="3 MiB .bin image to compare")
    sf.add_argument("--all", action="store_true", help="Show unchanged blocks too")
    sf.set_defaults(func=cmd_diff)

    sw = sub.add_parser("write", help="Diff-flash changed physical blocks of a 3 MiB .bin image (dry-run unless --yes)")
    sw.add_argument("image", help="3 MiB .bin image to flash")
    sw.add_argument("--clone-nvram", action="store_true", help="Also write NVRAM/Emulated EEPROM blocks 0 & 3 (for full ECU cloning)")
    sw.add_argument("--allow-bootloader", action="store_true", help="DANGEROUS: also allow overwriting bootloader blocks 1 & 2")
    sw.add_argument("--min-vbatt", type=float, default=11.8, help="Minimum battery voltage in V (default: 11.8)")
    sw.add_argument("--ignore-vbatt", action="store_true", help="Skip minimum battery voltage check")
    sw.add_argument("--save-shadow", default=None, help="Save pre-flash 1 KiB Shadow Flash to this path before writing")
    sw.add_argument("--reset", action="store_true", help="Exit kernel and software-reboot ECU to normal OS after flashing")
    sw.add_argument("--yes", action="store_true", help="Actually perform flash erase & write (without --yes, only shows dry-run plan)")
    sw.set_defaults(func=cmd_write)

    sr = sub.add_parser("reset", help="Exit KernelMPC5566 (10 02) and software-reboot ECU into normal OS (GMLAN 0x20)")
    sr.set_defaults(func=cmd_reset)

    sb = sub.add_parser(
        "bam-verify",
        help="Non-destructively verify a 64-bit MPC5566 BAM FlexCAN password (requires ECU booted in BAM mode)",
    )
    src = sb.add_mutually_exclusive_group(required=True)
    src.add_argument("--shadow", help="Path to 1 KiB .shadow.bin dump (reads NVPWD from 0x00FFFDD8)")
    src.add_argument("--password", help="64-bit BAM password as 16 hex chars (e.g. FEEDFACECAFEBEEF)")
    sb.add_argument(
        "--bam-baud",
        default="auto",
        help="BAM FlexCAN baud rate in bps or 'auto' (default: auto, tries 200000 first)",
    )
    sb.add_argument("--timeout-ms", type=int, default=400, help="BAM frame echo timeout in ms (default: 400)")
    sb.set_defaults(func=cmd_bam_verify)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
