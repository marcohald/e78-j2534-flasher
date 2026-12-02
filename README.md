# e78-j2534-flasher

A zero-dependency Python + 32-bit Windows SAE J2534 flasher for **GM ACDelco E78 (Freescale/NXP MPC5566)** ECUs over standard 500 kbps HS-CAN (`0x7E0` / `0x7E8`).

It boots [FL0WL0W/KernelMPC5566](https://github.com/FL0WL0W/KernelMPC5566) into ECU SRAM through the stock E78 bootloader over CAN (bench or OBD-II) — no ECU opening, no BDM/JTAG soldering, and no custom microcontroller required — using any standard 32-bit Windows J2534 PassThru interface (such as Bosch MDI / MDI2, Scanmatik 2 Pro, Mongoose, Tactrix OpenPort 2.0, etc.).

## Credits & Upstream Projects

This project builds directly on the open-source research, SRAM kernel, and flashing protocol created by **FL0WL0W**:

- **[FL0WL0W/KernelMPC5566](https://github.com/FL0WL0W/KernelMPC5566)** (GPL-3.0) — The PowerPC Book-E SRAM kernel (`Kernel-E78.bin`) executed at `0x40014000` on the MPC5566. Exposes UDS services for 1 KiB Shadow Flash read, 28-block SHA-256 inventory, full 3 MiB flash upload, physical block erase, and 8-byte aligned flash programming while servicing the MPC5566 core and external `ON20845-007` watchdogs.
- **[FL0WL0W/ESP32-ECU-Flasher](https://github.com/FL0WL0W/ESP32-ECU-Flasher)** (GPL-3.0) — The reference ESP32 host implementation for GM E78 Level 1 seed-key algorithms (2-byte GMLAN `0xDB` and 5-byte SHA-256/AES-128-ECB), stock bootloader handoff (`27 01/02` → `28` → `10 02` → `A5 01` → `A5 03`), and descending-chunk SRAM kernel upload/execute (`34`/`36`).

## Features

- **Full 3 MiB Internal Flash read & diff-write** (`0x000000..0x2FFFFF`) with per-block SHA-256 verification across all 28 physical MPC5566 flash blocks.
- **1 KiB Shadow Flash dump** (`0x00FFFC00..0x00FFFFFF`), automatically displaying the 64-bit `NVPWD` / BAM censorship password (`0x00FFFDD8`) and `NVSC` censorship control word (`0x00FFFDE0`).
- **Both E78 Level 1 seed-key variants built in (pure Python, zero third-party packages):**
  - 2-byte GMLAN algorithm `0xDB` (earlier E78 ECUs, ~2011–2016)
  - 5-byte iterated SHA-256 + FIPS-197 AES-128-ECB (later E78 ECUs, ~2017+)
- **Safety guardrails by default:**
  - `write` runs in **dry-run mode** unless `--yes` is passed.
  - **Bootloader blocks 1 & 2 (`0x004000..0x01BFFF`) are protected** unless `--allow-bootloader` is explicitly supplied.
  - **NVRAM / Emulated EEPROM (VIN, immobilizer, PIN, mileage) blocks 0 & 3** are protected by default and only written when `--clone-nvram` is passed for full ECU cloning.
  - **Minimum battery voltage check** (default `>= 11.8 V` via J2534 `READ_VBATT`) before erasing or writing.
  - Handles MPC5566 non-ECC 32-byte holes (`0x003FE0..0x003FFF` and `0x01FFE0..0x01FFFF`) identically to `KernelMPC5566` so block SHA-256 hashes match cleanly.
- **Universal 32-bit J2534 bridge (`bridge/e78flash_bridge.exe`):** Compiled from C# using the built-in Windows .NET Framework `csc.exe`. Dynamically loads any 32-bit PassThru DLL via `--dll=<path>` or auto-discovers registered drivers from `HKLM\SOFTWARE\PassThruSupport.04.04`.

## Architecture

```text
Python CLI (64-bit or 32-bit)         32-bit x86 Helper                 Vehicle / Bench
┌────────────────────────────┐   stdin/stdout   ┌───────────────────┐   500 kbps HS-CAN   ┌──────────────────────┐
│ e78flash/                  │ ───────────────► │ e78flash_bridge   │ ──────────────────► │ GM ACDelco E78       │
│  seedkey.py  (2B & 5B L1)  │                  │  LoadLibraryEx    │   0x7E0 / 0x7E8     │  MPC5566 (3 MiB)     │
│  protocol.py (UDS + diff)  │ ◄─────────────── │  Raw CAN + ISO-TP │ ◄────────────────── │  Stock Bootloader -> │
│  transport.py              │   line protocol  │  (J2534 04.04)    │                     │  Kernel-E78 @ SRAM   │
└────────────────────────────┘                  └───────────────────┘                     └──────────────────────┘
```

Most Windows J2534 vendor drivers (including Bosch MDI `BVTX4J32.dll`) ship as 32-bit DLLs and cannot be loaded directly into 64-bit Python. Running a lightweight x86 C# bridge process keeps the Python code clean and portable while handling ISO-TP framing, flow control, and `READ_VBATT` directly against the J2534 API.

## Requirements

- **OS:** Windows (with built-in .NET Framework 4.x `csc.exe` to compile the 32-bit bridge)
- **Python:** 3.10+ (standard library only — no `pip` dependencies required)
- **Hardware:** Any 32-bit Windows SAE J2534 PassThru adapter with CAN support (e.g. Bosch MDI / MDI2, Scanmatik 2 Pro) and a **stable 12.5 V – 13.8 V power supply**

## Quick Start

### 1. Build the 32-bit J2534 bridge

```powershell
.\build_bridge.ps1
```

This compiles `bridge\e78flash_bridge.cs` into `bridge\e78flash_bridge.exe` (`-platform:x86`).

### 2. Fetch the official `Kernel-E78.bin`

```powershell
python -m e78flash fetch-kernel
```

This downloads the latest `Kernel-E78.bin` release asset from [FL0WL0W/KernelMPC5566](https://github.com/FL0WL0W/KernelMPC5566/releases) into `./Kernel-E78.bin`. (You can also pass `--kernel <path>` to any command.)

### 3. Run offline self-tests (no ECU required)

```powershell
python tests\test_offline.py
```

### 4. Probe a connected ECU (read-only)

```powershell
python -m e78flash probe
```

If you have multiple J2534 drivers installed, select a specific 32-bit DLL explicitly:

```powershell
python -m e78flash --dll "C:\Program Files (x86)\GM MDI Software\Products\MDI\Dynamic Link Libraries\BVTX4J32.dll" probe
```

`probe` reads battery voltage, OSID (`1A C9`), VIN (`1A 90`), requests a Level 1 seed (`27 01`), and prints the computed Level 1 key without unlocking or altering ECU state.

### 5. Full backup (always do this first!)

```powershell
python -m e78flash dump backup-ecu.bin
```

This unlocks Level 1 security, uploads `Kernel-E78.bin` to SRAM (`0x40014000`), saves:
- `backup-ecu.shadow.bin` (1 KiB Shadow Flash, including BAM password `NVPWD`)
- `backup-ecu.bin` (3 MiB internal flash), verified against all 28 on-ECU SHA-256 block hashes.

> **Tip:** Pass `--reset` to `dump` or `write` (or run `python -m e78flash reset` afterwards) to exit the volatile SRAM kernel via `10 02` and software-reboot cleanly back into normal application mode via GMLAN `0x20` — no fuse pull or battery disconnect needed.

### 6. Diff and flash a 3 MiB image

Inspect which of the 28 physical blocks differ between a file and the live ECU:

```powershell
python -m e78flash diff modified.bin
```

Preview the flash plan (dry-run — erases and writes nothing):

```powershell
python -m e78flash write modified.bin
```

Flash only changed calibration & OS blocks (leaves bootloader blocks 1–2 and NVRAM/immobilizer blocks 0 & 3 untouched) and automatically reboot back to normal OS:

```powershell
python -m e78flash write modified.bin --save-shadow pre-flash.shadow.bin --reset --yes
```

Full ECU clone (also overwrites NVRAM/immobilizer blocks 0 & 3; still protects bootloader blocks 1–2):

```powershell
python -m e78flash write donor-source.bin --clone-nvram --save-shadow donor-before.shadow.bin --reset --yes
```

Or reboot back to normal OS manually at any time:

```powershell
python -m e78flash reset
```

### 7. Optional: Verify 64-bit BAM Recovery Password (`bam-verify`)

If your ECU is opened and wired into **MPC5566 BAM (Boot Assist Module) FlexCAN serial boot mode** (boot resistor + bridge per your E78 hardware diagram), you can non-destructively verify that the 64-bit `NVPWD` password dumped from Shadow Flash (`0x00FFFDD8`) is actually accepted by the MPC5566 silicon ROM:

1. **Power OFF** the ECU, place your E78 BAM boot resistor (typically `200 Ω` on `RSTCFG`/`BOOTCFG`) and bridge, then **power ON** 12 V bench power + CAN-H / CAN-L.
2. Run `bam-verify` using either your saved `.shadow.bin` file or the 16-hex-char password directly:

```powershell
python -m e78flash bam-verify --shadow backup-ecu.shadow.bin
# or:
python -m e78flash bam-verify --password FEEDFACECAFEBEEF
```

**How it works (100% read-only / zero flash risk):**
- Connects over raw CAN at `200 kbps` (MPC5566 BAM FlexCAN rate on an 8 MHz crystal, `f_osc / 40`, with automatic fallback across `500 / 250 / 125 / 100 kbps`).
- Sends CAN ID `0x011` with the 8-byte `NVPWD` password and checks for the `0x001` echo.
- Sends CAN ID `0x012` with a probe SRAM header (`40 00 00 00 00 00 00 08`) and checks for the `0x002` echo. MPC5566 BAM **always** echoes `0x001`, but **only** echoes `0x002` if the password matches silicon `NVPWD`. No `0x013` code payload is sent and nothing executes or touches flash.
- **Power OFF**, remove the resistor and bridge, and power back ON to return to normal operation.

## MPC5566 Physical Flash Block Map (3 MiB)

| Block ID | Address Range | Size | Region | Default `write` Policy |
|---:|---|---:|---|---|
| `0` | `0x000000..0x003FFF` | 16 KiB | NVRAM / Emulated EEPROM (`nvram0`, ECC hole `0x003FE0..0x003FFF`) | Protected (use `--clone-nvram`) |
| `1` | `0x004000..0x00FFFF` | 48 KiB | Bootloader (`bootloader1`) | Protected (use `--allow-bootloader`) |
| `2` | `0x010000..0x01BFFF` | 48 KiB | Bootloader (`bootloader2`) | Protected (use `--allow-bootloader`) |
| `3` | `0x01C000..0x01FFFF` | 16 KiB | NVRAM / Emulated EEPROM (`nvram1`, ECC hole `0x01FFE0..0x01FFFF`) | Protected (use `--clone-nvram`) |
| `4` | `0x020000..0x02FFFF` | 64 KiB | Calibration (`cal_seg1_4`) | Diff-flashed |
| `5` | `0x030000..0x03FFFF` | 64 KiB | Calibration (`cal_seg4_5`) | Diff-flashed |
| `6` | `0x040000..0x05FFFF` | 128 KiB | Calibration (`cal_seg5_a`) | Diff-flashed |
| `7` | `0x060000..0x07FFFF` | 128 KiB | Calibration (`cal_seg5_b`) | Diff-flashed |
| `8..27` | `0x080000..0x2FFFFF` | 20 × 128 KiB | OS & Calibration (`os_00..os_19`) | Diff-flashed |

## Safety Warnings

- **Use at your own risk.** Flashing an ECU can permanently brick it if power is lost during an erase/program cycle or if an incompatible image is written.
- **Always dump and keep both the 3 MiB backup and the 1 KiB `.shadow.bin` file** before writing anything.
- **Never overwrite bootloader blocks (`--allow-bootloader`)** unless you know both ECUs share identical hardware and boot ROM compatibility. If bootloader blocks 1–2 are corrupted, CAN recovery is lost and JTAG/BAM recovery is required (for which the saved `NVPWD` in `.shadow.bin` is critical).
- **Match E78 hardware generations when cloning** (for example, `HW 12639237 / 86AA` vs. `HW 12647136 / 86AB` use different hardware revisions and should not be cross-flashed blindly).
- **Maintain clean, stable power (`>= 12.5 V`)** on a bench supply or battery charger throughout flashing.

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — matching both [FL0WL0W/KernelMPC5566](https://github.com/FL0WL0W/KernelMPC5566) and [FL0WL0W/ESP32-ECU-Flasher](https://github.com/FL0WL0W/ESP32-ECU-Flasher). See [LICENSE](LICENSE) for the full text.
