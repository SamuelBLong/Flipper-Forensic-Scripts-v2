# Flipper Zero / Momentum Forensic Suite (BadUSB_MSC)

## ⚠️ Scope and authorization

**Authorized digital-forensics use only.** These tools perform keystroke
injection and live collection on a running Windows host. Use them **only** on
systems you own or are explicitly authorized to examine under a warrant,
written consent, or other lawful authority. You are responsible for operating
within the law and the terms of your engagement.

- **Intended scope:** authorized incident response, DFIR lab work, and
  consented triage of Windows endpoints.
- **Out of scope:** any access to systems without authorization. Unauthorized
  use may violate computer-misuse, wiretap, and privacy laws.
- Keystroke injection alters **volatile memory**; capture RAM first when the
  examination depends on a faithful memory image.
- Collection **fails closed**: if the `BADUSBMSC` evidence volume is not
  present, the scripts write nothing to the host disk.

Provided **as is**, without warranty, under the [MIT License](LICENSE).

These BadUSB payloads collect live Windows triage data and write it **only** to the **BadUSB_MSC** composite volume labeled `BADUSBMSC`. The Flipper types a **keyboard** payload while that virtual disk is already mounted by the [BadUSB_MSC](https://github.com/ZombieDolphin/BadUSB_MSC) FAP (true Twin Duck: HID + MSC at once). The scripts do **not** use `MASS_STORAGE_MOUNT`, `MASS_STORAGE_UMOUNT`, or Hak5 `ATTACKMODE`.

If Windows never assigns a letter to a volume explicitly labeled `BADUSBMSC` (checked via `[IO.DriveInfo]::GetDrives()` first, then `Get-Volume -FileSystemLabel`, then `Win32_LogicalDisk.VolumeName`, never matching `$env:SystemDrive`), the scripts **fail closed** and write nothing on the host disk.

This suite ships a prebuilt **32 MiB** BadUSB_MSC FAP (`badusb_msc_32mib.fap`) and a matching `drive_32mib.img.gz` (both on the [Releases](../../releases) page). With that FAP installed the `BADUSBMSC` volume is about **32 MiB FAT**. The *stock/upstream* BadUSB_MSC FAP defaults to only about **8 MiB** — if you run that one instead, keep collections small (see **Image size** below). Prefer BitLocker-only or a single module over a full `00` run when space is tight on a small image.

Keystroke injection still changes **volatile memory**. Capture RAM first when the exam depends on a faithful memory image.

## How to use (BadUSB_MSC Twin Duck)

1. Install `badusb_msc.fap` on the Flipper (API-matched to your firmware) at `SD Card/apps/USB/badusb_msc.fap`.
2. Copy the `.txt` BadUSB payloads from this folder onto the Flipper SD card, for example:

   `SD Card / badusb / Forensic / Win / forensic_suite /`

   The BadUSB_MSC app reads scripts from the usual `badusb` folder.
3. **One-time lab step (required for `00`–`07` and `bitlocker_keys_exfil.txt`):** copy this suite’s entire `payloads\` folder to the root of the `BADUSBMSC` volume so you have `BADUSBMSC:\payloads\00_forensic_triage_all.ps1` through `07_time_skew.ps1` **and** `bitlocker_keys_exfil.ps1`. Do this on a lab machine: launch **Apps → USB → BadUSB MSC**, wait for the Windows letter, copy the folder, **safely eject** `BADUSBMSC`, then close the app so `drive.img` is saved. After that, field runs can use the matching `.txt` payload from inside the app. Copy by the Windows volume (long filenames). Do not rely on the SD `apps_data/badusb_msc/files/` 8.3 mirror for these names.

   If `payloads\` is missing on the volume, those launchers **fail closed** and write nothing (this is why a time-skew or BitLocker run can finish with no files). `bitlocker_keys_display.txt` does not need `payloads\`.
4. On the unlocked Windows exam host, open **Apps → USB → BadUSB MSC**. Leave it running. Wait until Windows shows a volume labeled **BADUSBMSC** and a drive letter (first launch may show “Installing disk…” while it creates `apps_data/badusb_msc/drive.img`).
5. In the **BadUSB_MSC app**, set **Config → Keyboard Layout** to the target layout, then run a payload (`00` for full triage, `01`–`07` for one module, or `bitlocker_keys_exfil.txt` for BitLocker keys).
6. Approve UAC if prompted (`ALT y` is sent on an English prompt). An elevated PowerShell window stays visible and waits up to **150 seconds** for the `BADUSBMSC` volume (it is usually already present).
7. When the script finishes, **safely eject `BADUSBMSC`** on Windows, *then* close the app or unplug. Copy off:

   `Evidence\<ComputerName>_<MM-dd-yyyy_HH-mm-ss>\`

8. After a clean exit, hash the authoritative image `SD Card/apps_data/badusb_msc/drive.img` (and the optional `files/` mirror if you use it). Treat both as read-only evidence. Do not alter case data on the volume after hashing.

`bitlocker_keys_display.txt` writes no files; use it only as a photographic fallback. It can run from stock BadUSB or from BadUSB_MSC.

## Contents

| File | Purpose |
| --- | --- |
| `00_forensic_triage_all.txt` | One-button run: elevate once, collect every module onto `BADUSBMSC` |
| `01_bitlocker_keys.txt` | `manage-bde -status` and protectors for all drive letters |
| `02_system_triage.txt` | systeminfo, whoami, users, admins, network, shares, schtasks, services |
| `03_process_network.txt` | Get-Process, Get-NetTCPConnection, tasklist /v, arp -a |
| `04_browser_paths.txt` | Existence and top-level paths for Chrome / Edge / Firefox / Brave (and a few others). Directory listing only; browser databases are not opened or copied |
| `05_usb_pnp_history.txt` | Read-only `reg query` of USBSTOR, USB, and MountedDevices |
| `06_crypto_hints.txt` | Services/processes matching BitLocker, VeraCrypt, TrueCrypt, KeePass, 1Password, LastPass, DiskCryptor; manage-bde status; quick listing of `.hc` / `.vc` / `.tc` / `.kdbx` |
| `07_time_skew.txt` | Get-Date, TimeZoneInfo, tzutil, w32tm status/source/configuration |
| `bitlocker_keys_exfil.txt` | Short launcher for BitLocker keys. Runs `payloads\bitlocker_keys_exfil.ps1`, or `payloads\01_bitlocker_keys.ps1` if that file is missing |
| `bitlocker_keys_display.txt` | Display BitLocker status and protectors in an elevated window for a photograph. No file writes. Window stays open 5 minutes |
| `payloads\` | Copy once onto the `BADUSBMSC` virtual disk. Required by `00`–`07` and `bitlocker_keys_exfil.txt` |
| `src\*.ps1` | Reviewed PowerShell sources that actually collect the data (includes the BitLocker collector) |
| `src\launchers\*.ps1` | Short launchers encoded into the `00`–`07` and `bitlocker_keys_exfil.txt` payloads (kept under ~3000-character command lines) |
| `build_payloads.py` | Regenerates the BadUSB `.txt` files, launchers, and the loose `payloads\` folder |
| `evidence.img` | Optional / legacy 16 MiB MBR + FAT32 image labeled `EVIDENCE`. **Not** used by BadUSB_MSC (that app uses its own `drive.img` labeled `BADUSBMSC` — ~32 MiB with this suite's FAP, ~8 MiB stock) |
| `create_evidence_img.py` | Optional / legacy: regenerates `evidence.img` |
| `attackmode\` | Retired. HID-only parent payloads replace these |

Older `08_msc_mount_test*.txt` scripts are removed. Stock Momentum `MASS_STORAGE_MOUNT` is not part of this workflow.

## Binary assets (Releases, not git)

Large binaries are **not** tracked in git. They are published on the repository's
[Releases](../../releases) page, each with a published SHA256 so you can verify integrity:

| Asset | Purpose |
| --- | --- |
| `badusb_msc_32mib.fap` | Prebuilt BadUSB_MSC FAP that presents a 32 MiB `BADUSBMSC` volume |
| `drive_32mib.img.gz` | Gzipped 32 MiB FAT `drive.img` for that FAP |
| `evidence.img` | Optional / legacy 16 MiB `EVIDENCE` image (see below) |

Download the asset you need from the latest release and verify its SHA256 before use.
`evidence.img` can also be regenerated locally with `create_evidence_img.py`.

## Verifying the repository

`SHA256SUMS` lists the SHA256 of every tracked file except itself. Check a clone or a
downloaded source archive with `sha256sum -c SHA256SUMS`. After changing any tracked
file, regenerate it with `python3 tools/sha256sums.py`; the `checksums` CI job fails
if it is stale. `.gitattributes` turns off line-ending conversion so the hashes match
on Windows checkouts too.

## Why the collectors live on the virtual disk (and why plain DuckyScript is used)

Typing full multi-module collectors over HID is slow and fragile, and opaque `-EncodedCommand` / Base64 blobs are hard to audit and easy for composite HID+MSC typing to mangle. Instead, every `.txt` payload in this repository is **100% plain DuckyScript** (no `-EncodedCommand` anywhere), paced conservatively for reliability:

- `DEFAULT_STRING_DELAY 25` inserts a 25 ms delay between **every single character** and engages BadUSB_MSC's non-blocking thread path so USB mass-storage activity does not drop keystrokes.
- `DEFAULT_DELAY 150` pauses 150 ms between every DuckyScript command.
- Long plain-text statements are split into ≤ 44-character `STRING` chunks with `DELAY 150` pauses, explicit `SPACE` commands across whitespace splits (safe against `furi_string_trim`), and `DELAY 400` before `ENTER`.

The `00`–`07` and `bitlocker_keys_exfil.txt` payloads type a short plain-text PowerShell launcher that waits **up to 150 seconds** for a volume explicitly labeled `BADUSBMSC` (via `[IO.DriveInfo]::GetDrives()` first, then `Get-Volume -FileSystemLabel`, then `Win32_LogicalDisk.VolumeName`) containing `payloads\<script>.ps1` (or the script at the volume root). It then runs that reviewed script and writes output back to `BADUSBMSC:\Evidence\...` (including a GPO `ExecutionPolicy` fallback that still passes `-ScriptPath` for manifest hashing). Nothing is staged on the host disk.

`bitlocker_keys_display.txt` is the display-only exception: it types plain DuckyScript statements directly into an elevated PowerShell window with no file writes, checks elevation, skips the 45-second MSC wait, and prints a **Recovery Password Summary** at the bottom of the screen for photographic capture.

## Image size

This suite ships a **32 MiB** FAP (`badusb_msc_32mib.fap`) and its `drive_32mib.img.gz`, so the `BADUSBMSC` volume is about **32 MiB**. The *stock/upstream* BadUSB_MSC FAP is only about **8 MiB**. Each command output is truncated at 4,000,000 characters (about 4 MB) per file, and every command run is logged to `commands.log` in the module folder. A full `00` run can still exhaust the disk on the 8 MiB stock image (large `schtasks`, services, or USB registry dumps), and a very large host can approach even 32 MiB. If a write fails, eject, copy off whatever landed under `Evidence\`, clear space, and rerun individual modules. Prefer `bitlocker_keys_exfil.txt` or `01`–`07` one at a time. Copy evidence off and empty `Evidence\` between hosts or large runs.

## Building a different-sized image

The volume size is a **BadUSB_MSC FAP / image-creation setting**, not something these `.txt` payloads control. This repo already provides a 32 MiB build; to go larger (for example 64 MiB, or more if the SD and the app allow it), the FAP has to be rebuilt to create a bigger disk and a matching `drive.img` built to the size the FAP expects. Do **not** replace `apps_data/badusb_msc/drive.img` with this suite’s legacy 16 MiB `evidence.img` (wrong size and label; the FAP rejects a mismatched image). After any larger image is installed, these same payloads still resolve the volume by the `BADUSBMSC` label.

## RAM-first workflow

1. Photograph / note the scene, screen, and clock.
2. If a live memory capture is required, **acquire RAM first** (your usual tool and write destination). Do not run these payloads before that capture.
3. Launch **BadUSB MSC** so `BADUSBMSC` is mounted, then run a payload (`00` for a full triage, or an individual module).
4. Safely eject `BADUSBMSC`, close the app, then copy `Evidence\...` off the volume or from `drive.img` on an examiner workstation. Hash `drive.img`.
5. Document in the case notes that BadUSB_MSC (composite HID+MSC) and an elevated PowerShell session ran after the RAM capture, that the write destination was the volume labeled `BADUSBMSC`, and the time that happened.

Do not use these scripts to “prepare” a phone or to change host isolation settings. They are Windows live-collection helpers only.

## Flipper setup

Firmware: **Momentum** (this suite was tested against the BadUSB_MSC FAP built for mntm-012 / API 87.1). A different firmware API needs a rebuild of the FAP. The `.txt` payloads themselves are HID-only and do not depend on a Flipper mount command.

1. Copy the `.txt` files from this folder onto the Flipper SD card (the path can be `badusb/Forensic/Win/forensic_suite/` or any BadUSB folder the app can see).
2. Use a US English keyboard layout on the target, and an English UAC prompt. Confirmation is `ALT y`.
3. The operator account must be allowed to elevate (local admin). BitLocker protector recovery and some registry views will be incomplete without elevation.
4. Keep the Flipper plugged in, with **BadUSB MSC** open, until collection finishes and you have ejected the volume. Closing the app or unplugging before eject can corrupt the image.

The FAP is a v0.1 community app. Prove it on a lab host before live triage. A larger disk requires a matching FAP / `drive.img` rebuild, not a change to these `.txt` files.

## How to run

### One-button full triage

1. Confirm the entire `payloads\` folder is already on `BADUSBMSC` from the one-time lab copy (including `00_forensic_triage_all.ps1`).
2. On the logged-in, unlocked Windows host, launch **BadUSB MSC** and wait for the `BADUSBMSC` letter.
3. In the app, open `00_forensic_triage_all.txt` and run it.
4. Approve UAC (`ALT y` is sent automatically on an English prompt; be ready to confirm if the layout or timing misses).
5. An elevated PowerShell window stays visible. It waits up to 150 seconds for the `BADUSBMSC` volume and `payloads\00_forensic_triage_all.ps1`, then collects every module.
6. When `DONE.txt` appears (or the window finishes), safely eject `BADUSBMSC`, close the app, and collect:

   `Evidence\<ComputerName>_<MM-dd-yyyy_HH-mm-ss>\`

   Subfolders:

   - `Bitlocker_Key_Recovery\`
   - `System_Triage\`
   - `Process_Network\`
   - `Browser_Paths\`
   - `USB_PnP_History\`
   - `Crypto_Hints\`
   - `Time_Skew\`

   `DONE.txt` at the session root means the all-in-one script finished and flushed for five seconds.
   `manifest.json` next to it records the host, UTC start and finish, the suite version, the SHA256 of the script that ran, and the SHA256 and size of every output file. Verify a copy later by re-hashing each listed `path` and comparing. If the manifest could not be written, `manifest_error.txt` says why; collection is never stopped by it.

### Individual modules (`01`–`07`)

Run `01_...` through `07_...` the same way when you only need one collection. Each still elevates, waits for `payloads\` on `BADUSBMSC`, writes `Evidence\<ComputerName>_<stamp>\<Module>\`, and writes `DONE.txt` in that module folder. These launchers fail closed if the volume has no matching `payloads\` script — that is the usual reason a module such as time skew finishes with no files on `BADUSBMSC`.

### BitLocker exfil (`bitlocker_keys_exfil.txt`)

Use this when you only need BitLocker keys written to `BADUSBMSC`. It is a **short launcher**, not an embedded collector (the old long EncodedCommand was mistyped over HID and raised a PowerShell parse error). After the one-time lab copy of `payloads\`, it elevates, waits up to **150 seconds** for a volume labeled `BADUSBMSC`, and runs `payloads\bitlocker_keys_exfil.ps1` if present, otherwise `payloads\01_bitlocker_keys.ps1`. Output is:

`Evidence\<ComputerName>_MM-dd-yyyy_HH-mm-ss\Bitlocker_Key_Recovery\BLKeys.txt`

and `DONE.txt` in that folder. If no `BADUSBMSC` letter with one of those scripts appears, it exits without writing anything on the host.

Use `01_bitlocker_keys.txt` when you want the module collector from the normal suite (`payloads\01_bitlocker_keys.ps1`). Both require `payloads\` on the volume.

### Photograph BitLocker keys (`bitlocker_keys_display.txt`)

Photo-documentation fallback when a write destination is not available, or when you need an on-screen record in addition to a file copy.

1. Run `bitlocker_keys_display.txt` (stock BadUSB or BadUSB_MSC).
2. Approve UAC if prompted (`ALT y` is sent on an English prompt).
3. An elevated PowerShell window titled **BITLOCKER KEYS - PHOTO THIS WINDOW** prints `manage-bde -status` and `manage-bde -protectors -get` for every filesystem letter, with large separators.
4. Photograph the screen. The window stays open for **five minutes** after the output. Nothing is written to the host disk or to the virtual volume.

## UAC and keyboard

Elevation sequence (with `DEFAULT_DELAY 150` and `DEFAULT_STRING_DELAY 25`):

1. `DELAY 45000` for MSC payloads (`DELAY 3000` for `bitlocker_keys_display.txt`), then `ESCAPE` twice to dismiss AutoPlay popups
2. `GUI r` (Win+R), `CTRL a`, `BACKSPACE` to clear stale Run text
3. `STRING powershell -NoP -ExecutionPolicy Bypass`
4. `CTRL-SHIFT ENTER`
5. `DELAY 6000` then `ALT y`
6. `DELAY 6000` then `CTRL c` and `ENTER` to guarantee a clean elevated prompt
7. Type plain PowerShell statements (no `-EncodedCommand`) slowly in chunked `STRING` / `SPACE` / `ENTER` / `STRINGLN` lines

This assumes a US keyboard and an English UAC dialog (`Yes` / `ALT y`). A different locale or a Secure Desktop timing miss will leave the launcher un-elevated or untyped. Watch the screen; `manifest.json` and `DONE.txt` record `is_admin` / `Admin: True|False` so elevation status is always explicit in the evidence.

## No host writes / fail closed

- File output path, when used, is only `<BADUSBMSC letter>\Evidence\...`.
- There is no `$PSScriptRoot` fallback to `C:\Evidence`, no debug log under `C:\Users\Public`, no Desktop copy, and no temp file on the host.
- For `00`–`07` and `bitlocker_keys_exfil.txt`, if no `BADUSBMSC` volume with the payload script appears within **150 seconds**, the launcher prints a failure message in the PowerShell window and exits without writing files.
- `bitlocker_keys_display.txt` writes no files at all.
- `Set-ExecutionPolicy -Scope Process` is memory-only for that process.

Unavoidable side effects (document them): keystrokes, an elevated PowerShell window, possible prefetch / command-history / event-log / pagefile / USB-enumeration artifacts from plugging in the Flipper. The scripts do not intentionally create host files.

## Output layout

```
BADUSBMSC (BadUSB_MSC virtual disk; ~32 MiB with this suite's FAP, ~8 MiB stock)
├── payloads\                 (required preload for 00-07 and bitlocker_keys_exfil)
│   ├── 00_forensic_triage_all.ps1
│   ├── 01_bitlocker_keys.ps1
│   ├── bitlocker_keys_exfil.ps1
│   └── ...
└── Evidence\
    └── COMPUTERNAME_MM-dd-yyyy_HH-mm-ss\
        ├── DONE.txt                  (00 only, session root; includes Admin status & module summary)
        ├── manifest.json             (manifest v2 with suite version, elevation, UTC times, SHA256s)
        ├── transcript.txt            (session transcript, stopped and hashed in manifest.json)
        ├── Time_Skew\
        │   └── time_skew.txt
        ├── Bitlocker_Key_Recovery\
        │   └── BLKeys.txt
        ├── Process_Network\
        │   ├── get_process.txt
        │   ├── net_tcp_connection.txt
        │   ├── tasklist_v.txt
        │   └── arp.txt
        ├── System_Triage\
        │   ├── systeminfo.txt
        │   ├── whoami_all.txt
        │   ├── net_user.txt
        │   ├── net_localgroup_administrators.txt
        │   ├── ipconfig_all.txt
        │   ├── route_print.txt
        │   ├── netstat_ano.txt
        │   ├── net_share.txt
        │   ├── schtasks.txt          (truncated if huge or volume low on space)
        │   ├── services.txt
        │   └── hostname_env.txt
        ├── USB_PnP_History\
        │   ├── reg_enum_usb.txt
        │   ├── reg_mounteddevices.txt
        │   ├── reg_usbstor.txt
        │   └── reg_usb.txt
        ├── Browser_Paths\
        │   └── browser_paths.txt
        └── Crypto_Hints\
            └── crypto_hints.txt
```

After eject and a clean app exit, the authoritative image is `SD Card/apps_data/badusb_msc/drive.img`. Hash it.

## Caveats

- Validate on a lab Windows box before field use.
- External commands run with per-command timeouts (`Invoke-NativeCmd`, 30–90 seconds) so offline domain hosts or hung GUI apps cannot stall a full triage run; timed-out commands record `[TIMED OUT ...]` and `TIMEOUT` in `commands.log`.
- Per-file output caps at 4,000,000 characters and also checks remaining free space on `BADUSBMSC` (reserving 256 KiB so `DONE.txt` and `manifest.json` can still be written).
- The crypto file search enforces a hard 30-second deadline per directory and skips NTFS `ReparsePoint` junctions and `Offline` OneDrive cloud files.
- Browser collection lists profile folders only. It does not copy or open `Cookies`, `History`, `places.sqlite`, or other DBs.
- `Get-NetTCPConnection` / `Get-NetUDPEndpoint` fall back to `netstat -ano` when unavailable.
- A PowerShell window is left open on the exam host after a file-writing script exits (memory only). Close it after the script finishes. `bitlocker_keys_display.txt` leaves its window open for five minutes on purpose so it can be photographed; close it after you have the photos.
- If UAC is not approved, the launcher never runs and nothing is written.
- Pre-existing host PowerShell transcription or EDR may still record the session; that is a host configuration, not a file this suite creates.
- If automount is disabled, the disk can appear without a letter and the script will fail closed (it retries for 150 seconds until a letter is assigned). Do not write a workaround file to the host.

## Optional / legacy: evidence.img

`evidence.img` is **not** used by the current BadUSB_MSC payloads. It is published as a
[release asset](../../releases) (not tracked in git) and can be regenerated with
`create_evidence_img.py`. It remains available for lab work with the Flipper Mass Storage **app** (not BadUSB) or other firmware that can present an image as a disk labeled `EVIDENCE`. Do not replace `apps_data/badusb_msc/drive.img` with this 16 MiB file (wrong size and label).

To rebuild the optional image from this folder (Linux):

```bash
python3 create_evidence_img.py evidence.img
```

## Regenerating payloads

After editing `src\common.ps1`, any `src\collect_*.ps1`, or `src\bitlocker_keys_display.ps1`:

```bash
python3 build_payloads.py
python3 tools/sha256sums.py
```

That syncs `src\common.ps1` and every `src\collect_*.ps1` into `00`–`07` and `bitlocker_keys_exfil.ps1`, rebuilds all plain DuckyScript `.txt` files and `src\launchers\`, recopies collectors into `payloads\`, and updates `SHA256SUMS`. Recopy the loose `payloads\` folder onto the `BADUSBMSC` volume after a rebuild.

## Legal

Use only on systems you are lawfully authorized to examine. Running these payloads on a machine without authority is unauthorized access. Treat BitLocker recovery protectors as highly sensitive evidence.
