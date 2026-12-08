# Validation record: Flipper Zero Forensic Suite (BadUSB_MSC)

This is the validation record a court, a prosecutor or an accreditation reviewer (ISO/IEC 17025, SWGDE) asks for: what was tested, on what systems, with what expected result, what actually happened, and when.

> **Status: NOT YET VALIDATED by an examiner.** No validation run has been recorded. Every `TODO` must be filled in by the person who runs and signs the validation. Do not fill a TODO with an expected value you did not observe.

## 1. Tool under test

| Item | Value |
| --- | --- |
| Tool | Flipper Zero / Momentum Forensic Suite (BadUSB_MSC payloads) |
| Version | TODO: release tag |
| Source | `SamuelBLong/Flipper-Forensic-Scripts`, commit TODO |
| Payload hashes | TODO: copy from the release's `SHA256SUMS`, and check them with `sha256sum -c SHA256SUMS` before use |
| Flipper firmware and FAP | TODO: Momentum firmware version, BadUSB_MSC FAP version and its SHA-256 |
| Purpose | Live Windows triage typed by a Flipper Zero as a keyboard, written only to the `BADUSBMSC` volume. |
| Evidence it produces | System, process and network, browser path, USB/PnP history, crypto-wallet hint, clock-skew and BitLocker key output files, with hashes. |

> `SHA256SUMS` on main did not match 24 of its 52 listed files when this record was added (2026-12-08). Regenerate it from the release build before recording any hash here.

## 2. Reference systems

Each test machine must be one you own and control, with known state set up beforehand, so the expected output is known independently of these payloads.

| ID | Machine | Windows edition and build | Known state set up beforehand (e.g. BitLocker on with a recorded recovery key, a known USB device plugged in, clock offset set) |
| --- | --- | --- | --- |
| TODO | TODO | TODO | TODO |

## 3. Test cases

| ID | What is tested | Expected result | Kind |
| --- | --- | --- | --- |
| TODO | Each payload on each reference system | Output files appear on `BADUSBMSC` and contain the known values from section 2 | Accuracy |
| TODO | `BADUSBMSC` volume missing | The payload fails closed and writes nothing to the host disk | Designed failure |
| TODO | Host changes made by the payload | Documented list of what the payload changes on the host (process, PowerShell history, event logs, registry) | Footprint |
| TODO | Output hashes | Hashes written by the payload match hashes computed afterwards on the examiner's machine | Integrity |

## 4. Test results

### 4.1 Automated checks

CI runs PSScriptAnalyzer, Pester (`tests/`) and the payload build. Record a passing CI run link for the release commit here.

| Date (UTC) | Commit | CI run | Result |
| --- | --- | --- | --- |
| TODO | TODO | TODO | TODO |

### 4.2 Validation runs against section 2

| Date | Examiner | Release / payload hash | Reference system | Observed result | Matches expected? |
| --- | --- | --- | --- | --- | --- |
| TODO | TODO | TODO | TODO | TODO | TODO |

## 5. Known limitations and errors

- TODO: list Windows versions, security products or settings that block or change the output, and what an examiner should do instead.

## 6. Sign-off

| Name | Role | Date | Signature |
| --- | --- | --- | --- |
| TODO | TODO | TODO | TODO |

## When to validate again

Re-run section 4.2 and add a row when any of these change: the payloads, the Flipper firmware or BadUSB_MSC FAP, or the Windows version on the systems being examined.
