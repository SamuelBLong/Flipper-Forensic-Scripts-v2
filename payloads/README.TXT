Copy this entire payloads folder to the root of the BADUSBMSC
volume presented by the BadUSB_MSC Flipper app.

ONE-TIME LAB STEP (required for 00-07 and bitlocker_keys_exfil):
1. Open Apps -> USB -> BadUSB MSC and wait for the Windows letter.
2. Copy this payloads folder to the volume root so you have
   BADUSBMSC:\payloads\00_forensic_triage_all.ps1 through
   07_time_skew.ps1 and bitlocker_keys_exfil.ps1.
3. Safely eject BADUSBMSC, then close the app so drive.img is saved.

After that, field runs can launch the matching .txt payload from
inside BadUSB MSC. If these scripts are missing, launchers fail
closed and write nothing on the host.

Copy by the Windows volume (long filenames). Do not rely on the
SD apps_data/badusb_msc/files/ 8.3 mirror for these names.

bitlocker_keys_display.txt does not write files; it only shows
keys on screen and does not need this folder.

The Flipper payloads are HID-only. They do not use MASS_STORAGE_MOUNT.
The virtual disk is already mounted by the BadUSB_MSC app.

The default FAP image is about 8 MiB FAT16. Keep collections small,
or ask for a larger drive.img / FAP rebuild if you need more room.

Authorized forensic use only.
