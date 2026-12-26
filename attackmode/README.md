# ATTACKMODE variants retired

This suite is HID-only plain DuckyScript. The Flipper types into an elevated
PowerShell window without -EncodedCommand. Collection writes to the BadUSB_MSC
composite volume labeled BADUSBMSC.

Hak5 ATTACKMODE STORAGE and Momentum MASS_STORAGE_MOUNT are not used.
Stock Flipper / Momentum BadUSB is switchable (HID or MSC, not both).
True Twin Duck HID plus mass storage comes from the BadUSB_MSC FAP,
which already presents the disk before these keyboard payloads run.

Use the payloads in the parent folder from inside the BadUSB_MSC app.
