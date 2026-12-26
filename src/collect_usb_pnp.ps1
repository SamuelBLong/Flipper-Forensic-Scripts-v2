function Collect-UsbPnp {
    param($Dir)
    # Run small, fast keys first so top-level history is preserved even if recursive Enum\USB is huge.
    Save-Cmd $Dir 'reg_enum_usb.txt' { Invoke-NativeCmd 'reg.exe' 'query "HKLM\SYSTEM\CurrentControlSet\Enum\USB"' 30 }
    Save-Cmd $Dir 'reg_mounteddevices.txt' { Invoke-NativeCmd 'reg.exe' 'query "HKLM\SYSTEM\MountedDevices"' 30 }
    Save-Cmd $Dir 'reg_usbstor.txt' { Invoke-NativeCmd 'reg.exe' 'query "HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR" /s' 60 }
    Save-Cmd $Dir 'reg_usb.txt' { Invoke-NativeCmd 'reg.exe' 'query "HKLM\SYSTEM\CurrentControlSet\Enum\USB" /s' 60 }
}
