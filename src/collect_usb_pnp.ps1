function Collect-UsbPnp {
    param($Dir)
    Save-Cmd $Dir 'reg_usbstor.txt' { reg query 'HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR' /s }
    Save-Cmd $Dir 'reg_usb.txt' { reg query 'HKLM\SYSTEM\CurrentControlSet\Enum\USB' /s }
    Save-Cmd $Dir 'reg_mounteddevices.txt' { reg query 'HKLM\SYSTEM\MountedDevices' }
    Save-Cmd $Dir 'reg_enum_usb.txt' { reg query 'HKLM\SYSTEM\CurrentControlSet\Enum\USB' }
}
