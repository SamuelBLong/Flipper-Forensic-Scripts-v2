function Collect-ProcessNetwork {
    param($Dir)
    Save-Cmd $Dir 'get_process.txt' {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('======== Get-Process ========')
        [void]$sb.AppendLine((
            Get-Process | Select-Object Id, ProcessName, StartTime, CPU, WorkingSet, Handles, Path |
                Sort-Object ProcessName, Id |
                Format-Table -AutoSize -Wrap |
                Out-String -Width 240
        ))
        [void]$sb.AppendLine('======== Win32_Process (PPID & CommandLine) ========')
        try {
            $wmiProcs = Get-CimInstance Win32_Process -ErrorAction Stop |
                Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
                Sort-Object Name, ProcessId |
                Format-Table -AutoSize -Wrap |
                Out-String -Width 320
            [void]$sb.AppendLine($wmiProcs)
        } catch {
            [void]$sb.AppendLine('[Win32_Process error: ' + $_.Exception.Message + ']')
        }
        $sb.ToString()
    }
    Save-Cmd $Dir 'net_tcp_connection.txt' {
        $sb = New-Object System.Text.StringBuilder
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            [void]$sb.AppendLine('======== Get-NetTCPConnection ========')
            [void]$sb.AppendLine((
                Get-NetTCPConnection |
                    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
                    Sort-Object State, LocalPort |
                    Format-Table -AutoSize -Wrap |
                    Out-String -Width 240
            ))
            if (Get-Command Get-NetUDPEndpoint -ErrorAction SilentlyContinue) {
                [void]$sb.AppendLine('======== Get-NetUDPEndpoint ========')
                [void]$sb.AppendLine((
                    Get-NetUDPEndpoint |
                        Select-Object LocalAddress, LocalPort, OwningProcess |
                        Sort-Object LocalPort |
                        Format-Table -AutoSize -Wrap |
                        Out-String -Width 240
                ))
            }
        } else {
            [void]$sb.AppendLine('Get-NetTCPConnection is not available on this host. Falling back to netstat -ano.')
            [void]$sb.AppendLine((Invoke-NativeCmd 'netstat.exe' '-ano' 45))
        }
        $sb.ToString()
    }
    Save-Cmd $Dir 'tasklist_v.txt' { Invoke-NativeCmd 'tasklist.exe' '/v' 45 }
    Save-Cmd $Dir 'arp.txt' { Invoke-NativeCmd 'arp.exe' '-a' 30 }
}
