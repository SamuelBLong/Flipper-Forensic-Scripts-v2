function Collect-ProcessNetwork {
    param($Dir)
    Save-Cmd $Dir 'get_process.txt' {
        Get-Process | Select-Object Id, ProcessName, StartTime, CPU, WorkingSet, Handles, Path |
            Sort-Object ProcessName, Id |
            Format-Table -AutoSize |
            Out-String -Width 240
    }
    Save-Cmd $Dir 'net_tcp_connection.txt' {
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            Get-NetTCPConnection |
                Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
                Sort-Object State, LocalPort |
                Format-Table -AutoSize |
                Out-String -Width 240
        } else {
            'Get-NetTCPConnection is not available on this host. Falling back to netstat -ano.'
            netstat -ano
        }
    }
    Save-Cmd $Dir 'tasklist_v.txt' { tasklist /v }
    Save-Cmd $Dir 'arp.txt' { arp -a }
}
