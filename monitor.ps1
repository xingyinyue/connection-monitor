# Windows PowerShell 5.1 | Windows 10/11
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$sampleTcp = {
    $ErrorActionPreference = 'Stop'
    function Normalize-IP([string]$address) {
        $ip = [Net.IPAddress]::Parse($address)
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        $ip.ToString()
    }

    $connections = @(Get-NetTCPConnection)
    $listeners = @{}
    foreach ($connection in $connections) {
        if ($connection.State -eq 'Listen') {
            $address = Normalize-IP $connection.LocalAddress
            $listeners["$($connection.OwningProcess)|$($connection.LocalPort)|$address"] = $true
        }
    }

    $processNames = @{}
    foreach ($process in Get-Process -ErrorAction SilentlyContinue) {
        $processNames[[int]$process.Id] = $process.ProcessName
    }

    $seenAt = Get-Date
    foreach ($connection in $connections) {
        if ($connection.State -notin 'Established','SynReceived','CloseWait','FinWait1','FinWait2','Closing','LastAck') {
            continue
        }
        if ($connection.RemotePort -eq 0) { continue }
        $local = Normalize-IP $connection.LocalAddress
        $remote = Normalize-IP $connection.RemoteAddress
        $owner = [int]$connection.OwningProcess
        $prefix = "$owner|$($connection.LocalPort)|"
        $wildcard = '0.0.0.0'
        if ($local.Contains(':')) { $wildcard = '::' }
        $direction = '方向未判定'
        if ($connection.State -eq 'SynReceived') {
            $direction = '入站（握手中）'
        } elseif ($listeners.ContainsKey($prefix + $local) -or
                  $listeners.ContainsKey($prefix + $wildcard) -or
                  $listeners.ContainsKey($prefix + '::')) {
            $direction = '可能入站'
        }

        $name = $processNames[$owner]
        if (-not $name) { $name = '未取得程式名稱' }
        [pscustomobject]@{
            Key = "$prefix$local|$remote|$($connection.RemotePort)|$($connection.CreationTime)"
            SeenAt = $seenAt
            Direction = $direction
            Remote = $remote
            RemotePort = $connection.RemotePort
            Local = $local
            LocalPort = $connection.LocalPort
            Name = $name
            Owner = $owner
            State = [string]$connection.State
        }
    }
}

$sample = {
    param([string]$tcpScript, [datetime]$startedAt, [long]$lastRecordId)
    $ErrorActionPreference = 'Stop'
    $result = @{
        Tcp = @()
        TcpError = ''
        Events = [Collections.Generic.List[object]]::new()
        EventError = ''
        LastRecordId = $lastRecordId
    }

    $utc = $startedAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ',
        [Globalization.CultureInfo]::InvariantCulture)
    $xpath = "*[System[(EventID=5156 or EventID=5157) and (EventRecordID > $lastRecordId) and TimeCreated[@SystemTime >= '$utc']]]"
    try {
        $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new(
            'Security', [Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
        $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        try {
            for ($index = 0; $index -lt 500; $index++) {
                $event = $reader.ReadEvent()
                if ($null -eq $event) { break }
                try {
                    $xml = [xml]$event.ToXml()
                    $data = @{}
                    foreach ($field in $xml.Event.EventData.Data) {
                        $data[$field.GetAttribute('Name')] = $field.InnerText
                    }
                    $direction = switch ($data['Direction']) {
                        '%%14592' { 'Inbound' }
                        '%%14593' { 'Outbound' }
                        default { [string]$_ }
                    }
                    $protocol = switch ($data['Protocol']) {
                        '6' { 'TCP' }
                        '17' { 'UDP' }
                        '1' { 'ICMP' }
                        '58' { 'ICMPv6' }
                        default { [string]$_ }
                    }
                    $action = '允許'
                    if ($event.Id -eq 5157) { $action = '封鎖' }
                    $application = [string]$data['Application']
                    $processName = ($application -split '[\\/]')[-1]
                    $processId = [string]$data['ProcessID']
                    if ($processId -match '^0x[0-9a-f]{1,16}$') {
                        $processId = [Convert]::ToUInt64($processId.Substring(2), 16).ToString()
                    }
                    $result.Events.Add([object[]]@(
                        $event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss.fff'), $event.Id,
                        $action, $direction, $data['SourceAddress'], $data['SourcePort'],
                        $data['DestAddress'], $data['DestPort'], $protocol,
                        $processName, $processId, $application
                    ))
                    $result.LastRecordId = $event.RecordId
                } finally {
                    $event.Dispose()
                }
            }
        } finally {
            $reader.Dispose()
        }
    } catch {
        $result.EventError = $_.Exception.Message
    }

    try {
        $result.Tcp = @(& ([scriptblock]::Create($tcpScript)))
    } catch {
        $result.TcpError = $_.Exception.Message
    }
    [pscustomobject]$result
}

$form = New-Object Windows.Forms.Form
$form.Text = '本機連線監控 V2'
$form.Size = [Drawing.Size]::new(1180, 670)
$form.MinimumSize = [Drawing.Size]::new(800, 430)
$form.StartPosition = 'CenterScreen'
$form.Font = [Drawing.Font]::new('Microsoft JhengHei UI', 10)
$form.AutoScaleMode = 'Dpi'

$toolbar = New-Object Windows.Forms.FlowLayoutPanel
$toolbar.Dock = 'Top'
$toolbar.Height = 55
$toolbar.Padding = [Windows.Forms.Padding]::new(8)
$start = New-Object Windows.Forms.Button
$start.Text = '開始'
$start.Size = [Drawing.Size]::new(88, 33)
$stop = New-Object Windows.Forms.Button
$stop.Text = '中斷'
$stop.Size = $start.Size
$stop.Enabled = $false
$toolbar.Controls.AddRange(@($start, $stop))

$status = New-Object Windows.Forms.Label
$status.Dock = 'Bottom'
$status.Height = 58
$status.Padding = [Windows.Forms.Padding]::new(10, 6, 10, 0)
$status.Text = '按「開始」監控本機 TCP 和安全性事件。讀取安全性事件通常需要系統管理員權限及已啟用的稽核。'

$grid = New-Object Windows.Forms.DataGridView
$grid.Dock = 'Fill'
$grid.ReadOnly = $true
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.RowHeadersVisible = $false
$grid.BackgroundColor = [Drawing.Color]::White
$grid.AutoSizeColumnsMode = 'None'
$grid.SelectionMode = 'FullRowSelect'
$grid.AlternatingRowsDefaultCellStyle.BackColor = [Drawing.Color]::AliceBlue
$columns = [ordered]@{
    '最後看到' = 140
    '方向' = 120
    '來源／遠端 IP' = 175
    '遠端 Port' = 85
    '本機 IP' = 145
    '本機 Port' = 85
    '本機程式' = 154
    'PID' = 65
    '最後看到的狀態' = 140
}
foreach ($column in $columns.GetEnumerator()) {
    $index = $grid.Columns.Add($column.Key, $column.Key)
    $grid.Columns[$index].Width = $column.Value
    $grid.Columns[$index].SortMode = 'NotSortable'
}
$eventGrid = New-Object Windows.Forms.DataGridView
$eventGrid.Dock = 'Fill'
$eventGrid.ReadOnly = $true
$eventGrid.AllowUserToAddRows = $false
$eventGrid.AllowUserToDeleteRows = $false
$eventGrid.RowHeadersVisible = $false
$eventGrid.BackgroundColor = [Drawing.Color]::White
$eventGrid.SelectionMode = 'FullRowSelect'
$eventGrid.AlternatingRowsDefaultCellStyle.BackColor = [Drawing.Color]::AliceBlue
$eventColumns = [ordered]@{
    EventTime = 183
    EventID = 72
    Action = 64
    Direction = 88
    SourceIP = 140
    SourcePort = 86
    DestinationIP = 140
    DestinationPort = 108
    Protocol = 76
    ProcessName = 144
    ProcessID = 85
    Application = 440
}
foreach ($column in $eventColumns.GetEnumerator()) {
    $index = $eventGrid.Columns.Add($column.Key, $column.Key)
    $eventGrid.Columns[$index].Width = $column.Value
    $eventGrid.Columns[$index].SortMode = 'NotSortable'
}
$tabs = New-Object Windows.Forms.TabControl
$tabs.Dock = 'Fill'
$eventTab = [Windows.Forms.TabPage]::new('安全性事件 5156／5157')
$eventTab.Controls.Add($eventGrid)
$tcpTab = [Windows.Forms.TabPage]::new('本機 TCP 連線')
$tcpTab.Controls.Add($grid)
$tabs.TabPages.AddRange(@($eventTab, $tcpTab))
$form.Controls.AddRange(@($tabs, $status, $toolbar))

$monitor = @{
    Running = $false
    Worker = $null
    Result = $null
    Cancel = $null
    Rows = @{}
    NextSample = [datetime]::MinValue
    Closing = $false
    StartedAt = [datetime]::MinValue
    LastRecordId = 0
}
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 200

$start.Add_Click({
    $grid.Rows.Clear()
    $eventGrid.Rows.Clear()
    $monitor.StartedAt = Get-Date
    $monitor.LastRecordId = 0
    $monitor.Rows.Clear()
    $monitor.Running = $true
    $monitor.NextSample = [datetime]::MinValue
    $start.Enabled = $false
    $stop.Enabled = $true
    $status.Text = '監控中，正在讀取 TCP 連線與安全性事件…'
    $timer.Start()
})

$stopMonitoring = {
    $monitor.Running = $false
    $stop.Enabled = $false
    if ($monitor.Worker -and -not $monitor.Result.IsCompleted) {
        $monitor.Cancel = $monitor.Worker.BeginStop($null, $null)
    }
    $status.Text = '正在停止監控…'
}
$stop.Add_Click($stopMonitoring)

$timer.Add_Tick({
    if ($monitor.Worker) {
        if (-not $monitor.Result.IsCompleted) { return }
        if ($monitor.Cancel -and -not $monitor.Cancel.IsCompleted) { return }
        try {
            if ($monitor.Cancel) { $monitor.Worker.EndStop($monitor.Cancel) }
            if ($monitor.Running) {
                $sampleResult = $monitor.Worker.EndInvoke($monitor.Result)[0]
                foreach ($eventRow in $sampleResult.Events) {
                    $eventGrid.Rows.Add([object[]]$eventRow) | Out-Null
                }
                $monitor.LastRecordId = $sampleResult.LastRecordId
                foreach ($record in $sampleResult.Tcp) {
                    $values = @(
                        $record.SeenAt.ToString('MM/dd HH:mm:ss'), $record.Direction,
                        $record.Remote, $record.RemotePort, $record.Local, $record.LocalPort,
                        $record.Name, $record.Owner, $record.State
                    )
                    if ($monitor.Rows.ContainsKey($record.Key)) {
                        $monitor.Rows[$record.Key].SetValues($values) | Out-Null
                    } else {
                        $index = $grid.Rows.Add($values)
                        $monitor.Rows[$record.Key] = $grid.Rows[$index]
                    }
                }
                $message = "監控中 · 安全性事件 $($eventGrid.RowCount) 筆 · TCP $($grid.RowCount) 筆"
                if ($sampleResult.EventError) {
                    $message += "`n安全性事件讀取失敗：$($sampleResult.EventError)"
                } elseif ($eventGrid.RowCount -eq 0) {
                    $message += "`n尚未收到 5156／5157，請確認已啟用「篩選平台連線」稽核。"
                }
                if ($sampleResult.TcpError) {
                    $message += "`nTCP 讀取失敗：$($sampleResult.TcpError)"
                }
                $status.Text = $message
            }
        } catch {
            if ($monitor.Running) { $status.Text = "讀取失敗，將重試。$($_.Exception.Message)" }
        } finally {
            $monitor.Worker.Dispose()
            $monitor.Worker = $null
            $monitor.Result = $null
            $monitor.Cancel = $null
        }
        $monitor.NextSample = [datetime]::Now.AddSeconds(2)
    }

    if (-not $monitor.Running) {
        $timer.Stop()
        $start.Enabled = $true
        $status.Text = "已中斷 · 保留 $($eventGrid.RowCount) 筆安全性事件及 $($grid.RowCount) 筆 TCP 紀錄 · 再按「開始」會清空本次紀錄"
        if ($monitor.Closing) { $form.Close() }
        return
    }

    if ([datetime]::Now -lt $monitor.NextSample) { return }
    try {
        $monitor.Worker = [PowerShell]::Create()
        $null = $monitor.Worker.AddScript($sample.ToString()).AddArgument(
            $sampleTcp.ToString()).AddArgument($monitor.StartedAt).AddArgument($monitor.LastRecordId)
        $monitor.Result = $monitor.Worker.BeginInvoke()
    } catch {
        if ($monitor.Worker) { $monitor.Worker.Dispose() }
        $monitor.Worker = $null
        $monitor.Result = $null
        $monitor.NextSample = [datetime]::Now.AddSeconds(2)
        $status.Text = "無法開始讀取，將重試。$($_.Exception.Message)"
    }
})

$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($monitor.Worker) {
        $eventArgs.Cancel = $true
        if ($monitor.Running) { & $stopMonitoring }
        $monitor.Closing = $true
    }
})

try {
    $null = $form.ShowDialog()
} finally {
    $timer.Dispose()
    $form.Dispose()
}
