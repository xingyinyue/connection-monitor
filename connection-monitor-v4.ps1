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
    param([string]$tcpScript, [datetime]$startedAt, [long]$lastRecordId, [datetime]$endsAt, [bool]$finalRead)
    $ErrorActionPreference = 'Stop'
    function Get-InitiationDirection($fields) {
        # Group traffic does not represent a point-to-point connection attempt.
        $destination = $null
        if ([Net.IPAddress]::TryParse([string]$fields['DestAddress'], [ref]$destination)) {
            if ($destination.IsIPv4MappedToIPv6) { $destination = $destination.MapToIPv4() }
            $bytes = $destination.GetAddressBytes()
            $isIPv4Multicast = $bytes.Length -eq 4 -and $bytes[0] -ge 224 -and $bytes[0] -le 239
            if ($destination.IsIPv6Multicast -or $isIPv4Multicast) { return '不適用（多播）' }
        }

        # Only derive TCP initiation from matching ALE authorization evidence.
        if ($fields['Protocol'] -eq '6') {
            if ($fields['LayerName'] -eq '%%14610' -and $fields['Direction'] -eq '%%14592') {
                return 'Inbound'
            }
            if ($fields['LayerName'] -eq '%%14611' -and $fields['Direction'] -eq '%%14593') {
                return 'Outbound'
            }
        }
        return '無法判定'
    }

    $result = @{
        Tcp = @()
        TcpError = ''
        Events = [Collections.Generic.List[object]]::new()
        EventError = ''
        LastRecordId = $lastRecordId
        MoreEvents = $false
    }

    $utc = $startedAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ',
        [Globalization.CultureInfo]::InvariantCulture)
    $timeFilter = "@SystemTime >= '$utc'"
    if ($endsAt -ne [datetime]::MaxValue) {
        $endUtc = $endsAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ',
            [Globalization.CultureInfo]::InvariantCulture)
        $timeFilter += " and @SystemTime < '$endUtc'"
    }
    $xpath = "*[System[(EventID=5156 or EventID=5157) and (EventRecordID > $lastRecordId) and TimeCreated[$timeFilter]]]"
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
                    $direction = Get-InitiationDirection $data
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
                        $event.TimeCreated, $event.Id,
                        $action, $direction, $data['SourceAddress'], $data['SourcePort'],
                        $data['DestAddress'], $data['DestPort'], $protocol,
                        $processName, $processId, $application
                    ))
                    $result.LastRecordId = $event.RecordId
                    $result.MoreEvents = $index -eq 499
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
        if (-not $finalRead -and [datetime]::Now -lt $endsAt) {
            $result.Tcp = @(& ([scriptblock]::Create($tcpScript)) | Where-Object {
                $_.SeenAt -ge $startedAt -and $_.SeenAt -lt $endsAt
            })
        }
    } catch {
        $result.TcpError = $_.Exception.Message
    }
    [pscustomobject]$result
}

$form = New-Object Windows.Forms.Form
$form.Text = '本機連線監控 V4'
$form.Size = [Drawing.Size]::new(1180, 670)
$form.MinimumSize = [Drawing.Size]::new(940, 430)
$form.StartPosition = 'CenterScreen'
$form.Font = [Drawing.Font]::new('Microsoft JhengHei UI', 10)
$form.AutoScaleMode = 'Dpi'

$toolbar = New-Object Windows.Forms.FlowLayoutPanel
$toolbar.Dock = 'Top'
$toolbar.Height = 55
$toolbar.Padding = [Windows.Forms.Padding]::new(8)
$start = New-Object Windows.Forms.Button
$start.Text = '即時開始'
$start.Size = [Drawing.Size]::new(88, 33)
$stop = New-Object Windows.Forms.Button
$stop.Text = '中斷'
$stop.Size = $start.Size
$stop.Enabled = $false
$schedule = New-Object Windows.Forms.Button
$schedule.Text = '啟用排程'
$schedule.Size = [Drawing.Size]::new(95, 33)

$fromLabel = New-Object Windows.Forms.Label
$fromLabel.Text = '開始'
$fromLabel.AutoSize = $true
$fromLabel.Margin = [Windows.Forms.Padding]::new(12, 9, 2, 0)
$from = New-Object Windows.Forms.DateTimePicker
$from.Format = 'Custom'
$from.CustomFormat = 'yyyy/MM/dd HH:mm:ss'
$from.Width = 192
$from.Value = [datetime]::Now.AddMinutes(1)
$untilLabel = New-Object Windows.Forms.Label
$untilLabel.Text = '結束'
$untilLabel.AutoSize = $true
$untilLabel.Margin = [Windows.Forms.Padding]::new(6, 9, 2, 0)
$until = New-Object Windows.Forms.DateTimePicker
$until.Format = 'Custom'
$until.CustomFormat = $from.CustomFormat
$until.Width = $from.Width
$until.Value = [datetime]::Now.AddMinutes(11)
$toolbar.Controls.AddRange(@($start, $stop, $fromLabel, $from, $untilLabel, $until, $schedule))

$status = New-Object Windows.Forms.Label
$status.Dock = 'Bottom'
$status.Height = 95
$status.Padding = [Windows.Forms.Padding]::new(10, 6, 10, 0)
$status.Text = '按「即時開始」，或選擇開始和結束時間後按「啟用排程」。排程期間請保持此程式開啟。'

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
    '方向（快照推定）' = 155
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
    Direction = 135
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
$eventGrid.Columns['Direction'].ToolTipText = '連線發起方向。Inbound＝遠端發起，Outbound＝本機發起。多播顯示不適用，事件資訊不足時顯示無法判定。'

$tabs = New-Object Windows.Forms.TabControl
$tabs.Dock = 'Fill'
$eventTab = [Windows.Forms.TabPage]::new('安全性事件 5156／5157')
$eventTab.Controls.Add($eventGrid)
$tcpTab = [Windows.Forms.TabPage]::new('本機 TCP 連線')
$tcpTab.Controls.Add($grid)
$tabs.TabPages.AddRange(@($eventTab, $tcpTab))
$form.Controls.AddRange(@($tabs, $status, $toolbar))

$monitor = @{
    Mode = 'Idle'
    Worker = $null
    Result = $null
    Rows = @{}
    NextSample = [datetime]::MinValue
    Closing = $false
    StartedAt = [datetime]::MinValue
    EndsAt = [datetime]::MaxValue
    LastRecordId = 0
    FinalRead = $false
    Folder = ''
    EventWriter = $null
    TcpWriter = $null
    SaveError = ''
    EventError = ''
    TcpError = ''
}
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 200

function Write-CsvLine($writer, [object[]]$values) {
    $quoted = foreach ($value in $values) {
        $content = [string]$value
        if ($content -match '^[\s]*[=+@-]') { $content = "'" + $content }
        '"' + $content.Replace('"', '""') + '"'
    }
    $writer.WriteLine(($quoted -join ','))
}

function Close-ScheduleFiles {
    foreach ($name in 'EventWriter', 'TcpWriter') {
        if ($monitor[$name]) {
            try {
                $monitor[$name].Dispose()
            } catch {
                $monitor.SaveError = $_.Exception.Message
            } finally {
                $monitor[$name] = $null
            }
        }
    }
}

function Set-MonitorControls([bool]$active) {
    $start.Enabled = -not $active
    $schedule.Enabled = -not $active
    $from.Enabled = -not $active
    $until.Enabled = -not $active
    $stop.Enabled = $active
}

function Reset-Monitor {
    $grid.Rows.Clear()
    $eventGrid.Rows.Clear()
    $monitor.Rows.Clear()
    $monitor.LastRecordId = 0
    $monitor.FinalRead = $false
    $monitor.NextSample = [datetime]::MinValue
    $monitor.SaveError = ''
    $monitor.EventError = ''
    $monitor.TcpError = ''
    Set-MonitorControls $true
    $timer.Start()
}

function Finish-Monitor([string]$message) {
    $timer.Stop()
    $monitor.Mode = 'Idle'
    Close-ScheduleFiles
    Set-MonitorControls $false
    $message += " · 安全性事件 $($eventGrid.RowCount) 筆 · TCP $($grid.RowCount) 組"
    if ($monitor.Folder) { $message += "`nCSV 資料夾：$($monitor.Folder)" }
    if ($monitor.SaveError) { $message += "`nCSV 寫入失敗，檔案可能不完整：$($monitor.SaveError)" }
    if ($monitor.EventError) { $message += "`n安全性事件讀取失敗，紀錄可能不完整：$($monitor.EventError)" }
    if ($monitor.TcpError) { $message += "`n部分 TCP 快照可能遺漏：$($monitor.TcpError)" }
    $status.Text = $message
    if ($monitor.Closing) { $form.Close() }
}

$start.Add_Click({
    Reset-Monitor
    $monitor.StartedAt = Get-Date
    $monitor.EndsAt = [datetime]::MaxValue
    $monitor.Folder = ''
    $monitor.Mode = 'Live'
    $status.Text = '即時監控中…'
})

$schedule.Add_Click({
    $startAt = $from.Value.AddTicks(-($from.Value.Ticks % [TimeSpan]::TicksPerSecond))
    $endAt = $until.Value.AddTicks(-($until.Value.Ticks % [TimeSpan]::TicksPerSecond))
    if ($endAt -le $startAt -or $startAt -le [datetime]::Now) {
        $status.Text = '請選擇未來的開始時間，且結束時間須晚於開始時間。'
        return
    }
    $picker = New-Object Windows.Forms.FolderBrowserDialog
    $picker.Description = '選擇排程 CSV 的存放位置'
    try {
        if ($picker.ShowDialog($form) -ne [Windows.Forms.DialogResult]::OK) { return }
        $parentFolder = $picker.SelectedPath
    } finally {
        $picker.Dispose()
    }

    if ($startAt -le [datetime]::Now) {
        $status.Text = '選擇資料夾期間已到開始時間，請重新設定未來的時間。'
        return
    }
    $monitor.SaveError = ''
    try {
        $suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $folderName = 'connection-monitor-{0:yyyyMMdd-HHmmss}-{1}' -f $startAt, $suffix
        $monitor.Folder = Join-Path $parentFolder $folderName
        $null = [IO.Directory]::CreateDirectory($monitor.Folder)
        $encoding = [Text.UTF8Encoding]::new($true)
        $monitor.EventWriter = [IO.StreamWriter]::new((Join-Path $monitor.Folder 'security-events.csv'), $false, $encoding)
        $monitor.TcpWriter = [IO.StreamWriter]::new((Join-Path $monitor.Folder 'tcp-snapshots.csv'), $false, $encoding)
        $monitor.EventWriter.AutoFlush = $true
        $monitor.TcpWriter.AutoFlush = $true
        Write-CsvLine $monitor.EventWriter @($eventColumns.Keys)
        Write-CsvLine $monitor.TcpWriter @($columns.Keys)
    } catch {
        Close-ScheduleFiles
        $status.Text = "無法建立 CSV：$($_.Exception.Message)"
        return
    }

    Reset-Monitor
    $monitor.StartedAt = $startAt
    $monitor.EndsAt = $endAt
    $monitor.Mode = 'Scheduled'
    $status.Text = '等待排程開始 · {0:yyyy/MM/dd HH:mm:ss} 至 {1:yyyy/MM/dd HH:mm:ss}' -f $monitor.StartedAt, $monitor.EndsAt
})

function Request-MonitorStop {
    if ($monitor.Mode -eq 'Scheduled' -and [datetime]::Now -ge $monitor.StartedAt) {
        if ([datetime]::Now -lt $monitor.EndsAt) { $monitor.EndsAt = [datetime]::Now }
        $monitor.Mode = 'StoppingSchedule'
        $monitor.NextSample = [datetime]::MinValue
        $status.Text = '正在讀取截至中斷時間的安全性事件…'
    } elseif ($monitor.Mode -ne 'StoppingSchedule') {
        $monitor.Mode = 'Stopping'
        $status.Text = '正在停止監控…'
    }
    $stop.Enabled = $false
}
$stop.Add_Click({ Request-MonitorStop })

$timer.Add_Tick({
    if ($monitor.Worker) {
        if (-not $monitor.Result.IsCompleted) { return }
        $moreEvents = $false
        try {
            $batch = $monitor.Worker.EndInvoke($monitor.Result)[0]
            $monitor.EventError = $batch.EventError
            if ($batch.TcpError) { $monitor.TcpError = $batch.TcpError }
            $monitor.LastRecordId = $batch.LastRecordId
            $moreEvents = $batch.MoreEvents

            foreach ($eventRow in $batch.Events) {
                if ($eventRow[0] -ge $monitor.EndsAt) { continue }
                $eventRow[0] = $eventRow[0].ToString('yyyy-MM-dd HH:mm:ss.fff')
                $eventGrid.Rows.Add([object[]]$eventRow) | Out-Null
                if ($monitor.EventWriter -and -not $monitor.SaveError) {
                    try { Write-CsvLine $monitor.EventWriter $eventRow }
                    catch { $monitor.SaveError = $_.Exception.Message }
                }
            }
            foreach ($record in $batch.Tcp) {
                if ($record.SeenAt -ge $monitor.EndsAt) { continue }
                $values = @(
                    $record.SeenAt.ToString('yyyy-MM-dd HH:mm:ss.fff'), $record.Direction,
                    $record.Remote, $record.RemotePort, $record.Local, $record.LocalPort,
                    $record.Name, $record.Owner, $record.State
                )
                if ($monitor.Rows.ContainsKey($record.Key)) {
                    $monitor.Rows[$record.Key].SetValues($values) | Out-Null
                } else {
                    $index = $grid.Rows.Add($values)
                    $monitor.Rows[$record.Key] = $grid.Rows[$index]
                }
                if ($monitor.TcpWriter -and -not $monitor.SaveError) {
                    try { Write-CsvLine $monitor.TcpWriter $values }
                    catch { $monitor.SaveError = $_.Exception.Message }
                }
            }
            $message = "監控中 · 安全性事件 $($eventGrid.RowCount) 筆 · TCP $($grid.RowCount) 組"
            if ($monitor.Folder) { $message += "`nCSV 資料夾：$($monitor.Folder)" }
            if ($monitor.EventError) {
                $message += "`n讀取安全性事件失敗：$($monitor.EventError)"
            } elseif ($eventGrid.RowCount -eq 0) {
                $message += "`n尚未收到 5156／5157，可確認 Windows 已啟用篩選平台連線稽核。"
            }
            if ($monitor.SaveError) { $message += "`nCSV 寫入失敗：$($monitor.SaveError)" }
            $status.Text = $message
        } catch {
            $monitor.EventError = $_.Exception.Message
        } finally {
            $monitor.Worker.Dispose()
            $monitor.Worker = $null
            $monitor.Result = $null
        }
        if ($monitor.FinalRead -and -not $moreEvents) {
            if ($monitor.Mode -eq 'StoppingSchedule') { Finish-Monitor '排程已中斷' }
            else { Finish-Monitor '排程已結束' }
            return
        }
        $monitor.NextSample = [datetime]::Now.AddSeconds(2)
        if ($moreEvents -or [datetime]::Now -ge $monitor.EndsAt) {
            $monitor.NextSample = [datetime]::MinValue
        }
    }

    if ($monitor.Mode -eq 'Stopping') {
        Finish-Monitor '監控已中斷'
        return
    }

    $now = [datetime]::Now
    if ($now -lt $monitor.StartedAt -or $now -lt $monitor.NextSample) { return }
    $monitor.FinalRead = $now -ge $monitor.EndsAt
    if ($monitor.FinalRead) {
        $stop.Enabled = $false
        $status.Text = '正在補讀期間內剩餘的安全性事件…'
    }
    try {
        $monitor.Worker = [PowerShell]::Create()
        $null = $monitor.Worker.AddScript($sample.ToString()).AddArgument(
            $sampleTcp.ToString()).AddArgument($monitor.StartedAt).AddArgument(
            $monitor.LastRecordId).AddArgument($monitor.EndsAt).AddArgument($monitor.FinalRead)
        $monitor.Result = $monitor.Worker.BeginInvoke()
    } catch {
        if ($monitor.Worker) { $monitor.Worker.Dispose() }
        $monitor.Worker = $null
        $monitor.Result = $null
        $monitor.EventError = $_.Exception.Message
        if ($monitor.FinalRead) {
            Finish-Monitor '排程已停止，無法補讀剩餘事件'
        } else {
            $monitor.NextSample = [datetime]::Now.AddSeconds(2)
            $status.Text = "無法開始讀取，將重試。$($monitor.EventError)"
        }
    }
})

$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($monitor.Mode -ne 'Idle') {
        $eventArgs.Cancel = $true
        $monitor.Closing = $true
        if (-not $monitor.FinalRead) { Request-MonitorStop }
    }
})

try {
    $null = $form.ShowDialog()
} finally {
    $timer.Dispose()
    $form.Dispose()
}
