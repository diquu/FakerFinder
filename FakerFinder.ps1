function Invoke-FakerFinder {
    [CmdletBinding()]
    param(
        [int]$EventDays = 7,
        [switch]$SkipTrace,
        [switch]$Detailed,
        [string]$ServerAddress = ''
    )

    $ErrorActionPreference = 'SilentlyContinue'
    $ProgressPreference    = 'SilentlyContinue'
    $TotalSteps = 8

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        try {
            $fwd = @('-EventDays', "$EventDays")
            if ($SkipTrace) { $fwd += '-SkipTrace' }
            if ($Detailed) { $fwd += '-Detailed' }
            if ($ServerAddress) { $fwd += @('-ServerAddress', $ServerAddress) }
            if ($PSCommandPath) {
                $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"") + $fwd
                Start-Process -FilePath 'powershell.exe' -ArgumentList $relaunch -Verb RunAs -ErrorAction Stop
                exit
            }
            $fwdText = "-EventDays $EventDays"
            if ($SkipTrace) { $fwdText += ' -SkipTrace' }
            if ($Detailed) { $fwdText += ' -Detailed' }
            if ($ServerAddress) { $fwdText += " -ServerAddress '" + ($ServerAddress -replace "'", "''") + "'" }
            $downloadUrl = 'https://github.com/diquu/FakerFinder/releases/download/v0.1.4/FakerFinder.ps1'
            $inner = "& ([scriptblock]::Create((irm '$downloadUrl'))) $fwdText"
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
            Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded) -Verb RunAs -ErrorAction Stop
            exit
        } catch {
            if ($Detailed) { Write-Host 'UAC cancelled - continuing without admin (limited results).' -ForegroundColor Yellow }
        }
    }

    $script:Findings  = New-Object System.Collections.Generic.List[object]
    $script:extraRows = New-Object System.Collections.Generic.List[object]

    function Write-Step([int]$n, [string]$text) {
        Write-Host ''
        Write-Host ('[{0}/{1}] {2}' -f $n, $TotalSteps, $text) -ForegroundColor Green
    }

    function Write-Line([string]$text, [string]$color = 'Gray') {
        if ($Detailed) { Write-Host ('  ' + $text) -ForegroundColor $color }
    }

    function Add-Finding {
        param(
            [ValidateSet('High', 'Medium', 'Info')][string]$Severity,
            [string]$Category,
            [string]$Message
        )
        $script:Findings.Add([pscustomobject]@{ Severity = $Severity; Category = $Category; Message = $Message })
        if ($Detailed) {
            $color = 'Cyan'
            if ($Severity -eq 'High')   { $color = 'Red' }
            if ($Severity -eq 'Medium') { $color = 'Yellow' }
            Write-Host ('  [{0}] {1}' -f $Severity.ToUpper(), $Message) -ForegroundColor $color
        }
    }

    function Add-Extra([string]$check, [string]$result, [string]$flag = '') {
        $script:extraRows.Add([pscustomobject]@{ Cells = @($check, $result); Flag = $flag })
    }

    function ConvertFrom-SystemTime([byte[]]$Bytes) {
        if (-not $Bytes -or $Bytes.Length -lt 16) { return $null }
        try {
            $y  = [int][BitConverter]::ToUInt16($Bytes, 0)
            $mo = [int][BitConverter]::ToUInt16($Bytes, 2)
            $d  = [int][BitConverter]::ToUInt16($Bytes, 6)
            $h  = [int][BitConverter]::ToUInt16($Bytes, 8)
            $mi = [int][BitConverter]::ToUInt16($Bytes, 10)
            $s  = [int][BitConverter]::ToUInt16($Bytes, 12)
            return [datetime]::new($y, $mo, $d, $h, $mi, $s)
        } catch { return $null }
    }

    function Get-ProfileType([int]$code) {
        switch ($code) {
            71      { 'Wireless' }
            6       { 'Wired' }
            23      { 'VPN / Broadband' }
            243     { 'Mobile Broadband' }
            default { "Other ($code)" }
        }
    }

    function Get-AdapterClass([string]$desc) {
        if     ($desc -match 'Hosted Network Virtual') { 'Hosted Network' }
        elseif ($desc -match 'Wi-Fi Direct')           { 'Wi-Fi Direct / Hotspot' }
        elseif ($desc -match 'RNDIS|Remote NDIS|Apple Mobile Device Ethernet|Android|Samsung Mobile|Tethering|Mobile Broadband') { 'USB / Phone tethering' }
        elseif ($desc -match 'Bluetooth')              { 'Bluetooth PAN' }
        elseif ($desc -match 'VMware|VirtualBox|Hyper-V|vEthernet|TAP-|Npcap|WireGuard|OpenVPN|Tailscale|ZeroTier|Virtual') { 'Virtual / VM / VPN' }
        else   { 'Physical / Other' }
    }

    function Test-LocalMac([string]$mac) {
        $hex = ($mac -replace '[^0-9A-Fa-f]', '')
        if ($hex.Length -lt 2) { return $false }
        return (([Convert]::ToInt32($hex.Substring(0, 2), 16) -band 2) -ne 0)
    }

    function Test-PrivateIp([string]$ip) {
        return ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)')
    }

    function Test-InBoot($t) {
        return ($t -and $boot -and ([datetime]$t -ge $boot))
    }

    function Format-Date($d) {
        if ($d) { return $d.ToString('yyyy-MM-dd HH:mm') }
        return '-'
    }

    $Host.UI.RawUI.WindowTitle = 'Faker Finder'
    Clear-Host
    $banner = @'
 ______   ______     __  __     ______     ______        ______   __     __   __     _____     ______     ______
/\  ___\ /\  __ \   /\ \/ /    /\  ___\   /\  == \      /\  ___\ /\ \   /\ "-.\ \   /\  __-.  /\  ___\   /\  == \
\ \  __\ \ \  __ \  \ \  _"-.  \ \  __\   \ \  __<      \ \  __\ \ \ \  \ \ \-.  \  \ \ \/\ \ \ \  __\   \ \  __<
 \ \_\    \ \_\ \_\  \ \_\ \_\  \ \_____\  \ \_\ \_\     \ \_\    \ \_\  \ \_\\"\_\  \ \____-  \ \_____\  \ \_\ \_\
  \/_/     \/_/\/_/   \/_/\/_/   \/_____/   \/_/ /_/      \/_/     \/_/   \/_/ \/_/   \/____/   \/_____/   \/_/ /_/
'@
    Write-Host $banner -ForegroundColor Green
    Write-Host 'forked by diquu - Credits to ROXI :3' -ForegroundColor Cyan
    if ($Detailed) {
        Write-Host ''
        Write-Host 'Searching for Fakers!' -ForegroundColor Green
        Write-Host ''
        Write-Host 'Hotspot Detections for Fakers' -ForegroundColor Cyan
        Write-Host 'Hotspot / tethering / secondary-device checks' -ForegroundColor Cyan
        if (-not $isAdmin) { Write-Host 'WARNING: not running as Administrator - some checks may be incomplete.' -ForegroundColor Yellow }
    }

    Write-Step 1 'Collecting system information...'
    $os   = Get-CimInstance Win32_OperatingSystem
    $cs   = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    $boot = $os.LastBootUpTime
    $scanStart = if ($boot) { $boot } else { (Get-Date).AddDays(-[math]::Abs($EventDays)) }
    $bootText = '-'
    $uptimeText = '-'
    if ($boot) {
        $bootText = $boot.ToString('yyyy-MM-dd HH:mm:ss')
        $up = (Get-Date) - $boot
        $uptimeText = '{0}d {1}h {2}m' -f $up.Days, $up.Hours, $up.Minutes
    }
    $osText = ('{0} (build {1})' -f $os.Caption, $os.BuildNumber)
    Write-Line ('Computer : ' + $env:COMPUTERNAME)
    Write-Line ('Windows  : ' + $osText)
    Write-Line ('Uptime   : ' + $uptimeText)

    Write-Step 2 'Checking Hosted Network...'
    $hostedRaw = (netsh wlan show hostednetwork 2>&1 | Out-String)
    $hosted = [ordered]@{ Active = $false; SSID = ''; Clients = 0 }
    if ($hostedRaw -match '(?im)^\s*(Status|Estado)\s*:\s*(Started|Iniciad[oa])\s*$') { $hosted.Active = $true }
    if ($hostedRaw -match '(?im)^\s*SSID[^:\r\n]*:\s*"?(.*?)"?\s*$')                  { $hosted.SSID = $Matches[1] }
    if ($hostedRaw -match '(?im)^\s*(Number of clients|N.mero de clientes)\s*:\s*(\d+)') { $hosted.Clients = [int]$Matches[2] }
    if ($hosted.Active) {
        $hostedSev = if ($hosted.Clients -gt 0) { 'High' } else { 'Medium' }
        Add-Finding $hostedSev 'Hosted Network' ('Hosted Network is STARTED (SSID: {0}, clients: {1})' -f $hosted.SSID, $hosted.Clients)
    } else {
        Write-Line 'Hosted Network: Inactive' Green
    }

    Write-Step 3 'Checking Mobile Hotspot service and tethering state...'
    $svc = Get-Service -Name 'icssvc' -ErrorAction SilentlyContinue
    $svcState = 'Not present'
    if ($svc) { $svcState = $svc.Status.ToString() }
    $mobile = [ordered]@{ Service = $svcState; Tethering = 'Unknown'; Clients = 0; Profile = ''; ClientList = @() }

    try {
        $null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
        $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime]
        $inetProfile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
        if ($inetProfile) {
            $mobile.Profile = $inetProfile.ProfileName
            $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($inetProfile)
            if ($mgr) {
                $mobile.Tethering = $mgr.TetheringOperationalState.ToString()
                $mobile.Clients   = [int]$mgr.ClientCount
                foreach ($c in $mgr.GetTetheringClients()) {
                    $names = ($c.HostNames | ForEach-Object { $_.DisplayName }) -join ', '
                    $mobile.ClientList += [pscustomobject]@{ MAC = "$($c.MacAddress)"; Host = $names }
                }
            }
        }
    } catch { }

    $mobileActive = ($mobile.Service -eq 'Running') -or ($mobile.Tethering -eq 'On')
    if ($mobile.Service -eq 'Running') { Add-Finding Medium 'Mobile Hotspot' 'Windows Mobile Hotspot Service (icssvc) is RUNNING' }
    if ($mobile.Tethering -eq 'On')    { Add-Finding High 'Mobile Hotspot' ('Mobile Hotspot is ON (connected clients: {0})' -f $mobile.Clients) }
    elseif ($mobile.Clients -gt 0)     { Add-Finding High 'Mobile Hotspot' ('Mobile Hotspot reports {0} connected client(s)' -f $mobile.Clients) }
    if (-not $mobileActive) { Write-Line 'Mobile Hotspot: Stopped' Green }

    Write-Step 4 'Analyzing network profiles...'
    $hotspotRegex   = "(?i)(iphone|ipad|galaxy|samsung|android|redmi|xiaomi|poco|oppo|realme|oneplus|huawei|honor|pixel|motorola|tecno|infinix|hotspot|tether|^DIRECT-|^mi[ -]?\d+|'s (phone|galaxy|iphone))"
    $pcRegex        = '^' + [regex]::Escape($env:COMPUTERNAME) + '([ _-]?\d{1,4})?$'
    $winDefaultRegex = '^(DESKTOP|LAPTOP)-[A-Z0-9]{5,8} \d{3,4}$'
    $profRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles'
    $profiles = @()
    $newProfileThisBoot = $false
    $newProfileName = ''
    $hotspotProfileThisBoot = $false
    $currentProfileCreated = $null
    foreach ($k in @(Get-ChildItem $profRoot)) {
        $p = Get-ItemProperty -Path $k.PSPath
        if (-not $p) { continue }
        $name    = "$($p.ProfileName)"
        $type    = Get-ProfileType ([int]$p.NameType)
        $created = ConvertFrom-SystemTime $p.DateCreated
        $last    = ConvertFrom-SystemTime $p.DateLastConnected
        $reason  = ''
        if ($type -eq 'Wireless') {
            if     ($name -match $pcRegex)         { $reason = 'Name matches this PC (Windows hotspot default)' }
            elseif ($name -match $winDefaultRegex) { $reason = 'Windows PC hotspot default name' }
            elseif ($name -match $hotspotRegex)    { $reason = 'Phone / hotspot-like name' }
        }
        if ($reason) {
            $inBoot = Test-InBoot $last
            if ($inBoot) { $hotspotProfileThisBoot = $true }
            $sev = if ($inBoot -and (((Get-Date) - $last).TotalHours -lt 24)) { 'High' } elseif ($inBoot) { 'Medium' } else { 'Info' }
            Add-Finding $sev 'Network Profile' ("Hotspot-like profile '{0}' - {1} - last connected {2}" -f $name, $reason, (Format-Date $last))
        }
        if (-not $reason -and ($type -eq 'Wireless' -or $type -eq 'Wired') -and $created -and (Test-InBoot $created) -and $last -and (Test-InBoot $last)) {
            $newProfileThisBoot = $true
            $newProfileName = $name
            Add-Finding Medium 'Network Profile' ("Network profile '{0}' was created and connected this boot session" -f $name)
        }
        $profiles += [pscustomobject]@{ SSID = $name; Type = $type; Created = $created; LastConnected = $last; Reason = $reason }
    }
    $profiles = @($profiles | Sort-Object @{ Expression = { if ($_.LastConnected) { $_.LastConnected } else { [datetime]::MinValue } }; Descending = $true })
    $hotspotProfileCount = @($profiles | Where-Object { $_.Reason -and $_.LastConnected -and (Test-InBoot $_.LastConnected) }).Count

    $currentNames = @()
    foreach ($cp in @(Get-NetConnectionProfile)) {
        $currentNames += "$($cp.Name) [$($cp.InterfaceAlias)]"
        if ("$($cp.Name)" -match $hotspotRegex -or "$($cp.Name)" -match $winDefaultRegex -or "$($cp.Name)" -match $pcRegex) {
            Add-Finding High 'Current Connection' ("Currently connected to a hotspot-like network: '{0}' on {1}" -f $cp.Name, $cp.InterfaceAlias)
        }
    }
    $wlanRaw = (netsh wlan show interfaces 2>&1 | Out-String)
    $currentSsid = ''
    if ($wlanRaw -match '(?im)^\s*SSID\s*:\s*(.+?)\s*$') { $currentSsid = $Matches[1] }
    $bssid = ''
    $bssidLocal = $false
    if ($wlanRaw -match '(?im)^\s*BSSID\s*:\s*(.+?)\s*$') {
        $bssid = $Matches[1].Trim()
        $bssidLocal = Test-LocalMac $bssid
        if ($bssidLocal) { Add-Finding Medium 'Current Connection' ("AP BSSID {0} is a locally administered MAC" -f $bssid) }
    }
    $currentProfile = @($profiles | Where-Object { $_.SSID -eq $currentSsid } | Select-Object -First 1)
    if ($currentProfile.Count -gt 0) {
        $currentProfileCreated = $currentProfile[0].Created
    }
    if ($currentSsid -and ($currentSsid -match $hotspotRegex -or $currentSsid -match $winDefaultRegex)) {
        Add-Finding High 'Current Connection' ("Wi-Fi SSID in use looks like a hotspot: '{0}'" -f $currentSsid)
    }
    Write-Line ('Profiles found: {0} | Hotspot-like: {1}' -f $profiles.Count, $hotspotProfileCount) $(if ($hotspotProfileCount -gt 0) { 'Yellow' } else { 'Green' })

    Write-Step 5 'Inspecting network adapters (virtual / tethering / Wi-Fi Direct)...'
    $adapterRows = @()
    $virtUp = 0
    $vmUp = @()
    foreach ($a in @(Get-NetAdapter | Sort-Object @{ Expression = { "$($_.Status)" -ne 'Up' } }, Name)) {
        $desc  = "$($a.InterfaceDescription)"
        $class = Get-AdapterClass $desc
        $isUp  = ("$($a.Status)" -eq 'Up')
        $flag  = ''
        if ($isUp) {
            switch ($class) {
                'Hosted Network'         { $flag = 'bad';  $virtUp++; Add-Finding High   'Adapters' ('Hosted Network adapter is UP: {0} ({1})' -f $a.Name, $desc) }
                'Wi-Fi Direct / Hotspot' { $flag = 'bad';  $virtUp++; Add-Finding High   'Adapters' ('Wi-Fi Direct / hotspot virtual adapter is UP: {0} ({1})' -f $a.Name, $desc) }
                'USB / Phone tethering'  { $flag = 'bad';  $virtUp++; Add-Finding High   'Adapters' ('USB / phone tethering adapter is UP: {0} ({1})' -f $a.Name, $desc) }
                'Bluetooth PAN'          { $flag = 'warn'; $virtUp++; Add-Finding Medium 'Adapters' ('Bluetooth network adapter is UP: {0} ({1})' -f $a.Name, $desc) }
                'Virtual / VM / VPN'     { $flag = 'warn'; $vmUp += $a.Name }
            }
        }
        $adapterRows += [pscustomobject]@{ Cells = @($a.Name, $desc, "$($a.Status)", "$($a.MacAddress)", $class); Flag = $flag }
    }
    if ($vmUp.Count -gt 0) {
        Add-Finding Info 'Adapters' ('Virtual / VM / VPN adapters are UP: ' + ($vmUp -join ', '))
    }
    if ($virtUp -eq 0) { Write-Line 'No hotspot-related virtual adapters are up' Green }

    Write-Step 6 'Scanning connected devices and gateways...'
    $gwMap = @{
        '172.20.10.1'    = 'iPhone Personal Hotspot gateway'
        '192.168.43.1'   = 'Android hotspot gateway'
        '192.168.42.129' = 'Android USB tethering gateway'
        '192.168.49.1'   = 'Wi-Fi Direct group owner (Android)'
        '192.168.137.1'  = 'Windows ICS / Mobile Hotspot gateway'
    }
    $gwRows = @()
    foreach ($cfg in @(Get-NetIPConfiguration)) {
        $gw     = "$(@($cfg.IPv4DefaultGateway.NextHop)[0])"
        $myIps  = @($cfg.IPv4Address | ForEach-Object { $_.IPAddress })
        $label  = ''
        if ($gw -and $gwMap.ContainsKey($gw)) {
            $label = 'Connected THROUGH: ' + $gwMap[$gw]
            Add-Finding High 'Gateway' ("Default gateway {0} on '{1}' = {2}" -f $gw, $cfg.InterfaceAlias, $gwMap[$gw])
        }
        foreach ($ip in $myIps) {
            if ($ip -and $gwMap.ContainsKey($ip)) {
                $label = 'This PC is HOSTING: ' + $gwMap[$ip]
                Add-Finding High 'Gateway' ("This PC holds {0} on '{1}' = {2}" -f $ip, $cfg.InterfaceAlias, $gwMap[$ip])
            }
            if ($ip -and $ip -match '^192\.168\.137\.' -and $ip -ne '192.168.137.1') {
                $label = 'This PC is on the Windows ICS subnet'
                Add-Finding High 'Gateway' ("This PC address {0} on '{1}' is on the Windows ICS subnet 192.168.137.x" -f $ip, $cfg.InterfaceAlias)
            }
        }
        $flag = ''
        if ($label) { $flag = 'bad' }
        $gwRows += [pscustomobject]@{ Cells = @("$($cfg.InterfaceAlias)", ($myIps -join ', '), $gw, $label); Flag = $flag }
    }

    $ownIps = @(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { "$($_.IPAddress)" })
    $seen = @{}
    $deviceRows = @()
    $deviceCount = 0
    $randomMacCount = 0
    foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 | Sort-Object { [version]$_.IPAddress })) {
        $state = "$($n.State)"
        $mac   = "$($n.LinkLayerAddress)"
        $ip    = "$($n.IPAddress)"
        if (-not $mac)                                                       { continue }
        if ($mac -match '^(00-00-00-00-00-00|FF-FF-FF-FF-FF-FF)$')          { continue }
        if ($mac -match '^01-00-5E')                                         { continue }
        if ($state -notin 'Reachable', 'Stale', 'Permanent', 'Delay', 'Probe') { continue }
        if ($ip -match '^(22[4-9]|23\d|255)\.' -or $ip -match '\.255$' -or $ip -match '^169\.254\.') { continue }
        if ($ownIps -contains $ip)                                           { continue }
        $key = "$ip|$mac"
        if ($seen[$key]) { continue }
        $seen[$key] = $true

        $notes = @()
        $flag  = ''
        if ($ip -match '^192\.168\.137\.' -and $ip -ne '192.168.137.1') {
            $notes += 'Client on the Windows hotspot / ICS subnet'
            $flag = 'bad'
            Add-Finding High 'Connected Devices' ('Device {0} ({1}) is on the Windows hotspot / ICS subnet (192.168.137.x)' -f $ip, $mac)
        }
        if ($gwMap.ContainsKey($ip)) { $notes += $gwMap[$ip]; $flag = 'bad' }
        if ($mac -match '^[0-9A-F][26AE]-') { $notes += 'Randomized (private) MAC - typical of phones'; $randomMacCount++ ; if (-not $flag) { $flag = 'warn' } }
        $deviceCount++
        $deviceRows += [pscustomobject]@{ Cells = @($ip, $mac.ToLower(), "$($n.InterfaceAlias)", $state, ($notes -join '; ')); Flag = $flag }
    }
    Write-Line ('Connected devices: {0} | randomized MACs: {1}' -f $deviceCount, $randomMacCount)
    if ($deviceCount -gt 1) { Write-Line 'Note: Multiple devices detected - review the Connected Devices table' Yellow }

    foreach ($tc in $mobile.ClientList) {
        Add-Finding High 'Mobile Hotspot' ('Tethering client connected: {0} {1}' -f $tc.MAC, $tc.Host)
    }

    Write-Step 7 'Fingerprinting gateway, DHCP and route...'
    $fpScore = 0
    $fpReasons = @()
    $gwIp = ''
    $gwMac = ''
    $gwLocal = $false
    $dnsIsGw = $false
    $dhcpIsGw = $false
    $leaseText = '-'
    $leaseRecent = $false
    $leaseThisBoot = $false
    $leaseObtainedDt = $null
    $lease86400 = $false
    $localIpF = ''
    $localPrefix = 0
    $traceHit = ''
    $route = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1)
    if ($route.Count -gt 0) {
        $gwIp = "$($route[0].NextHop)"
        $ifIdx = [int]$route[0].InterfaceIndex
        $dnsList = @(Get-DnsClientServerAddress -InterfaceIndex $ifIdx -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
        $dnsIsGw = ($dnsList -contains $gwIp)
        $localCfg = @(Get-NetIPAddress -InterfaceIndex $ifIdx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^169\.254\.' } | Select-Object -First 1)
        if ($localCfg.Count -gt 0) { $localIpF = "$($localCfg[0].IPAddress)"; $localPrefix = [int]$localCfg[0].PrefixLength }
        $nb = @(Get-NetNeighbor -InterfaceIndex $ifIdx -IPAddress $gwIp -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress })
        if ($nb.Count -eq 0) {
            ping.exe -n 1 -w 500 $gwIp | Out-Null
            $nb = @(Get-NetNeighbor -InterfaceIndex $ifIdx -IPAddress $gwIp -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress })
        }
        if ($nb.Count -gt 0) {
            $gwMac = "$($nb[0].LinkLayerAddress)"
            $gwLocal = Test-LocalMac $gwMac
        }
        if ($gwLocal) { $fpScore += 2; $fpReasons += "gateway MAC $gwMac is locally administered" }
        $nicCfg = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled = True" | Where-Object { $_.DefaultIPGateway -contains $gwIp })
        if ($nicCfg.Count -gt 0) {
            $dhcpIsGw = ("$($nicCfg[0].DHCPServer)" -eq $gwIp)
            if ($nicCfg[0].DHCPLeaseObtained) {
                $leaseText = "$($nicCfg[0].DHCPLeaseObtained)"
                $leaseRecent = (((Get-Date) - [datetime]$nicCfg[0].DHCPLeaseObtained).TotalHours -lt 4)
                $leaseObtainedDt = [datetime]$nicCfg[0].DHCPLeaseObtained
                $leaseThisBoot = Test-InBoot $leaseObtainedDt
                if ($nicCfg[0].DHCPLeaseExpires -and ((([datetime]$nicCfg[0].DHCPLeaseExpires) - ([datetime]$nicCfg[0].DHCPLeaseObtained)).TotalSeconds -eq 86400)) { $lease86400 = $true }
                if ($gwLocal -and $lease86400) { $fpScore += 1; $fpReasons += 'DHCP lease lasts exactly 86400s with a local gateway MAC' }
            }
        }
        if ($dnsIsGw -and $dhcpIsGw -and $leaseRecent -and $leaseThisBoot) { $fpScore += 1; $fpReasons += 'DNS and DHCP both on gateway with lease under 4 h old this boot' }
        if ($gwLocal -and $leaseThisBoot -and $currentProfileCreated -and $leaseObtainedDt -and (Test-InBoot $currentProfileCreated) -and ($leaseObtainedDt -ge $currentProfileCreated)) { $fpScore += 1; $fpReasons += 'DHCP lease obtained after the current profile was created this boot' }
        if ($lease86400 -and $leaseThisBoot -and $dnsIsGw -and $dhcpIsGw -and $currentProfileCreated -and (Test-InBoot $currentProfileCreated) -and $leaseObtainedDt -and ($leaseObtainedDt -ge $currentProfileCreated) -and $localIpF -and (($gwIp -split '\.')[3] -eq '1') -and (($localIpF -split '\.')[3] -eq '2') -and ($localPrefix -eq 24)) { $fpScore += 2; $fpReasons += 'Faker DHCP pattern gateway .1 client .2 lease 86400 after profile creation this boot' }
        elseif ($lease86400 -and $leaseThisBoot -and $dnsIsGw -and $dhcpIsGw -and $currentProfileCreated -and (Test-InBoot $currentProfileCreated) -and $leaseObtainedDt -and ($leaseObtainedDt -ge $currentProfileCreated) -and $localIpF -and ($localPrefix -eq 24) -and ($gwIp -match '^192\.168\.\d+\.1$')) { $fpScore += 1; $fpReasons += 'Faker DHCP pattern gateway 192.168.x.1 lease 86400 after profile creation this boot' }
        if ($newProfileThisBoot) { $fpScore += 2; $fpReasons += "new network profile this boot: $newProfileName" }
        if ($bssidLocal) { $fpScore += 1; $fpReasons += "AP BSSID $bssid is locally administered" }
        $wlanBootHit = $false
        if ($currentSsid) {
            $wlanEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Id = 8001; StartTime = $scanStart } -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object { $_.Message -like "*$currentSsid*" })
            $wlanBootHit = ($wlanEvents.Count -gt 0)
        }
        if ($wlanBootHit -and ($newProfileThisBoot -or $hotspotProfileThisBoot)) { $fpScore += 1; $fpReasons += 'current SSID connected this boot with a new or hotspot-like profile' }
        $npBootHit = $false
        $npName = if ($currentSsid) { $currentSsid } elseif ($currentNames.Count -gt 0) { ($currentNames[0] -split ' \[')[0] } else { '' }
        if ($npName) {
            $npEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-NetworkProfile/Operational'; Id = 10000; StartTime = $scanStart } -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object { $_.Message -like "*$npName*" })
            $npBootHit = ($npEvents.Count -gt 0)
        }
        if ($npBootHit -and ($newProfileThisBoot -or $hotspotProfileThisBoot)) { $fpScore += 1; $fpReasons += 'network profile connected this boot with a new or hotspot-like profile' }
        $monoHit = ''
        if (-not $SkipTrace -and $gwIp) {
            foreach ($target in @('1.1.1.1', '8.8.8.8')) {
                Write-Host ("Tracing route to {0}" -f $target) -ForegroundColor DarkGray
                $tr = (& tracert.exe -d -h 4 -w 500 $target 2>&1 | Out-String)
                $foundPublic = $false
                $prevHop = $null
                foreach ($line in ($tr -split "`r?`n")) {
                    if ($line -match '^\s*(\d+)\s+(.*)$') {
                        $hopNum = [int]$Matches[1]
                        $rest = $Matches[2]
                        if ($rest -match '(\d+\.\d+\.\d+\.\d+)') {
                            $hopIp = $Matches[1]
                            $times = @([regex]::Matches($rest, '(<1|\d+)\s*ms') | ForEach-Object { if ($_.Groups[1].Value -eq '<1') { 1 } else { [int]$_.Groups[1].Value } })
                            $minT = if ($times.Count -gt 0) { ($times | Measure-Object -Minimum).Minimum } else { $null }
                            if ($prevHop -and $null -ne $minT -and $null -ne $prevHop.Min -and $minT -lt ($prevHop.Min - 5) -and -not $monoHit) { $monoHit = "$target hop $hopNum $hopIp ${minT}ms after hop $($prevHop.Num) $($prevHop.Min)ms" }
                            if ($null -ne $minT) { $prevHop = [pscustomobject]@{ Num = $hopNum; Ip = $hopIp; Min = $minT } }
                            if (-not (Test-PrivateIp $hopIp) -and -not $foundPublic) {
                                if ($null -ne $minT -and $minT -le 2) { $traceHit = "$target hop $hopNum $hopIp ${minT}ms" }
                                $foundPublic = $true
                            }
                        }
                    }
                }
            }
        }
        if ($monoHit) { $fpScore += 1; $fpReasons += "trace time drops between hops: $monoHit" }
        $traceSuspect = $false
        if ($traceHit) {
            $fpScore += 2
            $fpReasons += "first public trace hop at <=2ms: $traceHit"
            $traceParts = $traceHit -split '\s+'
            if ($traceParts.Count -ge 4) {
                $hopIp2 = $traceParts[3]
                $hopMs = [int]($traceParts[4] -replace 'ms', '')
                $pingOut = (& ping.exe -n 3 -w 800 $hopIp2 2>&1 | Out-String)
                $pingTimes = @([regex]::Matches($pingOut, '(?:time|tiempo)[=<](<1|\d+)ms') | ForEach-Object { if ($_.Groups[1].Value -eq '<1') { 1 } else { [int]$_.Groups[1].Value } })
                if ($pingTimes.Count -gt 0) {
                    $pingMin = ($pingTimes | Measure-Object -Minimum).Minimum
                    if ($pingMin -gt ($hopMs + 20)) { $traceSuspect = $true }
                }
            }
        }
        if ($traceSuspect) { $fpScore += 2; $fpReasons += "direct ping to trace hop is over 20ms slower than the traced hop: $traceHit" }
        $mcDeltaText = 'Skipped'
        if ($ServerAddress) {
            $mcDeltaText = 'Inconclusive'
            try {
                $srvHost = $ServerAddress
                $srvPort = 25565
                if ($ServerAddress -match '^(.+):(\d+)$') { $srvHost = $Matches[1]; $srvPort = [int]$Matches[2] }
                $srvIp = $srvHost
                if ($srvHost -notmatch '^\d+\.\d+\.\d+\.\d+$') { $srvIp = "$(@([System.Net.Dns]::GetHostAddresses($srvHost) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)[0])" }
                $icmpOut = (& ping.exe -n 5 -w 800 $srvIp 2>&1 | Out-String)
                $icmpTimes = @([regex]::Matches($icmpOut, '(?:time|tiempo)[=<](<1|\d+)ms') | ForEach-Object { if ($_.Groups[1].Value -eq '<1') { 1 } else { [int]$_.Groups[1].Value } })
                $tcpTimes = @()
                for ($i = 0; $i -lt 5; $i++) {
                    $tcpClient = New-Object System.Net.Sockets.TcpClient
                    $sw = [System.Diagnostics.Stopwatch]::StartNew()
                    try {
                        $async = $tcpClient.BeginConnect($srvIp, $srvPort, $null, $null)
                        if ($async.AsyncWaitHandle.WaitOne(1500)) { $sw.Stop(); $tcpClient.EndConnect($async); $tcpTimes += [int]$sw.Elapsed.TotalMilliseconds }
                    } catch { } finally { $sw.Stop(); $tcpClient.Close() }
                }
                if ($icmpTimes.Count -gt 0 -and $tcpTimes.Count -ge 3) {
                    $icmpMin = ($icmpTimes | Measure-Object -Minimum).Minimum
                    $tcpMin = ($tcpTimes | Measure-Object -Minimum).Minimum
                    $mcDelta = $tcpMin - $icmpMin
                    $mcDeltaText = "icmp ${icmpMin}ms tcp ${tcpMin}ms delta ${mcDelta}ms"
                    if ($mcDelta -ge 20) { $fpScore += 2; $fpReasons += 'TCP RTT exceeds ICMP RTT by at least 20ms to the configured server' }
                }
            } catch { $mcDeltaText = 'Inconclusive' }
        }
        Add-Extra 'Server TCP vs ICMP RTT' $mcDeltaText $(if ($mcDeltaText -match 'delta') { 'warn' } else { '' })
        Add-Extra 'Gateway MAC' $(if ($gwMac) { $gwMac } else { 'Unknown' }) ''
        Add-Extra 'Gateway MAC locally administered' "$gwLocal" $(if ($gwLocal) { 'warn' } else { '' })
        Add-Extra 'DNS server is gateway' "$dnsIsGw" $(if ($dnsIsGw) { 'warn' } else { '' })
        Add-Extra 'DHCP server is gateway' "$dhcpIsGw" $(if ($dhcpIsGw) { 'warn' } else { '' })
        Add-Extra 'DHCP lease obtained' $leaseText ''
        Add-Extra 'WLAN connect event this boot' "$wlanBootHit" $(if ($wlanBootHit) { 'warn' } else { '' })
        Add-Extra 'NetworkProfile connect event this boot' "$npBootHit" $(if ($npBootHit) { 'warn' } else { '' })
        Add-Extra 'First public trace hop <=2ms' $(if ($traceHit) { $traceHit } else { 'None' }) $(if ($traceHit) { 'warn' } else { '' })
        Add-Extra 'Trace time drop between hops' $(if ($monoHit) { $monoHit } else { 'None' }) $(if ($monoHit) { 'warn' } else { '' })
        Add-Extra 'Gateway fingerprint score' "$fpScore" $(if ($fpScore -ge 2) { 'warn' } else { '' })
        $fpText = ($fpReasons | Where-Object { $_ }) -join '; '
        if ($fpScore -ge 5) { Add-Finding High 'Gateway Fingerprint' ("Score {0} - {1}" -f $fpScore, $fpText) }
        elseif ($fpScore -ge 2) { Add-Finding Medium 'Gateway Fingerprint' ("Score {0} - {1}" -f $fpScore, $fpText) }
        elseif ($fpScore -gt 0) { Write-Line ("Gateway fingerprint score: {0} ({1})" -f $fpScore, $fpText) }
    } else {
        Write-Line 'No default IPv4 route found' Yellow
    }

    Write-Step 8 'Running extra checks (ICS, event log, remote tools, VM)...'

    $ics = Get-Service -Name 'SharedAccess' -ErrorAction SilentlyContinue
    $icsState = 'Not present'
    if ($ics) { $icsState = $ics.Status.ToString() }
    $icsFlag = ''
    if ($icsState -eq 'Running') {
        $icsFlag = 'warn'
        Add-Finding Info 'ICS' 'Internet Connection Sharing service is running (can also come from Hyper-V / WSL / Docker)'
    }
    Add-Extra 'Internet Connection Sharing service (SharedAccess)' $icsState $icsFlag

    $since = $scanStart
    $hotspotEvtRegex = 'Mobile Hotspot|cobertura inal|Zona con cobertura'
    $icsEvtRegex     = 'Internet Connection Sharing|Conexi.n compartida'
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7036; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match $hotspotEvtRegex -or $_.Message -match $icsEvtRegex } |
        Select-Object -First 15)
    $hsEvents = @($events | Where-Object { $_.Message -match $hotspotEvtRegex })
    if ($hsEvents.Count -gt 0) {
        $latest = $hsEvents[0].TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        Add-Finding Medium 'Event Log' ('Mobile Hotspot service changed state {0} time(s) in the last {1} day(s) - latest {2}' -f $hsEvents.Count, $EventDays, $latest)
    }
    $eventRows = @()
    foreach ($ev in $events) {
        $msg = ($ev.Message -split "`r?`n")[0]
        $flag = ''
        if ($ev.Message -match $hotspotEvtRegex) { $flag = 'warn' }
        $eventRows += [pscustomobject]@{ Cells = @($ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $msg); Flag = $flag }
    }

    $remoteRegex = '^(AnyDesk|TeamViewer.*|rustdesk|parsecd?|chrome_remote_desktop.*|remoting_host|UltraViewer.*|winvnc|vncserver|tvnserver|uvnc_service|Splashtop.*|SRService|sunshine|moonlight|nxserver|nomachine|LogMeIn.*|ammyy.*|Supremo.*|radmin|rutserv|rfusclient|ToDesk.*|SunloginClient|msra|QuickAssist|ScreenConnect.*|meshagent|dwagent|HopToDesk)$'
    $remote = @(Get-Process | Where-Object { $_.ProcessName -match $remoteRegex } | Select-Object -ExpandProperty ProcessName -Unique)
    if ($remote.Count -gt 0) {
        Add-Finding Medium 'Remote Tools' ('Remote-access tool(s) running: ' + ($remote -join ', '))
        Add-Extra 'Remote-access tools running' ($remote -join ', ') 'warn'
    } else {
        Add-Extra 'Remote-access tools running' 'None' ''
    }
    if (Get-Process -Name 'mstsc' -ErrorAction SilentlyContinue) { Add-Finding Info 'Remote Tools' 'Remote Desktop client (mstsc) is open'; Add-Extra 'RDP client (mstsc)' 'Open' 'warn' }

    $rdpEnabled  = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0)
    $rdpSessions = @(Get-NetTCPConnection -LocalPort 3389 -State Established -ErrorAction SilentlyContinue)
    if ($rdpSessions.Count -gt 0) {
        Add-Finding High 'RDP' ('Active incoming RDP session(s): ' + (($rdpSessions | ForEach-Object { $_.RemoteAddress }) -join ', '))
        Add-Extra 'Incoming RDP session' (($rdpSessions | ForEach-Object { $_.RemoteAddress }) -join ', ') 'bad'
    } elseif ($rdpEnabled) {
        Add-Finding Info 'RDP' 'Remote Desktop is enabled on this PC (no active session)'
        Add-Extra 'Remote Desktop (incoming)' 'Enabled, no active session' 'warn'
    } else {
        Add-Extra 'Remote Desktop (incoming)' 'Disabled' ''
    }

    $vmRegex = 'virtual|vmware|virtualbox|vbox|kvm|qemu|xen|hyper-v|parallels|bochs|bhyve'
    $hwText  = ('{0} | {1} | {2} | {3}' -f $cs.Manufacturer, $cs.Model, $bios.Manufacturer, $bios.SMBIOSBIOSVersion)
    if ($hwText -match $vmRegex) {
        Add-Finding Medium 'Virtual Machine' ('System looks like a virtual machine: ' + $hwText)
        Add-Extra 'Running inside a virtual machine' ('YES - ' + $hwText) 'bad'
    } else {
        Add-Extra 'Running inside a virtual machine' ('No - ' + $hwText) ''
    }

    $fakerDir = Join-Path $env:APPDATA '.faker'
    $fakerDll = Join-Path $fakerDir 'win_redirect.dll'
    $fakerSys = Join-Path $fakerDir 'WinDivert64.sys'
    $artifactHits = @()
    if (Test-Path -LiteralPath $fakerDll) { $artifactHits += 'win_redirect.dll in the Faker APPDATA folder' }
    if (Test-Path -LiteralPath $fakerSys) { $artifactHits += 'WinDivert64.sys in the Faker APPDATA folder' }
    if ($artifactHits.Count -gt 0) { Add-Finding High 'Faker Artifact' ("Faker files found: " + ($artifactHits -join '; ')) }
    $javaFaker = @(Get-CimInstance Win32_Process -Filter "Name='java.exe' OR Name='javaw.exe'" | Where-Object { $_.CommandLine -match 'faker' })
    if ($javaFaker.Count -gt 0) { Add-Finding High 'Faker Artifact' 'Java process command line contains faker' }
    $fakerProcess = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^faker(-.*)?\.exe$' -or $_.ExecutablePath -match 'faker' })
    if ($fakerProcess.Count -gt 0) { Add-Finding High 'Faker Artifact' ('Faker process running: ' + (($fakerProcess | ForEach-Object { $_.Name }) -join ', ')) }
    $fakerListeners = @(Get-NetTCPConnection -LocalPort 25565 -State Listen -ErrorAction SilentlyContinue)
    foreach ($listen in $fakerListeners) {
        $owner = Get-Process -Id $listen.OwningProcess -ErrorAction SilentlyContinue
        if ($owner -and $owner.ProcessName -match '^(java|javaw)$') { Add-Finding Medium 'Faker Artifact' 'Java process listening on port 25565' }
    }
    $fakerDrivers = @(Get-CimInstance Win32_SystemDriver | Where-Object { ($_.Name -match 'WinDivert' -or $_.PathName -match 'WinDivert') -and $_.State -eq 'Running' })
    if ($fakerDrivers.Count -gt 0) { Add-Finding Medium 'Faker Artifact' 'WinDivert driver is running' }
    $knownDllHash = '8663CC507D639965406B06CE7F7F229B095E5023EB5058F306D89BCAFECE1526'
    $knownSysHash = '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
    $hashHits = @()
    if (Test-Path -LiteralPath $fakerDir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $fakerDir -File -ErrorAction SilentlyContinue)) {
            if ($f.Name -eq 'win_redirect.dll' -or $f.Name -eq 'WinDivert64.sys') { continue }
            $fh = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            if ($fh -eq $knownDllHash -or $fh -eq $knownSysHash) { $hashHits += $f.Name }
        }
    }
    if ($hashHits.Count -gt 0) { Add-Finding High 'Faker Artifact' ("Known Faker file hash found in APPDATA folder: " + ($hashHits -join ', ')) }
    if ($fakerDrivers.Count -gt 0 -or (Test-Path -LiteralPath $fakerDir)) {
        $port80Listeners = @(Get-NetTCPConnection -LocalPort 80 -State Listen -ErrorAction SilentlyContinue)
        foreach ($listen in $port80Listeners) {
            $owner = Get-Process -Id $listen.OwningProcess -ErrorAction SilentlyContinue
            if ($owner -and $owner.ProcessName -match '^(java|javaw)$') { Add-Finding Medium 'Faker Artifact' 'Java process listening on port 80 with WinDivert or Faker folder present' }
        }
    }
    Add-Extra 'Last boot / uptime' ("$bootText  ($uptimeText)") ''
    Add-Extra 'Currently connected networks' ($(if ($currentNames.Count) { $currentNames -join ', ' } else { 'None' })) ''
    if ($currentSsid) { Add-Extra 'Current Wi-Fi SSID' $currentSsid '' }
    Write-Line 'Extra checks done' Green

    $fakerCats = @('Hosted Network', 'Mobile Hotspot', 'Network Profile', 'Current Connection', 'Adapters', 'Gateway', 'Connected Devices', 'Gateway Fingerprint', 'Event Log', 'RDP', 'Faker Artifact')
    $relHigh = @($script:Findings | Where-Object { $_.Severity -eq 'High' -and $_.Category -in $fakerCats } | Select-Object -ExpandProperty Category -Unique).Count
    $medCats = @('Network Profile', 'Current Connection', 'Gateway Fingerprint')
    $relMed = @($script:Findings | Where-Object { $_.Severity -eq 'Medium' -and $_.Category -in $medCats } | Select-Object -ExpandProperty Category -Unique).Count
    $fakerDetected = ($relHigh -ge 1 -or $relMed -ge 2)

    if ($Detailed) {
    $high = @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count
    $medium = @($script:Findings | Where-Object { $_.Severity -eq 'Medium' }).Count
    $suspicious = $high + $medium

    function Write-Kv([string]$key, [string]$value, [bool]$bad) {
        $color = 'Green'
        if ($bad) { $color = 'Red' }
        Write-Host ('  ' + $key + ': ') -NoNewline -ForegroundColor Cyan
        Write-Host $value -ForegroundColor $color
    }

    Write-Host ''
    Write-Host 'SUMMARY:' -ForegroundColor Cyan
    Write-Kv 'Suspicious Activities' "$suspicious" ($suspicious -gt 0)
    Write-Kv 'Hotspot Profiles'      "$hotspotProfileCount" ($hotspotProfileCount -gt 0)
    Write-Kv 'Hosted Network'        $(if ($hosted.Active) { 'ACTIVE' } else { 'Inactive' }) $hosted.Active
    Write-Kv 'Mobile Hotspot'        $(if ($mobileActive) { 'RUNNING' } else { 'Stopped' }) $mobileActive
    Write-Kv 'Virtual Adapters'      "$virtUp" ($virtUp -gt 0)
    Write-Kv 'Connected Devices'     "$deviceCount" $false
    Write-Kv 'Remote Tools'          "$($remote.Count)" ($remote.Count -gt 0)
    Write-Kv 'Verdict'               $(if ($fakerDetected) { 'FAKER DETECTED' } else { 'FAKER NOT DETECTED' }) $fakerDetected
    Write-Host ''
    Write-Host 'Script complete. Press any key to exit...' -ForegroundColor Green
    try { $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') } catch { Read-Host | Out-Null }
    } else {
        if ($fakerDetected) { Write-Host 'FAKER DETECTED' -ForegroundColor Red } else { Write-Host 'FAKER NOT DETECTED' -ForegroundColor Green }
        Write-Host 'Press any key to exit...' -ForegroundColor Gray
        try { $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') } catch { Read-Host | Out-Null }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $forward = @{}
    for ($i = 0; $i -lt $args.Count; $i++) {
        switch ($args[$i]) {
            '-Detailed' { $forward['Detailed'] = $true }
            '-SkipTrace' { $forward['SkipTrace'] = $true }
            '-EventDays' { $i++; $forward['EventDays'] = [int]$args[$i] }
            '-ServerAddress' { $i++; $forward['ServerAddress'] = [string]$args[$i] }
            default { throw "Unknown parameter: $($args[$i])" }
        }
    }
    Invoke-FakerFinder @forward
}
