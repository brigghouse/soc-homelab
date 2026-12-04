[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$labVmNames = @('DC01', 'WS01', 'WAZUH01')
$vbox = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
if ($vbox) {
    $vboxPath = $vbox.Source
}
else {
    $defaultPath = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    if (Test-Path -LiteralPath $defaultPath) {
        $vboxPath = $defaultPath
    }
    else {
        throw 'VBoxManage.exe was not found. Install VirtualBox or add VBoxManage.exe to PATH.'
    }
}

function ConvertFrom-VBoxMachineReadable {
    param([string[]]$Lines)

    $values = @{}
    foreach ($line in $Lines) {
        if ($line -match '^([^=]+)="(.*)"$') {
            $values[$Matches[1]] = $Matches[2]
        }
        elseif ($line -match '^([^=]+)=(.*)$') {
            $values[$Matches[1]] = $Matches[2]
        }
    }
    return $values
}

$registeredLines = @(& $vboxPath list vms)
if ($LASTEXITCODE -ne 0) {
    throw "VBoxManage list vms failed with exit code $LASTEXITCODE."
}

$registered = @{}
foreach ($line in $registeredLines) {
    if ($line -match '^"(?<name>.+)"\s+\{(?<id>[0-9a-fA-F-]+)\}$') {
        $registered[$Matches['name']] = $Matches['id']
    }
}

$vmRows = foreach ($name in $labVmNames) {
    if (-not $registered.ContainsKey($name)) {
        [PSCustomObject]@{
            Name = $name
            Registered = $false
            State = 'not registered'
            OS = ''
            CPUs = ''
            MemoryMB = ''
        }
        continue
    }

    $infoLines = @(& $vboxPath showvminfo $registered[$name] --machinereadable)
    if ($LASTEXITCODE -ne 0) {
        [PSCustomObject]@{
            Name = $name
            Registered = $true
            State = 'query failed'
            OS = ''
            CPUs = ''
            MemoryMB = ''
        }
        continue
    }

    $info = ConvertFrom-VBoxMachineReadable -Lines $infoLines
    [PSCustomObject]@{
        Name = $name
        Registered = $true
        State = $info['VMState']
        OS = $info['ostype']
        CPUs = $info['cpus']
        MemoryMB = $info['memory']
    }
}

$networkLines = @(& $vboxPath list natnets --long)
$networkExitCode = $LASTEXITCODE
$networks = @()
if ($networkExitCode -eq 0) {
    $network = $null
    foreach ($line in $networkLines) {
        if ($line -match '^Name:\s*(?<value>.+)$') {
            if ($network -and $network.Name -eq 'LabNet') {
                $networks += [PSCustomObject]$network
            }
            $network = @{ Name = $Matches['value'].Trim() }
        }
        elseif ($network -and $line -match '^(?<key>Enabled|Network|DHCP Server):\s*(?<value>.*)$') {
            $field = switch ($Matches['key']) {
                'DHCP Server' { 'DHCP' }
                default { $Matches['key'] }
            }
            $network[$field] = $Matches['value'].Trim()
        }
    }
    if ($network -and $network.Name -eq 'LabNet') {
        $networks += [PSCustomObject]$network
    }
}

$lines = @(
    '# SOC lab host inventory',
    '',
    "Observed (UTC): $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss'))",
    '',
    '> This is a read-only inventory of VirtualBox definitions and host-side network settings. It does not confirm guest boot, domain health, agent connectivity, or alert ingestion.',
    '',
    '## Virtual machines',
    '',
    '| Name | Registered | State | Guest OS | vCPU | RAM (MB) |',
    '|---|---|---|---|---:|---:|'
)

foreach ($vm in $vmRows) {
    $lines += "| $($vm.Name) | $($vm.Registered) | $($vm.State) | $($vm.OS) | $($vm.CPUs) | $($vm.MemoryMB) |"
}

$lines += @('', '## NAT network', '', '| Name | Network | Enabled | DHCP |', '|---|---|---|---|')
if ($networks.Count -eq 0) {
    $lines += '| *(LabNet not reported)* | | | |'
}
else {
    foreach ($network in $networks) {
        $lines += "| $($network.Name) | $($network.Network) | $($network.Enabled) | $($network.DHCP) |"
    }
}

$lines += @(
    '',
    '## Evidence boundary',
    '',
    'VirtualBox metadata is not guest telemetry. Check the guest console, domain services, Wazuh agents and received alerts separately before claiming the lab is operational.',
    ''
)

$report = $lines -join [Environment]::NewLine
if ($OutputPath) {
    $resolvedOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $parent = Split-Path -Parent $resolvedOutput
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($resolvedOutput, $report + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    Write-Output "Wrote read-only inventory to $resolvedOutput"
}
else {
    Write-Output $report
}
