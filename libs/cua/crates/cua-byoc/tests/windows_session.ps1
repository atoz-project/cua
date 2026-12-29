# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Cua AI, Inc.

# Exercise the shipped discovery script with synthetic observations only.
$ErrorActionPreference = 'Stop'
$bw = [Diagnostics.Stopwatch]::StartNew()
$sys = $PSScriptRoot
if (-not $env:COMPUTERNAME) { $env:COMPUTERNAME = 'FIXTURE' }

class CuaWts {
    static [string] $Case
    static [int] $Scans

    static [int[]] Ids([int] $state) {
        [CuaWts]::Scans++
        if ($state -ne 0) { throw 'unexpected WTS state' }
        if ([CuaWts]::Case -eq 'bare') { return @() }
        if ([CuaWts]::Case -eq 'late' -and [CuaWts]::Scans -eq 1) { return @(1) }
        return @(1, 2)
    }

    static [int] Console() {
        if ([CuaWts]::Case -eq 'remote') { return 1 }
        return 2
    }

    static [string] User([int] $id) {
        if ($id -eq 1) { return 'Administrator' }
        return 'sandbox'
    }

    static [string] User([int] $id, [int] $field) {
        if ($field -ne 7 -or [CuaWts]::Case -eq 'domain') { return 'FOREIGN' }
        return $env:COMPUTERNAME
    }

    static [bool] HasGroup([int] $processId, [string] $group, [string] $owner) {
        return ([CuaWts]::Case -ne 'wrong-owner' -and $owner -eq 'expected' -and $group -eq 'S-1-5-32-544' -and $processId -eq 42)
    }
}

function Log($message) {}
function Add-Type {}
function ExpPids($s) { return 42 }
function Get-LocalUser { return @{ SID = @{ Value = 'expected' } } }
function Get-ItemProperty {
    if ($case -eq 'unreadable') { throw 'unreadable Winlogon' }
    if ($case -eq 'bare') { return @{} }
    $name = if ($case -eq 'drift') { 'Administrator' } else { 'sandbox' }
    return @{ AutoAdminLogon = '1'; DefaultUserName = $name }
}
function Start-Sleep {
    if ($case -ne 'late' -or [CuaWts]::Scans -gt 1) { throw 'end simulated wait' }
}

function Test-Discovery([string]$case, [bool]$requireSandbox, [string]$expected) {
    [CuaWts]::Case = $case
    [CuaWts]::Scans = 0
    try {
        . (Join-Path $PSScriptRoot '../src/bootstrap/session.ps1')
        $result = if ($reuseUser) { $reuseUser } else { 'initialize' }
    } catch {
        $result = $_.Exception.Message
    }
    if ($result -ne $expected) { throw "$case returned '$result', expected '$expected'" }
    if ($case -eq 'late' -and [CuaWts]::Scans -ne 2) { throw 'missing retry' }
}

Test-Discovery 'bare' $false 'initialize'
Test-Discovery 'bare' $true 'invalid prewarmed account'
Test-Discovery 'valid' $true 'sandbox'
Test-Discovery 'late' $true 'sandbox'
Test-Discovery 'drift' $true 'invalid prewarmed account'
Test-Discovery 'unreadable' $true 'unreadable Winlogon'
foreach ($case in 'remote', 'domain', 'wrong-owner') {
    Test-Discovery $case $true 'prewarmed session unavailable'
}
'SESSION_OK ' + $PSVersionTable.PSVersion
