#!/usr/bin/env pwsh
<#
.SYNOPSIS
MTD Honeynet System - Interactive Project Runner (Windows)

.DESCRIPTION
Quick launcher for MTD Honeynet diagnostic and testing tools.

.EXAMPLE
.\run.ps1
.\run.ps1 -Test
.\run.ps1 -Diagnostic
#>

param(
    [switch]$Test,
    [switch]$Diagnostic,
    [switch]$Help
)

$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ====================================================================
# ISSUE #1 FIXED: Dynamic Python Detection
# ====================================================================
function Get-PythonPath {
    $paths = @()
    
    # Add known Python paths
    if (Test-Path "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe") {
        return "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe"
    }
    if (Test-Path "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe") {
        return "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe"  
    }
    if (Test-Path "$env:ProgramFiles\Python314\python.exe") {
        return "$env:ProgramFiles\Python314\python.exe"
    }
    if (Test-Path "$env:ProgramFiles\Python311\python.exe") {
        return "$env:ProgramFiles\Python311\python.exe"
    }
    if (Test-Path "$env:ProgramFiles\Python310\python.exe") {
        return "$env:ProgramFiles\Python310\python.exe"
    }
    
    # Try PATH
    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($py) {
        return $py.Source
    }
    
    return $null
}

Write-Host ""
$PythonPath = Get-PythonPath

# ====================================================================
# ISSUE #2 FIXED: Error Handling for Missing Python
# ====================================================================
if (!$PythonPath) {
    Write-Host "ERROR: Python not found!" -ForegroundColor Red
    Write-Host "Please install Python 3.10+ from https://www.python.org/downloads/" -ForegroundColor Yellow
    exit 1
}

$PyName = Split-Path -Leaf $PythonPath
Write-Host "Python detected: $PyName" -ForegroundColor Green
Write-Host ""

function Show-Banner {
    Write-Host ""
    Write-Host "████████████████████████████████████████████████████████████" -ForegroundColor Cyan
    Write-Host "█  MTD HONEYNET SYSTEM - Windows Project Runner             █" -ForegroundColor Cyan
    Write-Host "████████████████████████████████████████████████████████████" -ForegroundColor Cyan
    Write-Host ""
}

function Show-Menu {
    Write-Host "Choose an action:" -ForegroundColor Yellow
    Write-Host "  1 - Run Diagnostic (environment check)" -ForegroundColor Green
    Write-Host "  2 - Run MTD Tests (security verification)" -ForegroundColor Green
    Write-Host "  3 - View Execution Guide" -ForegroundColor Green
    Write-Host "  4 - Exit" -ForegroundColor Gray
    Write-Host ""
}

# ====================================================================
# ISSUE #3 FIXED: Error Handling in Functions
# ====================================================================
function Run-Script {
    param([string]$Script)
    
    if (!(Test-Path $Script)) {
        Write-Host "ERROR: Script not found: $Script" -ForegroundColor Red
        return $false
    }
    
    try {
        & $PythonPath "$Script"
        return $?
    }
    catch {
        Write-Host "ERROR: Failed to run script: $_" -ForegroundColor Red
        return $false
    }
}

function Run-Diagnostic {
    Write-Host "Running diagnostic..." -ForegroundColor Cyan
    Write-Host ""
    Run-Script "$ProjectDir\run_project.py"
}

function Run-Tests {
    Write-Host "Running MTD tests..." -ForegroundColor Cyan
    Write-Host ""
    Run-Script "$ProjectDir\run_standalone_tests.py"
}

# ====================================================================
# ISSUE #4 FIXED: Better Guide Display
# ====================================================================
function Show-Guide {
    $guide = "$ProjectDir\EXECUTION_GUIDE.md"
    if (Test-Path $guide) {
        Write-Host "Displaying guide..." -ForegroundColor Cyan
        Write-Host ""
        Get-Content $guide | Out-Host -Paging
    } else {
        Write-Host "ERROR: Guide not found: $guide" -ForegroundColor Red
        Write-Host "Available markdown files:" -ForegroundColor Yellow
        Get-ChildItem "$ProjectDir\*.md" -ErrorAction SilentlyContinue | ForEach-Object {
            Write-Host "  - $($_.Name)" -ForegroundColor Green
        }
    }
}

function Show-Help {
    Write-Host "MTD Honeynet - Usage" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Commands:" -ForegroundColor Green
    Write-Host "  .\run.ps1              # Interactive menu"
    Write-Host "  .\run.ps1 -Test        # Run security tests"
    Write-Host "  .\run.ps1 -Diagnostic  # Check environment"
    Write-Host "  .\run.ps1 -Help        # Show this help"
    Write-Host ""
}

# ====================================================================
# MAIN: COMMAND-LINE HANDLING
# ====================================================================
Show-Banner

if ($Help) {
    Show-Help
    exit 0
}

if ($Diagnostic) {
    Run-Diagnostic
    exit 0
}

if ($Test) {
    Run-Tests
    exit 0
}

# ====================================================================
# ISSUE #5 FIXED: Better Menu Input Validation
# ====================================================================
while ($true) {
    Show-Menu
    $choice = Read-Host "Enter your choice"
    
    switch ($choice.Trim()) {
        "1" {
            Run-Diagnostic
            Read-Host "Press Enter to continue"
        }
        "2" {
            Run-Tests
            Read-Host "Press Enter to continue"
        }
        "3" {
            Show-Guide
        }
        "4" {
            Write-Host "Exiting..." -ForegroundColor Yellow
            exit 0
        }
        default {
            Write-Host "Invalid choice. Please enter 1, 2, 3, or 4" -ForegroundColor Red
        }
    }
    Write-Host ""
}
