# Installs ZenGrep from a folder with zrg.exe and zrg-grep-shim.exe, and removes it again, checking
# what that leaves behind. Changes the user PATH and PowerShell profile, so only for CI machines.
param([Parameter(Mandatory)][string]$BinDir)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Assert([bool]$Ok, [string]$What) {
    if (-not $Ok) { throw "failed: $What" }
    Write-Host "ok: $What"
}
function Get-Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
function Get-RawPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
    [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
}
function Get-Profiles {
    foreach ($folder in 'WindowsPowerShell', 'PowerShell') {
        $file = Join-Path ([Environment]::GetFolderPath('MyDocuments')) "$folder\profile.ps1"
        if (Test-Path -LiteralPath $file) { [IO.File]::ReadAllText($file) } else { '' }
    }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('zrg-test ' + [guid]::NewGuid().ToString('N'))
$stage = Join-Path $root 'stage'
$prefix = Join-Path $root 'tools\bin'
$null = New-Item -ItemType Directory -Path $stage, $prefix
foreach ($name in 'zrg.exe', 'zrg-grep-shim.exe') { Copy-Item (Join-Path $BinDir $name) $stage }
$install = Join-Path $stage 'install.ps1'
Copy-Item (Join-Path $PSScriptRoot '..\scripts\install.ps1') $install
$foreign = Join-Path $env:SystemRoot 'System32\where.exe'
$rg = Join-Path $prefix 'rg.exe'
Copy-Item $foreign $rg
$path_before = Get-RawPath
$profiles_before = @(Get-Profiles) -join '|'

try {
    & $install -Prefix $prefix -Mode full -DryRun
    Assert (@(Get-ChildItem $prefix).Count -eq 1 -and (Get-RawPath) -ceq $path_before) 'a dry run changes nothing'

    & $install -Prefix $prefix -Mode full
    foreach ($name in 'zrg', 'rg', 'zrg-grep-shim', 'grep', 'egrep', 'fgrep') {
        Assert (Test-Path -LiteralPath (Join-Path $prefix "$name.exe")) "$name.exe is installed"
    }
    Assert ((Get-Hash $rg) -eq (Get-Hash (Join-Path $stage 'zrg.exe'))) 'rg.exe is zrg'
    Assert ((Get-Hash "$rg.stock") -eq (Get-Hash $foreign)) 'the previous rg.exe is kept'
    Assert ("$(& $rg --version)" -match 'ripgrep|ZenGrep') 'rg.exe runs'
    Assert (Test-Path -LiteralPath (Join-Path $root 'tools\share\powershell\_zrg.ps1')) 'completion is installed'
    . (Join-Path $root 'tools\share\powershell\_zrg.ps1')
    $path_full = Get-RawPath
    Assert (@($path_full.Split(';') | Where-Object { $_ -eq $prefix }).Count -eq 1) 'the folder is on the user PATH once'

    # Again, while the program to replace is running.
    $info = New-Object Diagnostics.ProcessStartInfo (Join-Path $prefix 'zrg.exe'), 'pattern -'
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $running = [Diagnostics.Process]::Start($info)
    try { & $install -Prefix $prefix -Mode full } finally { $running.StandardInput.Close(); $running.WaitForExit() }
    Assert ((Get-RawPath) -ceq $path_full) 'a second run leaves PATH alone'
    Assert ((Get-Hash "$rg.stock") -eq (Get-Hash $foreign)) 'a second run leaves the backup alone'

    & $install -Prefix $prefix -Mode zrg-only
    Assert ((Get-Hash $rg) -eq (Get-Hash $foreign)) 'a lesser mode puts the previous rg.exe back'
    Assert (-not (Test-Path -LiteralPath (Join-Path $prefix 'grep.exe'))) 'a lesser mode removes grep.exe'

    [IO.File]::Delete($rg)
    & $install -Prefix $prefix -Uninstall
    Assert (@(Get-ChildItem $prefix -Force).Count -eq 0) 'uninstalling leaves nothing behind'
    Assert ((Get-RawPath) -ceq $path_before) 'uninstalling restores PATH'
    Assert ((@(Get-Profiles) -join '|') -ceq $profiles_before) 'uninstalling restores the profiles'
} finally {
    & $install -Prefix $prefix -Uninstall
    Remove-Item -LiteralPath $root -Recurse -Force
}
