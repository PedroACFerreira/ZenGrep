<#
.SYNOPSIS
Installs or removes ZenGrep (zrg) for the current user on Windows (x86_64 and ARM64).

.DESCRIPTION
Works in Windows PowerShell 5.1 and PowerShell 7, and never needs administrator rights.

The binaries come from the first of these that applies:
  1. The GitHub release named by -Version, checked against its SHA-256 sums.
  2. The checkout this script is in, built with cargo.
  3. The extracted release archive this script is in.
  4. The latest GitHub release, checked against its SHA-256 sums.

Any rg.exe or grep.exe that is not ZenGrep's is kept next to it as *.stock, and -Uninstall puts it back.

  irm https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.ps1 | iex
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/PedroACFerreira/ZenGrep/main/scripts/install.ps1))) -Mode rg-alias

.PARAMETER Mode
full (default) installs zrg.exe, zrg-grep-shim.exe, rg.exe, grep.exe, egrep.exe and fgrep.exe.
rg-alias installs zrg.exe (+ zrg-grep-shim.exe) and rg.exe. zrg-only (or side-by-side) leaves rg.exe
and grep.exe untouched. The names install.sh uses are accepted too.

.PARAMETER Prefix
Where to install. Default: %USERPROFILE%\.local\bin, or ZRG_INSTALL_PREFIX if set.

.PARAMETER Version
A release to download, such as 16.0.0, or latest. Without it, files next to this script are preferred.

.PARAMETER Pcre2
Whether to build with support for -P. Only for builds from a checkout. Default: on.

.PARAMETER NoPath
Do not add the install folder to the user PATH.

.PARAMETER NoCompletion
Do not install tab completion, nor load it from the PowerShell profile.

.PARAMETER NoAutoUpdate
Leave 24h background GitHub Release auto-updates disabled (enabled by default).

.PARAMETER Uninstall
Remove ZenGrep and restore what it replaced.

.PARAMETER DryRun
Print what would be done without changing anything.

.EXAMPLE
.\scripts\install.ps1 -Mode full -DryRun
#>
[CmdletBinding()]
param(
    [ValidateSet('zrg-only', 'side-by-side', 'standalone', 'rg-alias', 'rg-only', 'full')]
    [string]$Mode = 'full',
    [string]$Prefix = '',
    [string]$Version = '',
    [ValidateSet('on', 'off')]
    [string]$Pcre2 = 'on',
    [switch]$NoPath,
    [switch]$NoCompletion,
    [switch]$NoAutoUpdate,
    [switch]$Uninstall,
    [switch]$DryRun
)

$ModeExplicit = $PSBoundParameters.ContainsKey('Mode')

# Everything runs in a child scope, and errors are thrown rather than passed to `exit`, so that
# `irm ... | iex` does not close the session it is run from or leave functions and settings in it.
& {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $RepoSlug = 'PedroACFerreira/ZenGrep'
    $ShimNames = @('rg', 'grep', 'egrep', 'fgrep')
    $ProfileBegin = '# >>> ZenGrep (zrg) completion >>>'
    $ProfileEnd = '# <<< ZenGrep (zrg) completion <<<'
    $Latin1 = [Text.Encoding]::GetEncoding(28591)

    function Write-Step([string]$Text) {
        if ($DryRun) { Write-Host "[dry-run] $Text" } else { Write-Host "  -> $Text" }
    }

    # ---- Paths ----------------------------------------------------------------------------------

    function Resolve-Prefix([string]$Raw) {
        if ($Raw -match '[;"<>|*?\x00-\x1f]' -or $Raw -notmatch '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])') {
            throw "invalid -Prefix '$Raw' (expected an absolute folder such as C:\Tools\bin)"
        }
        $full = [IO.Path]::GetFullPath($Raw).TrimEnd('\')
        if ($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) {
            throw "refusing -Prefix '$Raw' (it is the root of a drive)"
        }
        if (Test-Path -LiteralPath $full -PathType Leaf) { throw "-Prefix '$full' is a file" }
        $full
    }

    function Test-Exists([string]$Path) {
        # Unlike Test-Path, this also sees links whose target is gone.
        try { $null = [IO.File]::GetAttributes($Path); $true } catch { $false }
    }

    function Test-Link([string]$Path) {
        (Test-Exists $Path) -and
            [bool]([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)
    }

    function Remove-Quietly([string]$Path) {
        # A program that is still running can be renamed but not removed. The next run gets it.
        try { [IO.File]::Delete($Path) } catch { Write-Verbose "$Path is still in use" }
    }

    # ---- State: what to undo --------------------------------------------------------------------

    # One entry for each prefix: whether it was added to PATH, and the backups that were made.
    function Read-State {
        $state = @{}
        if (-not (Test-Path -LiteralPath $StateFile -PathType Leaf)) { return $state }
        try {
            $json = [IO.File]::ReadAllText($StateFile) | ConvertFrom-Json
            foreach ($entry in $json.PSObject.Properties) {
                $backups = @{}
                foreach ($b in $entry.Value.backups.PSObject.Properties) { $backups[$b.Name] = [string]$b.Value }
                $state[$entry.Name] = @{ addedPath = [bool]$entry.Value.addedPath; backups = $backups }
            }
        } catch {
            Write-Warning "ignoring $StateFile, which is damaged: $_"
            $state = @{}
        }
        $state
    }

    function Save-State {
        if ($DryRun) { return }
        if ($State.Count -eq 0) {
            if (Test-Exists $StateFile) { [IO.File]::Delete($StateFile) }
            return
        }
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $StateFile))
        $new = "$StateFile.$PID.new"
        [IO.File]::WriteAllText($new, ($State | ConvertTo-Json -Depth 5))
        Move-IntoPlace $new $StateFile
    }

    # ---- Files ----------------------------------------------------------------------------------

    # Replaces $Dest in one step, even if it is a program that is running.
    function Move-IntoPlace([string]$New, [string]$Dest) {
        if (Test-Link $Dest) { [IO.File]::Delete($Dest) }
        if (-not (Test-Exists $Dest)) { [IO.File]::Move($New, $Dest); return }
        $old = Join-Path (Split-Path -Parent $Dest) ('.zrg-old-' + [guid]::NewGuid().ToString('N'))
        [IO.File]::Replace($New, $Dest, $old, $true)
        Remove-Quietly $old
    }

    function Test-Executable([string]$Path) {
        $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try { $stream.ReadByte() -eq 0x4d -and $stream.ReadByte() -eq 0x5a } finally { $stream.Dispose() }
    }

    # Whether $Path is one of ZenGrep's own binaries, under whichever name.
    function Test-Managed([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or -not (Test-Executable $Path)) { return $false }
        $text = $Latin1.GetString([IO.File]::ReadAllBytes($Path))
        foreach ($marker in @(('ZRG_CORE_RELEASE_' + 'BINARY_MKR_V01'), ('ZRG_GREP_SHIM_' + 'BINARY_MARKER_V01'))) {
            if ($text.IndexOf($marker, [StringComparison]::Ordinal) -ge 0) { return $true }
        }
        $false
    }

    function Assert-Replaceable([string]$Dest) {
        if (Test-Path -LiteralPath $Dest -PathType Container) { throw "'$Dest' is a folder; refusing to replace it" }
    }

    # Moves a file that is not ZenGrep's out of the way. Returns where to, or nothing.
    function Backup-Foreign([string]$Dest) {
        if (-not (Test-Exists $Dest) -or (Test-Managed $Dest)) { return }
        $backup = "$Dest.stock"
        if (Test-Exists $backup) {
            $stamp = "$Dest.bak." + [DateTime]::Now.ToString('yyyyMMddHHmmss')
            $backup = $stamp
            for ($i = 1; Test-Exists $backup; $i++) { $backup = "$stamp.$i" }
        }
        Write-Step "keep the existing $Dest as $backup"
        if ($DryRun) { return }
        [IO.File]::Move($Dest, $backup)
        $backup
    }

    function Install-Binary([string]$Source, [string]$Name) {
        $dest = Join-Path $Prefix "$Name.exe"
        $backup = Backup-Foreign $dest
        Write-Step "install $dest"
        if ($DryRun) { return }
        $new = Join-Path $Prefix ('.zrg-new-' + [guid]::NewGuid().ToString('N'))
        try {
            if ($backup) {
                $Entry.backups[$dest] = $backup
                Save-State
            }
            [IO.File]::Copy($Source, $new)
            # Downloaded files are marked as such, which makes Windows ask before running them.
            Unblock-File -LiteralPath $new -ErrorAction SilentlyContinue
            Move-IntoPlace $new $dest
        } catch {
            Remove-Quietly $new
            if ($backup -and -not (Test-Exists $dest)) {
                [IO.File]::Move($backup, $dest)
                $Entry.backups.Remove($dest)
                Save-State
            }
            throw
        }
    }

    # Undoes Install-Binary.
    function Restore-Original([string]$Name) {
        $dest = Join-Path $Prefix "$Name.exe"
        $exists = Test-Exists $dest
        if ($exists -and -not (Test-Managed $dest)) {
            Write-Host "  -> leaving $dest alone, as it is not ZenGrep's"
            return
        }
        $backup = ''
        if ($Entry.backups.ContainsKey($dest)) {
            $backup = $Entry.backups[$dest]
            if ((Split-Path -Parent $backup) -ne $Prefix -or
                (Split-Path -Leaf $backup) -notmatch ('^' + [regex]::Escape("$Name.exe") + '\.(stock|bak\.[0-9.]+)$')) {
                Write-Warning "ignoring the unexpected backup path '$backup' for $dest"
                $backup = ''
            }
        } elseif ($exists) {
            $backup = "$dest.stock"
        }
        if ($backup -and (-not (Test-Exists $backup) -or (Test-Path -LiteralPath $backup -PathType Container))) {
            $backup = ''
        }
        if ($backup) { Write-Step "restore $dest from $backup" }
        elseif ($exists) { Write-Step "remove $dest" }
        if ($DryRun) { return }
        if ($exists) {
            $old = Join-Path $Prefix ('.zrg-old-' + [guid]::NewGuid().ToString('N'))
            [IO.File]::Move($dest, $old)
            Remove-Quietly $old
        }
        if ($backup) { [IO.File]::Move($backup, $dest) }
        $Entry.backups.Remove($dest)
    }

    function Clear-Leftovers {
        if ($DryRun -or -not (Test-Path -LiteralPath $Prefix -PathType Container)) { return }
        foreach ($f in [IO.Directory]::GetFiles($Prefix, '.zrg-*')) {
            if ((Split-Path -Leaf $f) -match '^\.zrg-(old|new)-[0-9a-f]{32}$') { Remove-Quietly $f }
        }
    }

    # ---- User PATH ------------------------------------------------------------------------------

    function Get-PathKey([string]$Folder) {
        [Environment]::ExpandEnvironmentVariables($Folder).Trim().Trim('"').Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    }

    function Test-InPath([string]$Path) {
        $want = Get-PathKey $Prefix
        [bool](@($Path.Split(';') | Where-Object { $_ -and (Get-PathKey $_) -eq $want }).Count)
    }

    # Edits the user PATH, leaving references such as %USERPROFILE% in it as they are.
    # [Environment]::SetEnvironmentVariable would expand them for good.
    function Edit-UserPath([bool]$Add) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        try {
            $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
            if ((Test-InPath $path) -eq $Add) { return $false }
            if ($Add) {
                Write-Step "add $Prefix to your user PATH"
                $path = (@($Prefix) + @($path) | Where-Object { $_ }) -join ';'
            } else {
                Write-Step "remove $Prefix from your user PATH"
                $gone = Get-PathKey $Prefix
                $path = @($path.Split(';') | Where-Object { (Get-PathKey $_) -ne $gone }) -join ';'
            }
            if ($DryRun) { return $false }
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
            $key.SetValue('Path', $path, $kind)
        } finally {
            $key.Dispose()
        }
        # Removing a variable that does not exist still tells running programs that PATH changed.
        [Environment]::SetEnvironmentVariable('ZRG_INSTALL_NOTIFY', $null, 'User')
        $true
    }

    # The program that a new terminal runs for $Name: the machine's PATH comes before the user's.
    function Find-Program([string]$Name) {
        $path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
        foreach ($folder in $path.Split(';')) {
            try { $file = [IO.Path]::Combine($folder.Trim().Trim('"'), "$Name.exe") } catch { continue }
            if ([IO.Path]::IsPathRooted($file) -and [IO.File]::Exists($file)) { return $file }
        }
    }

    # ---- Completion -----------------------------------------------------------------------------

    # The profile, for every host, of Windows PowerShell or of PowerShell 7.
    function Get-ProfilePath([string]$Edition) {
        $folder = 'WindowsPowerShell'
        if ($Edition -eq 'Core') { $folder = 'PowerShell' }
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if ($documents) { Join-Path $documents "$folder\profile.ps1" }
    }

    # Whether new sessions run scripts. The policy of this one may come from its command line.
    function Test-ScriptsAllowed {
        $set = @(Get-ExecutionPolicy -List |
            Where-Object { $_.Scope -ne 'Process' -and $_.ExecutionPolicy -ne 'Undefined' })
        if ($set.Count) { return @('Restricted', 'AllSigned') -notcontains [string]$set[0].ExecutionPolicy }
        $PSVersionTable.PSEdition -eq 'Core'
    }

    # Puts $Block at the end of a profile in place of the previous one, if any. An empty $Block only
    # removes that. Bytes are mapped to characters one to one (or UTF-16LE when BOM-prefixed).
    function Edit-Profile([string]$Path, [string]$Block) {
        $text = ''
        $utf16le = $false
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $bytes = [IO.File]::ReadAllBytes($Path)
            if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
                $utf16le = $true
                $text = [Text.UnicodeEncoding]::new($false, $true).GetString($bytes, 2, $bytes.Length - 2)
            } elseif ($bytes -contains 0) {
                if ($Block) { Write-Warning "leaving $Path alone, as it is in UTF-16. Add this to it: $Block" }
                return
            } else {
                $text = $Latin1.GetString($bytes)
            }
        }
        $pattern = [regex]::Escape($ProfileBegin) + '[\s\S]*?' + [regex]::Escape($ProfileEnd) + '(\r?\n)?'
        $edited = [regex]::Replace($text, $pattern, '')
        if ($Block) {
            if ($edited -and -not $edited.EndsWith("`n")) { $edited += "`r`n" }
            $edited += "$ProfileBegin`r`n$Block`r`n$ProfileEnd`r`n"
        }
        if ($edited -ceq $text) { return }
        if ($Block) { Write-Step "load completion from $Path" } else { Write-Step "stop loading completion from $Path" }
        if ($DryRun) { return }
        $isLink = $false
        if (Test-Path -LiteralPath $Path) {
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
            if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $isLink = $true }
        }
        if (-not $edited -and -not $isLink) { [IO.File]::Delete($Path); return }
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
        # Written in place, as profiles are often links into a folder of dotfiles.
        $outBytes = if ($utf16le) {
            $enc = [Text.UnicodeEncoding]::new($false, $true)
            $enc.GetPreamble() + $enc.GetBytes($edited)
        } else {
            $Latin1.GetBytes($edited)
        }
        [IO.File]::WriteAllBytes($Path, $outBytes)
    }

    function Install-Completion {
        Write-Step "install tab completion to $CompletionFile"
        if (-not $DryRun) {
            $script = (& (Join-Path $Prefix 'zrg.exe') --generate complete-powershell) -join "`r`n"
            if ($LASTEXITCODE -ne 0 -or -not $script) { Write-Warning 'zrg could not generate its completion'; return }
            if ($Mode -ne 'zrg-only') { $script = $script.Replace("-CommandName 'zrg' ", "-CommandName 'zrg', 'rg' ") }
            $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $CompletionFile))
            $new = "$CompletionFile.$PID.new"
            [IO.File]::WriteAllText($new, "$script`r`n", [Text.UTF8Encoding]::new($true))
            Move-IntoPlace $new $CompletionFile
        }
        if (-not (Test-ScriptsAllowed)) {
            Write-Host "     Your execution policy does not let PowerShell run it. To use it, run"
            Write-Host "     'Set-ExecutionPolicy -Scope CurrentUser RemoteSigned' and then this installer again."
            return
        }
        $quoted = "'" + $CompletionFile.Replace("'", "''") + "'"
        $home_dir = $env:USERPROFILE.TrimEnd('\') + '\'
        if ($CompletionFile.StartsWith($home_dir, [StringComparison]::OrdinalIgnoreCase)) {
            $quoted = "(Join-Path `$env:USERPROFILE '" + $CompletionFile.Substring($home_dir.Length).Replace("'", "''") + "')"
        }
        if ($quoted -match '[^\x20-\x7e]') {
            Write-Host "     To use it, add this to your PowerShell profile: . $quoted"
            return
        }
        $block = "`$zrgCompletion = $quoted`r`nif (Test-Path -LiteralPath `$zrgCompletion) { . `$zrgCompletion }"
        $path = Get-ProfilePath $PSVersionTable.PSEdition
        if ($path) { Edit-Profile $path $block }
    }

    function Uninstall-Completion {
        foreach ($edition in 'Desktop', 'Core') {
            $path = Get-ProfilePath $edition
            if ($path) { Edit-Profile $path '' }
        }
        if (-not (Test-Path -LiteralPath $CompletionFile -PathType Leaf)) { return }
        if (-not [IO.File]::ReadAllText($CompletionFile).Contains("Register-ArgumentCompleter -Native -CommandName 'zrg'")) {
            Write-Host "  -> leaving $CompletionFile alone, as it is not ZenGrep's"
            return
        }
        Write-Step "remove $CompletionFile"
        if (-not $DryRun) { [IO.File]::Delete($CompletionFile) }
    }

    # ---- Where the binaries come from -----------------------------------------------------------

    function Get-Target {
        # PROCESSOR_ARCHITECTURE describes this process, which may be emulated. The registry has the
        # machine's own.
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        $machine = Get-ItemProperty -LiteralPath $key -Name PROCESSOR_ARCHITECTURE -ErrorAction SilentlyContinue
        if ($machine) { $arch = $machine.PROCESSOR_ARCHITECTURE }
        switch ($arch) {
            'AMD64' { 'x86_64-pc-windows-msvc' }
            'ARM64' { 'aarch64-pc-windows-msvc' }
            default { throw "there is no ZenGrep build for this kind of processor: '$arch'" }
        }
    }

    function Test-Checkout([string]$Folder) {
        $toml = Join-Path $Folder 'Cargo.toml'
        (Test-Path -LiteralPath $toml -PathType Leaf) -and
            [bool](Select-String -LiteralPath $toml -Pattern '^name = "zengrep"$' -Quiet)
    }

    function Invoke-Cargo([string[]]$Arguments) {
        Write-Step ("cargo " + ($Arguments -join ' '))
        if ($DryRun) { return }
        & cargo @Arguments | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "cargo failed with exit code $LASTEXITCODE" }
    }

    # Builds the checkout at $Root and returns the folder with the binaries.
    function Build-Checkout([string]$Root) {
        if (-not (Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue)) {
            if (-not $DryRun) { throw 'cargo was not found. Install Rust from https://rustup.rs, or pass -Version latest to download a release.' }
        }
        $static = $env:PCRE2_SYS_STATIC
        Push-Location -LiteralPath $Root
        try {
            $env:PCRE2_SYS_STATIC = '1'
            $common = @('build', '--profile', 'release-lto')
            if (Test-Path -LiteralPath (Join-Path $Root 'Cargo.lock')) { $common += '--locked' }
            $features = @()
            if ($Pcre2 -eq 'on') { $features = @('--features', 'pcre2') }
            Invoke-Cargo ($common + $features)
            $shimFeatures = @()
            if ($Pcre2 -eq 'off') { $shimFeatures = @('--no-default-features') }
            Invoke-Cargo ($common + @('-p', 'zrg-grep-shim') + $shimFeatures)
            # As cargo does, relative to the folder it runs in.
            $out = @($env:CARGO_TARGET_DIR, $env:CARGO_BUILD_TARGET_DIR, 'target' | Where-Object { $_ })[0]
            if (-not [IO.Path]::IsPathRooted($out)) { $out = Join-Path $Root $out }
            if ($env:CARGO_BUILD_TARGET) { $out = Join-Path $out $env:CARGO_BUILD_TARGET }
            Join-Path $out 'release-lto'
        } finally {
            $env:PCRE2_SYS_STATIC = $static
            Pop-Location
        }
    }

    function Get-File([string]$Url, [string]$OutFile) {
        try {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
        } catch {
            throw "could not download ${Url}: $($_.Exception.Message)"
        }
    }

    # Downloads a release to $Scratch, verifies it, and returns the folder with the binaries.
    function Get-Release([string]$Scratch) {
        $target = Get-Target
        $url = "https://github.com/$RepoSlug/releases/latest/download"
        if ($Version -and $Version -ne 'latest') { $url = "https://github.com/$RepoSlug/releases/download/v$Version" }
        Write-Step "download ZenGrep for $target from $url"
        if ($DryRun) { return $Scratch }

        # Windows PowerShell does not offer TLS 1.2 by default on older systems.
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $null = [IO.Directory]::CreateDirectory($Scratch)
        $sums = Join-Path $Scratch 'SHA256SUMS'
        Get-File "$url/SHA256SUMS" $sums
        $pattern = '^([0-9A-Fa-f]{64}) [ *](zengrep-[0-9A-Za-z.+-]+-' + [regex]::Escape($target) + '\.zip)$'
        $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -match $pattern })
        if ($found.Count -ne 1) { throw "the release has no single archive for $target" }
        $null = $found[0] -match $pattern
        $want, $name = $Matches[1], $Matches[2]

        $zip = Join-Path $Scratch $name
        Get-File "$url/$name" $zip
        $got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($got -ne $want) { throw "SHA-256 mismatch for ${name}: expected $want, got $got" }
        Write-Host "  -> SHA-256 of $name verified"

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            foreach ($entry in $archive.Entries) {
                if ($entry.FullName -match '^[\\/]|:|(^|[\\/])\.\.([\\/]|$)') {
                    throw "refusing to extract ${name}, which has the unsafe path '$($entry.FullName)'"
                }
            }
        } finally {
            $archive.Dispose()
        }
        $out = Join-Path $Scratch 'out'
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $out)
        Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($name))
    }

    # ---- Main -----------------------------------------------------------------------------------

    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'this installer is for Windows; use install.sh elsewhere' }
    if (-not $env:USERPROFILE -or -not [IO.Path]::IsPathRooted($env:USERPROFILE)) { throw 'USERPROFILE is not set to a folder' }
    switch ($Mode) {
        { $_ -in 'side-by-side', 'standalone' } { $Mode = 'zrg-only' }
        'rg-only' { $Mode = 'rg-alias' }
    }
    $Version = $Version -replace '^v(?=\d)', ''
    if ($Version -and $Version -ne 'latest' -and $Version -notmatch '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$') {
        throw "invalid -Version '$Version' (expected latest, or a version such as 16.0.0)"
    }
    if (-not $Prefix) { $Prefix = $env:ZRG_INSTALL_PREFIX }
    if (-not $Prefix) { $Prefix = Join-Path $env:USERPROFILE '.local\bin' }
    $Prefix = Resolve-Prefix $Prefix

    $share = Join-Path $Prefix 'share'
    if ((Split-Path -Leaf $Prefix) -eq 'bin') { $share = Join-Path (Split-Path -Parent $Prefix) 'share' }
    $CompletionFile = Join-Path $share 'powershell\_zrg.ps1'
    $local_data = $env:LOCALAPPDATA
    if (-not $local_data) { $local_data = Join-Path $env:USERPROFILE 'AppData\Local' }
    $StateFile = Join-Path $local_data 'zrg\install-state.json'
    $State = Read-State
    if (-not $State.ContainsKey($Prefix)) { $State[$Prefix] = @{ addedPath = $false; backups = @{} } }
    $Entry = $State[$Prefix]

    if ($Uninstall) {
        Write-Host "Uninstalling ZenGrep from $Prefix"
        $zrgExe = Join-Path $Prefix 'zrg.exe'
        if ($DryRun) {
            Write-Step "unwire coding agents via $zrgExe --unwire-agents"
        } elseif ((Test-Path -LiteralPath $zrgExe -PathType Leaf) -and (Test-Managed $zrgExe)) {
            try { & $zrgExe --unwire-agents | Out-Host } catch {}
        }
        foreach ($name in $ShimNames + @('zrg-grep-shim', 'zrg')) { Restore-Original $name }
        foreach ($stk in @(
            (Join-Path $env:USERPROFILE '.local\share\zrg\rg.stock'),
            (Join-Path $env:USERPROFILE '.local\share\zrg\rg.exe.stock')
        )) {
            if (Test-Path -LiteralPath $stk -PathType Leaf) {
                if ($DryRun) { Write-Step "remove $stk" }
                else { Remove-Item -LiteralPath $stk -Force -ErrorAction SilentlyContinue }
            }
        }
        $zrgShareDir = Join-Path $env:USERPROFILE '.local\share\zrg'
        if (-not $DryRun -and (Test-Path -LiteralPath $zrgShareDir -PathType Container) -and
            -not @([IO.Directory]::GetFileSystemEntries($zrgShareDir)).Count) {
            Remove-Item -LiteralPath $zrgShareDir -Force -ErrorAction SilentlyContinue
        }
        $appData = if ($env:APPDATA) { $env:APPDATA } else { Join-Path $env:USERPROFILE 'AppData\Roaming' }
        $autoUpdFile = Join-Path $appData 'zrg\autoupdate'
        if (Test-Path -LiteralPath $autoUpdFile -PathType Leaf) {
            if ($DryRun) { Write-Step "remove $autoUpdFile" }
            else { Remove-Item -LiteralPath $autoUpdFile -Force -ErrorAction SilentlyContinue }
        }
        Uninstall-Completion
        Clear-Leftovers
        # Other programs may have come to rely on the folder being on PATH.
        $in_use = (Test-Path -LiteralPath $Prefix -PathType Container) -and
            @([IO.Directory]::GetFileSystemEntries($Prefix) | Where-Object { (Split-Path -Leaf $_) -notlike '.zrg-old-*' }).Count
        if ($Entry.addedPath -and ($DryRun -or -not $in_use)) { $null = Edit-UserPath $false }
        elseif ($Entry.addedPath) { Write-Host "  -> leaving $Prefix on your user PATH, as it has other files" }
        $State.Remove($Prefix)
        Save-State
        Write-Host 'Done.'
        return
    }

    $aliases = @($ShimNames | Where-Object { $Mode -eq 'full' -or ($Mode -eq 'rg-alias' -and $_ -eq 'rg') })
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('zrg-install-' + [guid]::NewGuid().ToString('N'))
    try {
        $here = $PSScriptRoot
        Write-Host "Installing ZenGrep to $Prefix (mode: $Mode)"
        if (-not $Version -and $here -and (Split-Path -Leaf $here) -eq 'scripts' -and
            (Test-Checkout (Split-Path -Parent $here))) {
            $source = Build-Checkout (Split-Path -Parent $here)
        } elseif (-not $Version -and $here -and (Test-Path -LiteralPath (Join-Path $here 'zrg.exe') -PathType Leaf)) {
            $source = $here
        } else {
            $source = Get-Release $scratch
        }

        # Check everything that can be before changing anything.
        if (-not $ModeExplicit -and $Mode -eq 'full' -and -not $DryRun -and
            -not (Test-Path -LiteralPath (Join-Path $source 'zrg-grep-shim.exe') -PathType Leaf)) {
            $Mode = 'rg-alias'
            $aliases = @('rg')
        }
        $needed = @('zrg')
        if ($Mode -eq 'full' -or (Test-Path -LiteralPath (Join-Path $source 'zrg-grep-shim.exe') -PathType Leaf)) {
            $needed += 'zrg-grep-shim'
        }
        foreach ($name in $needed) {
            $exe = Join-Path $source "$name.exe"
            if (-not $DryRun -and -not (Test-Managed $exe)) { throw "'$exe' is missing or is not a ZenGrep program" }
        }
        foreach ($name in $needed + $aliases) { Assert-Replaceable (Join-Path $Prefix "$name.exe") }
        if (-not $DryRun) {
            Unblock-File -LiteralPath (Join-Path $source 'zrg.exe') -ErrorAction SilentlyContinue
            $banner = @(& (Join-Path $source 'zrg.exe') --version)
            if ($LASTEXITCODE -ne 0 -or -not $banner) { throw "'$source\zrg.exe' does not run on this computer" }
            $null = [IO.Directory]::CreateDirectory($Prefix)
        }
        Clear-Leftovers

        foreach ($name in $needed) { Install-Binary (Join-Path $source "$name.exe") $name }
        foreach ($name in $ShimNames) {
            if ($aliases -contains $name) {
                $from = 'zrg-grep-shim'
                if ($name -eq 'rg') { $from = 'zrg' }
                Install-Binary (Join-Path $source "$from.exe") $name
            } else {
                Restore-Original $name
            }
        }
        if (-not $NoCompletion) { Install-Completion }
        if (-not $NoPath) {
            if (Edit-UserPath $true) { $Entry.addedPath = $true }
            if (-not $DryRun -and -not (Test-InPath $env:Path)) { $env:Path = "$Prefix;$env:Path" }
        }
        $defaultPrefix = Resolve-Prefix (Join-Path $env:USERPROFILE '.local\bin')
        if (-not $DryRun -and $Mode -eq 'full' -and (Get-PathKey $Prefix) -eq (Get-PathKey $defaultPrefix)) {
            & (Join-Path $Prefix 'zrg.exe') --audit-agents --fix | Out-Host
        }
        if (-not $DryRun) {
            $autoMode = if ($NoAutoUpdate) { 'off' } else { 'on' }
            & (Join-Path $Prefix 'zrg.exe') --auto-update $autoMode | Out-Null
        }
        Save-State
    } finally {
        if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ($DryRun) { return }

    Write-Host "Installed $($banner[0])"
    foreach ($name in @('zrg') + $aliases) {
        $first = Find-Program $name
        if ($first -and (Get-PathKey (Split-Path -Parent $first)) -ne (Get-PathKey $Prefix)) {
            Write-Warning "'$name' still runs $first, which comes first on PATH"
        }
    }
    if (-not $NoPath) { Write-Host 'Open a new terminal to use it everywhere.' }
}
