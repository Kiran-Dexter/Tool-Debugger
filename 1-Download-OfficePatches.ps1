#Requires -Version 5.1
<#
.SYNOPSIS
    STEP 1 of 2 - Download Microsoft Office AND Windows updates for offline patching.

    Windows (menu rows after the Office ones):
      * Windows 11 24H2/25H2, 22H2/23H2, Windows 10 22H2, Windows 10 LTSC 2021 (21H2),
        Windows Server 2019 / Windows 10 LTSC 2019 (1809) - x64, x86, ARM64 where they exist.
      * Downloads the Latest Cumulative Update (LCU), the .NET Framework cumulative update and,
        for 1809/Server 2019, the Servicing Stack Update. All files of an update (e.g. the
        Windows 11 24H2 "checkpoint" MSU) are kept together in one folder, as DISM requires.
      * Windows 10 22H2: besides the newest (ESU-only) update, the last public update
        (Oct-2025) is also kept, so PCs without an ESU licence can still be patched.
      * Windows Server 2012 / 2012 R2: the Security Monthly Quality Rollup, the .NET Framework
        Security and Quality Rollup and the newest Servicing Stack Update. Besides the newest
        (ESU-only, ESU ended 13-Oct-2026) rollup, the last public one (Oct-2023) is also kept.

    SQL Server 2008 / 2008 R2 / 2012 / 2014 (menu rows after the Windows ones):
      * Security updates only by default (GDR and CU branch), plus the newest Service Pack,
        which every security update requires as its baseline. Non-security cumulative updates
        (bug fixes) are added only with -SqlIncludeCU or when you answer Yes to the prompt.
      * The build each package installs is read from the file and stored in manifest.json, so
        Script 2 can pick GDR vs CU branch and skip instances that are already patched.

    PostgreSQL 9.6 - 18 on Windows (EDB installer; menu rows after the SQL ones):
      * The latest patch release of each chosen major version (e.g. 16.x -> 16.16), read live
        from postgresql.org/versions.json, downloaded from EDB (get.enterprisedb.com) and checked
        for a valid EnterpriseDB signature. Patch releases are cumulative within a major version.

.DESCRIPTION
    Run this on a Windows machine WITH internet access.

    It lists the Office products/architectures, lets you pick which ones you need,
    and downloads:

      * MSI-based Office 2010 / 2013 / 2016 (Volume / Pro Plus / Standard / Visio / Project ...)
        Every patch published in the date range (default 2020-01-01 .. 2024-12-31) from the
        Microsoft Update Catalog. Each .cab is SHA1-verified against the catalog, expanded to
        its .msp, Authenticode-checked, and its MSI metadata (PatchCode + target ProductCodes)
        is written to manifest.json so Script 2 can work out applicability offline.

      * Click-to-Run Office 2019 / LTSC 2021 / LTSC 2024 / Microsoft 365 Apps
        C2R has no individual patches: every build is cumulative. The latest (or a pinned)
        build of the chosen update channel is downloaded with the Office Deployment Tool.

    Output layout (copy the whole folder to your share or to the target machine):

      <Root>\manifest.json  manifest.csv
      <Root>\MSI\Office2016\x86\KB5002xxx_excel-x-none\excel-x-none.msp
      <Root>\C2R\setup.exe
      <Root>\C2R\PerpetualVL2019\x64\Office\Data\16.0.x.y\...
      <Root>\Logs\

    The script is safe to re-run: already-downloaded files are skipped (resume).

.PARAMETER DownloadRoot
    Folder to store everything in. Default C:\OfficePatches

.PARAMETER StartDate / EndDate
    Catalog "last updated" date range for MSI patches in -Mode All. Default 2020-01-01 .. today.
    -Mode Latest ignores the range and always takes the newest patch of every component (fully patched).

.PARAMETER Mode
    All    = every patch in the range (complete archive, large).
    Latest = only the newest patch per Office component in the range (Office MSI patches
             are cumulative per component, so this is enough to fully patch a machine).
    If omitted you are asked.

.PARAMETER SqlMode
    Latest = newest Service Pack + newest security update per branch (GDR / CU) per SQL version.
    All    = every Service Pack and every security update in the catalog for the chosen versions.

.PARAMETER SqlIncludeCU
    Also download non-security SQL cumulative updates (bug fixes). Off by default.

.PARAMETER Select
    Menu numbers to download without prompting, e.g. -Select 1,2,7

.PARAMETER Languages
    Languages for Click-to-Run builds and language-specific MSI patches. Default en-us.
    Must include EVERY language installed on the target PCs.

.EXAMPLE
    .\1-Download-OfficePatches.ps1

.EXAMPLE
    .\1-Download-OfficePatches.ps1 -DownloadRoot D:\OfficePatches -Mode Latest -Select 1,2 -Languages en-us,de-de

.NOTES
    Requires Windows PowerShell 5.1. No external modules. Uses expand.exe and the Windows
    Installer COM object (both built into Windows).
#>
[CmdletBinding()]
param(
    [string]   $DownloadRoot = 'C:\OfficePatches',
    [datetime] $StartDate    = '2020-01-01',
    [datetime] $EndDate      = (Get-Date),
    [ValidateSet('All', 'Latest')]
    [string]   $Mode,
    [datetime] $OsEndDate = (Get-Date),
    [ValidateSet('All', 'Latest')]
    [string]   $OsMode,
    [switch]   $SkipDotNet,
    [ValidateSet('All', 'Latest')]
    [string]   $SqlMode,
    [switch]   $SqlIncludeCU,
    [int[]]    $Select,
    [string[]] $Languages,
    [switch]   $SecurityOnly,
    [switch]   $KeepCab,
    [string]   $Proxy,
    [switch]   $ProxyUseDefaultCredentials,
    [ValidateRange(1, 10)]
    [int]      $MaxRetries = 4
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region ------------------------------------------------------------------ constants
$Script:CatalogBase = 'https://www.catalog.update.microsoft.com'
$Script:OdtUrl      = 'https://officecdn.microsoft.com/pr/wsus/setup.exe'
$Script:OdtPage     = 'https://www.microsoft.com/en-us/download/details.aspx?id=49117'   # Download Center fallback
$Script:LogFile     = $null
$Script:WebSession  = $null

# Catalog search terms per MSI Office version (one search per component keeps each
# query well under the catalog's 1000-result cap).
$Script:MsiComponents = @{
    '2016' = @('Office', 'Excel', 'Word', 'PowerPoint', 'Outlook', 'Access', 'Publisher', 'OneNote', 'Project', 'Visio', 'Skype for Business')
    '2013' = @('Office', 'Excel', 'Word', 'PowerPoint', 'Outlook', 'Access', 'Publisher', 'OneNote', 'Project', 'Visio', 'Lync', 'InfoPath')
    '2010' = @('Office', 'Excel', 'Word', 'PowerPoint', 'Outlook', 'Access', 'Publisher', 'OneNote', 'Project', 'Visio', 'InfoPath')
}
# Microsoft's official "latest .msp per component" lists (cross-check for fully-patched mode)
$Script:MspListPages = @{
    '2016' = 'https://learn.microsoft.com/en-us/officeupdates/msp-files-office-2016'
    '2013' = 'https://learn.microsoft.com/en-us/officeupdates/msp-files-office-2013'
}
# Server-side products that share names with the client products - never wanted here.
$Script:ExcludeTitle = 'Server|SharePoint|Web Apps|Office Online|Exchange|Viewer|Compatibility Pack|Office Web'

$Script:C2RChannels = @(
    [pscustomobject]@{ Channel = 'PerpetualVL2019';   ProductId = 'ProPlus2019Volume'; Name = 'Office 2019 Volume / Pro Plus 2019 (C2R)' }
    [pscustomobject]@{ Channel = 'PerpetualVL2021';   ProductId = 'ProPlus2021Volume'; Name = 'Office LTSC 2021 Pro Plus (C2R)' }
    [pscustomobject]@{ Channel = 'PerpetualVL2024';   ProductId = 'ProPlus2024Volume'; Name = 'Office LTSC 2024 Pro Plus (C2R)' }
    [pscustomobject]@{ Channel = 'MonthlyEnterprise'; ProductId = 'O365ProPlusRetail'; Name = 'Microsoft 365 Apps - Monthly Enterprise' }
    [pscustomobject]@{ Channel = 'SemiAnnual';        ProductId = 'O365ProPlusRetail'; Name = 'Microsoft 365 Apps - Semi-Annual Enterprise' }
    [pscustomobject]@{ Channel = 'Current';           ProductId = 'O365ProPlusRetail'; Name = 'M365 Apps / Office 2019-2024 Retail - Current' }
)

# Windows families. Builds that share one cumulative update are one family.
# Catalog titles look like "2025-10 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB...)".
# Searches are made per month ("2025-10 Cumulative Update 24H2") with only whole words that really
# appear in the titles; architecture and exact product are filtered from the title afterwards.
#   Terms     = version word(s) to search          Since     = first month the family received updates
#   Query     = words of the monthly update title  Ssu       = search the SSU month by month
#   SsuQuery  = one search that lists every SSU    PublicEnd = last month without ESU (null = no ESU)
#   Ubr       = $true for Windows 10/11-style builds (target build readable from the MSU)
# Windows Server 2012 / 2012 R2 titles: "2024-01 Security Monthly Quality Rollup for Windows Server 2012 R2
# for x64-based Systems (KB...)" and "2024-01 Security and Quality Rollup for .NET Framework ... for
# Windows Server 2012 R2 for x64 (KB...)" - both match the words "Security Quality Rollup".
# Families are only ever APPENDED here so the menu numbers used with -Select stay the same.
$Script:OsFamilies = @(
    [pscustomobject]@{ Family = 'W11_24H2'; Name = 'Windows 11 24H2 / 25H2 (build 26100/26200)'; Arches = @('x64', 'arm64')
        Terms = @('24H2', '25H2'); Since = '2024-09'; Query = 'Cumulative Update'; Ssu = $false; SsuQuery = $null; PublicEnd = $null; Ubr = $true
        Pattern = 'Windows 11,? version (24H2|25H2)'; Note = 'Supported' }
    [pscustomobject]@{ Family = 'W11_23H2'; Name = 'Windows 11 22H2 / 23H2 (build 22621/22631)'; Arches = @('x64', 'arm64')
        Terms = @('23H2', '22H2'); Since = '2022-09'; Query = 'Cumulative Update'; Ssu = $false; SsuQuery = $null; PublicEnd = $null; Ubr = $true
        Pattern = 'Windows 11,? version (22H2|23H2)'; Note = 'EOL Nov-2026 (Ent)' }
    [pscustomobject]@{ Family = 'W10_22H2'; Name = 'Windows 10 22H2 (build 19045)'; Arches = @('x64', 'x86')
        Terms = @('22H2'); Since = '2022-10'; Query = 'Cumulative Update'; Ssu = $false; SsuQuery = $null; PublicEnd = '2025-10-31'; Ubr = $true
        Pattern = 'Windows 10,? version 22H2'; Note = 'EOL Oct-2025, ESU' }
    [pscustomobject]@{ Family = 'W10_21H2'; Name = 'Windows 10 Enterprise LTSC 2021 (21H2, 19044)'; Arches = @('x64', 'x86')
        Terms = @('21H2'); Since = '2021-11'; Query = 'Cumulative Update'; Ssu = $false; SsuQuery = $null; PublicEnd = $null; Ubr = $true
        Pattern = 'Windows 10,? version 21H2'; Note = 'EOL Jan-2027' }
    [pscustomobject]@{ Family = 'WS2019'; Name = 'Windows Server 2019 / Win10 LTSC 2019 (17763)'; Arches = @('x64')
        Terms = @('Server 2019'); Since = '2018-11'; Query = 'Cumulative Update'; Ssu = $true; SsuQuery = $null; PublicEnd = $null; Ubr = $true
        Pattern = 'Windows Server 2019'; Note = 'EOL Jan-2029' }
    [pscustomobject]@{ Family = 'WS2012R2'; Name = 'Windows Server 2012 R2 (build 9600)'; Arches = @('x64')
        Terms = @('Server 2012 R2'); Since = '2016-10'; Query = 'Security Quality Rollup'; Ssu = $false
        SsuQuery = 'Servicing Stack Update Windows Server 2012 R2'; PublicEnd = '2023-10-31'; Ubr = $false
        Pattern = 'Windows Server 2012 R2'; Note = 'EOL Oct-2023, ESU ended Oct-2026' }
    [pscustomobject]@{ Family = 'WS2012'; Name = 'Windows Server 2012 (build 9200)'; Arches = @('x64')
        Terms = @('Server 2012'); Since = '2016-10'; Query = 'Security Quality Rollup'; Ssu = $false
        SsuQuery = 'Servicing Stack Update Windows Server 2012'; PublicEnd = '2023-10-31'; Ubr = $false
        Pattern = 'Windows Server 2012(?! R2)'; Note = 'EOL Oct-2023, ESU ended Oct-2026' }
)

# SQL Server. Catalog titles: "Security Update for SQL Server 2014 Service Pack 3 GDR (KB5029184)",
# "Security Update for SQL Server 2014 Service Pack 3 CU (KB5021045)",
# "Microsoft SQL Server 2014 Service Pack 3 (KB4022619)".
#   MajorMinor = first two parts of the build the packages install (used to validate file versions)
$Script:SqlVersions = @(
    [pscustomobject]@{ Version = '2014';   Name = 'SQL Server 2014 (all editions)';    Search = 'SQL Server 2014';    Pattern = 'SQL Server 2014';       MajorMinor = '12.0';  Note = 'EOL Jul-2024, ESU' }
    [pscustomobject]@{ Version = '2012';   Name = 'SQL Server 2012 (all editions)';    Search = 'SQL Server 2012';    Pattern = 'SQL Server 2012';       MajorMinor = '11.0';  Note = 'EOL Jul-2022' }
    [pscustomobject]@{ Version = '2008R2'; Name = 'SQL Server 2008 R2 (all editions)'; Search = 'SQL Server 2008 R2'; Pattern = 'SQL Server 2008 R2';    MajorMinor = '10.50'; Note = 'EOL Jul-2019' }
    [pscustomobject]@{ Version = '2008';   Name = 'SQL Server 2008 (all editions)';    Search = 'SQL Server 2008';    Pattern = 'SQL Server 2008(?! R2)'; MajorMinor = '10.0';  Note = 'EOL Jul-2019' }
)
# Not database-engine patches (full installers, add-ins, client-only redistributables)
$Script:SqlExcludeTitle = 'Express|Feature Pack|Native Client|Report Builder|Add-in|Data-Tier|PowerPivot|Management Studio|Compact|Sync Framework|Master Data|Release Candidate|\bCTP\b|Preview|Beta|Evaluation|Client Tools|ODBC|OLE DB|JDBC'
# Language part of SQL package file names (e.g. ...-x64-ENU.exe) for each Windows culture
$Script:SqlLangCodes = @{
    'en-us' = 'ENU'; 'de-de' = 'DEU'; 'fr-fr' = 'FRA'; 'ja-jp' = 'JPN'; 'es-es' = 'ESN'; 'it-it' = 'ITA'
    'ko-kr' = 'KOR'; 'zh-cn' = 'CHS'; 'zh-tw' = 'CHT'; 'pt-br' = 'PTB'; 'ru-ru' = 'RUS'
}

# PostgreSQL (EDB Windows installer, 64-bit). The latest patch release per major version is read from
# postgresql.org at run time; the built-in values (Dec-2026) are only used if that site is unreachable.
# Majors are only ever APPENDED (menu numbers stay the same) - 19 was added last.
$Script:PgMajors        = @('18', '17', '16', '15', '14', '13', '12', '11', '10', '9.6', '19')
$Script:PgVersionsUrl   = 'https://www.postgresql.org/versions.json'
$Script:PgInstallerBase = 'https://get.enterprisedb.com/postgresql'          # older direct file links (fallback)
$Script:PgEdbPage       = 'https://www.enterprisedb.com/downloads/postgres-postgresql-downloads'   # current links: sbp.enterprisedb.com/getfile.jsp?fileid=N
$Script:PgEdbFileUrl    = 'https://sbp.enterprisedb.com/getfile.jsp?fileid='
$Script:EdbPageHtml     = $null
$Script:PgFallback = @{
    '18' = @('7', '2030-11-14');  '17' = @('12', '2029-11-08'); '16' = @('16', '2028-11-09'); '15' = @('20', '2027-11-11')
    '14' = @('25', '2026-11-12'); '13' = @('23', '2025-11-13'); '12' = @('22', '2024-11-21'); '11' = @('22', '2023-11-09')
    '10' = @('23', '2022-11-10'); '9.6' = @('24', '2021-11-11'); '19' = @('0', '2031-11-13')
}

$Script:SupportNote = @{
    '2010' = 'EOL Oct-2020'; '2013' = 'EOL Apr-2023'; '2016' = 'EOL Oct-2025'
    'PerpetualVL2019' = 'EOL Oct-2025'; 'PerpetualVL2021' = 'EOL Oct-2026'; 'PerpetualVL2024' = 'Supported'
    'MonthlyEnterprise' = 'Supported'; 'SemiAnnual' = 'Supported'; 'Current' = 'Supported'
}
#endregion

#region ------------------------------------------------------------------ helpers
function Write-Log {
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'STEP')][string]$Level = 'INFO'
    )
    $line  = '[{0}] [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'STEP' { 'Cyan' } default { 'Gray' } }
    Write-Host $line -ForegroundColor $color
    if ($Script:LogFile) { try { Add-Content -LiteralPath $Script:LogFile -Value $line -Encoding UTF8 } catch { } }
}

function Read-YesNo {
    param([string]$Prompt, [bool]$Default = $true)
    $suffix = if ($Default) { '[Y/n]' } else { '[y/N]' }
    while ($true) {
        $a = Read-Host "$Prompt $suffix"
        if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
        if ($a.Trim() -match '^(y|yes)$') { return $true }
        if ($a.Trim() -match '^(n|no)$')  { return $false }
    }
}

# Parses "1,3,5-7", "A" (all) or "Q" (quit -> returns -1)
function Read-MultiSelection {
    param([string]$Prompt, [int]$Max)
    while ($true) {
        $raw = Read-Host $Prompt
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $raw = $raw.Trim()
        if ($raw -match '^(a|all)$')       { return @(1..$Max) }
        if ($raw -match '^(q|quit|exit)$') { return @(-1) }
        $sel = New-Object System.Collections.Generic.List[int]
        $bad = $false
        foreach ($part in ($raw -split '[,;\s]+')) {
            if (-not $part) { continue }
            if ($part -match '^(\d+)-(\d+)$') {
                $a = [int]$Matches[1]; $b = [int]$Matches[2]
                if ($a -gt $b) { $t = $a; $a = $b; $b = $t }
                foreach ($n in $a..$b) { if ($n -ge 1 -and $n -le $Max) { $sel.Add($n) } else { $bad = $true } }
            }
            elseif ($part -match '^\d+$') {
                $n = [int]$part
                if ($n -ge 1 -and $n -le $Max) { $sel.Add($n) } else { $bad = $true }
            }
            else { $bad = $true }
        }
        if ($bad -or $sel.Count -eq 0) {
            Write-Host '  Invalid selection. Examples: 1   1,3   2-5   A (all)   Q (quit)' -ForegroundColor Yellow
            continue
        }
        return @($sel | Sort-Object -Unique)
    }
}

function Invoke-WithRetry {
    param([scriptblock]$ScriptBlock, [string]$Activity, [int]$Attempts = $MaxRetries)
    $try = 0
    while ($true) {
        $try++
        try { return (& $ScriptBlock) }
        catch {
            if ($try -ge $Attempts) { throw }
            $delay = [int][math]::Min(60, 5 * [math]::Pow(2, $try - 1))
            Write-Log "$Activity failed (attempt $try/$Attempts): $($_.Exception.Message) - retrying in $delay s" WARN
            Start-Sleep -Seconds $delay
        }
    }
}

function Invoke-Web {
    param([string]$Uri, [string]$Method = 'Get', $Body, [string]$OutFile)
    $ProgressPreference = 'SilentlyContinue'   # IWR's own progress bar makes downloads ~10x slower in PS 5.1
    $p = @{ Uri = $Uri; Method = $Method; UseBasicParsing = $true; TimeoutSec = 600; ErrorAction = 'Stop' }
    if ($null -ne $Body) { $p.Body = $Body }
    if ($OutFile)        { $p.OutFile = $OutFile }
    if ($Script:WebSession) { $p.WebSession = $Script:WebSession } else { $p.SessionVariable = 'newSession' }
    if ($Proxy) {
        $p.Proxy = $Proxy
        if ($ProxyUseDefaultCredentials) { $p.ProxyUseDefaultCredentials = $true }
    }
    $r = Invoke-WebRequest @p
    if (-not $Script:WebSession -and $newSession) { $Script:WebSession = $newSession }
    return $r
}

function ConvertFrom-HtmlText {
    param([string]$Html)
    if ([string]::IsNullOrEmpty($Html)) { return '' }
    $t = [regex]::Replace($Html, '<[^>]+>', ' ')
    $t = [System.Net.WebUtility]::HtmlDecode($t)
    return ([regex]::Replace($t, '\s+', ' ')).Trim()
}

function Get-HiddenField {
    param([string]$Html, [string]$Name)
    $m = [regex]::Match($Html, '<input[^>]*\bname="' + [regex]::Escape($Name) + '"[^>]*>', 'IgnoreCase')
    if (-not $m.Success) { return '' }
    $v = [regex]::Match($m.Value, '\bvalue="([^"]*)"', 'IgnoreCase')
    if ($v.Success) { return [System.Net.WebUtility]::HtmlDecode($v.Groups[1].Value) }
    return ''
}

function ConvertTo-Bytes {
    param([string]$Text)
    $m = [regex]::Match($Text, '([\d\.,]+)\s*(KB|MB|GB)', 'IgnoreCase')
    if (-not $m.Success) { return 0 }
    $n = [double]::Parse(($m.Groups[1].Value -replace ',', ''), [Globalization.CultureInfo]::InvariantCulture)
    switch ($m.Groups[2].Value.ToUpper()) { 'KB' { return [int64]($n * 1KB) } 'MB' { return [int64]($n * 1MB) } 'GB' { return [int64]($n * 1GB) } }
    return 0
}

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
    return '{0:N0} KB' -f ($Bytes / 1KB)
}
#endregion

#region ------------------------------------------------------------------ Office .msp lists
# Rows of the "List of all .msp files" table: .msp filename | Product | Non-security date | Non-security KB |
# Security date | Security KB | Security KB superseded
function Get-OfficeMspList {
    param([string]$Family)
    $url = $Script:MspListPages[$Family]
    if (-not $url) { return @() }
    try { $html = [string](Invoke-WithRetry -Activity "Read Office $Family .msp list" -Attempts 2 -ScriptBlock { Invoke-Web -Uri $url }).Content }
    catch { Write-Log "  Could not read $url ($($_.Exception.Message)) - relying on the catalog searches only." WARN; return @() }
    $list = @()
    foreach ($tr in [regex]::Matches($html, '(?s)<tr\b[^>]*>(.*?)</tr>')) {
        $cells = @([regex]::Matches($tr.Groups[1].Value, '(?s)<td\b[^>]*>(.*?)</td>') | ForEach-Object { ConvertFrom-HtmlText $_.Groups[1].Value })
        if ($cells.Count -lt 6) { continue }
        if ($cells[0] -notmatch '^[a-z0-9]+(-[a-z0-9]+)+$') { continue }
        $nonSec = if ($cells[3] -match '^\s*(\d{6,8})\s*$') { $Matches[1] } else { $null }
        $sec    = if ($cells[5] -match '^\s*(\d{6,8})\s*$') { $Matches[1] } else { $null }
        $list += [pscustomobject]@{ Msp = $cells[0]; Product = $cells[1]; NonSecurityKB = $nonSec; SecurityKB = $sec }
    }
    return $list
}
#endregion

#region ------------------------------------------------------------------ Microsoft Update Catalog
function ConvertFrom-CatalogResultHtml {
    param([string]$Html)
    $rows = New-Object System.Collections.Generic.List[object]
    $t0 = $Html.IndexOf('id="ctl00_catalogBody_updateMatches"')
    if ($t0 -lt 0) { return $rows }
    # The table ends at the first </table> AFTER the last result link - a nested table inside a row
    # must not cut the list short.
    $lastLink = $Html.LastIndexOf('goToDetails(')
    if ($lastLink -lt $t0) { return $rows }
    $t1 = $Html.IndexOf('</table>', $lastLink)
    if ($t1 -lt 0) { $t1 = $Html.Length }
    $body = $Html.Substring($t0, $t1 - $t0)

    $trs = @([regex]::Matches($body, '<tr\b([^>]*)>', 'IgnoreCase'))
    for ($k = 0; $k -lt $trs.Count; $k++) {
        $segStart = $trs[$k].Index
        $segEnd   = if ($k + 1 -lt $trs.Count) { $trs[$k + 1].Index } else { $body.Length }
        $attr  = $trs[$k].Groups[1].Value
        $inner = $body.Substring($segStart, $segEnd - $segStart)
        if ($attr -match 'headerRow') { continue }

        $idm = [regex]::Match($inner, 'goToDetails\(\s*["'']([0-9a-fA-F\-]{36})["'']\s*\)')
        if (-not $idm.Success) { $idm = [regex]::Match($attr, 'id="([0-9a-fA-F\-]{36})_R\d+"') }
        if (-not $idm.Success) { $idm = [regex]::Match($inner, '<input[^>]*\bid="([0-9a-fA-F\-]{36})"') }
        if (-not $idm.Success) { continue }

        $cells = @([regex]::Matches($inner, '(?s)<td\b[^>]*>(.*?)</td>') | ForEach-Object { $_.Groups[1].Value })
        if ($cells.Count -lt 4) { continue }

        # Locate the "Last Updated" column (m/d/yyyy) and read the other columns relative to it
        $di = -1
        for ($i = 0; $i -lt $cells.Count; $i++) {
            if ((ConvertFrom-HtmlText $cells[$i]) -match '^\d{1,2}/\d{1,2}/\d{4}$') { $di = $i; break }
        }
        if ($di -lt 3) { continue }

        $date = [datetime]::ParseExact((ConvertFrom-HtmlText $cells[$di]), 'M/d/yyyy', [Globalization.CultureInfo]::InvariantCulture)
        $sizeBytes = 0
        if ($cells.Count -gt $di + 2) {
            $orig = [regex]::Match($cells[$di + 2], 'originalSize[^>]*>\s*(\d+)\s*<', 'IgnoreCase')
            if ($orig.Success) { $sizeBytes = [int64]$orig.Groups[1].Value } else { $sizeBytes = ConvertTo-Bytes (ConvertFrom-HtmlText $cells[$di + 2]) }
        }
        $title = ConvertFrom-HtmlText $cells[$di - 3]
        $kbm   = [regex]::Match($title, 'KB(\d{6,8})')

        $rows.Add([pscustomobject]@{
            UpdateId       = $idm.Groups[1].Value.ToLower()
            Title          = $title
            Products       = ConvertFrom-HtmlText $cells[$di - 2]
            Classification = ConvertFrom-HtmlText $cells[$di - 1]
            Date           = $date
            SizeBytes      = $sizeBytes
            KB             = $(if ($kbm.Success) { $kbm.Groups[1].Value } else { $null })
        })
    }
    return $rows
}

# One catalog page -> rows + flags. Never throws for "no results"; only network errors throw.
function Get-CatalogPage {
    param([string]$Uri, [string]$Method = 'Get', $Body)
    $r    = Invoke-Web -Uri $Uri -Method $Method -Body $Body
    $html = [string]$r.Content
    $rows = @(ConvertFrom-CatalogResultHtml $html)
    $pm   = [regex]::Match($html, '\(page\s+(\d+)\s+of\s+(\d+)\)')
    return [pscustomobject]@{
        Html      = $html
        Rows      = $rows
        PageNo    = $(if ($pm.Success) { [int]$pm.Groups[1].Value } else { 0 })
        NoResults = ($rows.Count -eq 0 -and $html -match 'noResultText|did not find any results')
        ErrorCode = [regex]::Match($html, '8DDD0[0-9A-Fa-f]{3}').Value
    }
}

function Search-Catalog {
    param([string]$Query)
    $searchUri = "$Script:CatalogBase/Search.aspx?q=" + [uri]::EscapeDataString($Query)
    $found = New-Object System.Collections.Generic.List[object]
    $ids   = @{}

    # First page. A page with zero rows is either "no results" or a transient catalog error page;
    # retry once, then accept it as empty instead of failing the whole run.
    $page = $null
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $page = Invoke-WithRetry -Activity "Catalog search '$Query'" -ScriptBlock { Get-CatalogPage -Uri $searchUri }
        if ($page.Rows.Count -gt 0 -or $page.NoResults) { break }
        if ($attempt -eq 1) { Start-Sleep -Seconds 5 }
    }
    if ($page.Rows.Count -eq 0) {
        if (-not $page.NoResults) {
            $why = if ($page.ErrorCode) { "catalog page $($page.ErrorCode)" } else { 'empty page' }
            if ($page.Html -match 'goToDetails\(') {
                # results are there but could not be read - keep the page for troubleshooting
                $dbg = Join-Path (Split-Path $Script:LogFile -Parent) ('catalog_unparsed_{0}.html' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
                try { Set-Content -LiteralPath $dbg -Value $page.Html -Encoding UTF8 } catch { }
                Write-Log "  '$Query': the catalog returned results but they could not be read - page saved to $dbg" ERROR
            }
            else { Write-Log "  '$Query': no results ($why)." }
        }
        return $found
    }

    $cnt        = [regex]::Match($page.Html, 'of\s+(\d+)\s*\(page\s+(\d+)\s+of\s+(\d+)\)')
    $totalRows  = if ($cnt.Success) { [int]$cnt.Groups[1].Value } else { 0 }
    $totalPages = if ($cnt.Success) { [int]$cnt.Groups[3].Value } else { 1 }
    if ($totalRows -ge 1000) { Write-Log "  '$Query' hit the catalog's 1000-result cap - the oldest items are not listed." WARN }
    if (-not $cnt.Success -and $page.Html -match 'id="ctl00_catalogBody_nextPageLinkText"') { $totalPages = 40 }   # count text missing: follow the Next link
    $lastPage = [math]::Min($totalPages, 40)

    $pageNo = 1
    while ($true) {
        foreach ($r in $page.Rows) { if (-not $ids.ContainsKey($r.UpdateId)) { $ids[$r.UpdateId] = $true; $found.Add($r) } }
        if ($pageNo -ge $lastPage) { break }
        $html = $page.Html
        $pageNo++
        Start-Sleep -Milliseconds 300
        $next = $null
        try {
            # 1st choice: page number in the URL
            $next = Invoke-WithRetry -Activity "Catalog search '$Query' page $pageNo" -Attempts 2 -ScriptBlock { Get-CatalogPage -Uri "$searchUri&p=$pageNo" }
            if ($next.Rows.Count -eq 0 -or ($next.PageNo -and $next.PageNo -ne $pageNo)) {
                # 2nd choice: ASP.NET "Next" postback from the previous page
                $pageBody = @{
                    '__EVENTTARGET'        = 'ctl00$catalogBody$nextPageLinkText'
                    '__EVENTARGUMENT'      = Get-HiddenField $html '__EVENTARGUMENT'
                    '__VIEWSTATE'          = Get-HiddenField $html '__VIEWSTATE'
                    '__VIEWSTATEGENERATOR' = Get-HiddenField $html '__VIEWSTATEGENERATOR'
                    '__EVENTVALIDATION'    = Get-HiddenField $html '__EVENTVALIDATION'
                }
                $next = Invoke-WithRetry -Activity "Catalog search '$Query' page $pageNo (postback)" -Attempts 2 -ScriptBlock { Get-CatalogPage -Uri $searchUri -Method Post -Body $pageBody }
                if ($next.PageNo -and $next.PageNo -ne $pageNo) { $next = $null }
            }
        }
        catch { $next = $null }
        if (-not $next -or $next.Rows.Count -eq 0) {
            Write-Log "  '$Query': page $pageNo of $totalPages could not be loaded." WARN
            break
        }
        $page = $next
    }
    if ($totalRows -gt 0) {
        $expected = [math]::Min($totalRows, 1000)
        if ($found.Count -lt $expected) { Write-Log ("  '{0}': read {1} of {2} result(s) - INCOMPLETE, re-run later." -f $Query, $found.Count, $expected) WARN }
    }
    return $found
}

function Get-CatalogDownloadLink {
    param([string]$UpdateId)
    $post = '[{"size":0,"languages":"","uidInfo":"' + $UpdateId + '","updateID":"' + $UpdateId + '"}]'
    $dlg  = Invoke-WithRetry -Activity "Resolve download link $UpdateId" -ScriptBlock {
        Invoke-Web -Uri "$Script:CatalogBase/DownloadDialog.aspx" -Method Post -Body @{ updateIDs = $post }
    }
    $html  = [string]$dlg.Content
    $links = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($html, "\.url\s*=\s*'([^']+)'")) { $links.Add($m.Groups[1].Value) }
    if ($links.Count -eq 0) {
        foreach ($m in [regex]::Matches($html, "(https?://[^'`"\s]+?\.(?:cab|exe|msp))")) { $links.Add($m.Groups[1].Value) }
    }
    return @($links | Select-Object -Unique)
}
#endregion

#region ------------------------------------------------------------------ files / MSI
function Save-VerifiedFile {
    param([string]$Url, [string]$Path, [string]$Sha1)
    if ($Sha1 -and (Test-Path -LiteralPath $Path)) {
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash -eq $Sha1.ToUpper()) { return }
    }
    $part = "$Path.part"
    $candidates = @()
    if ($Url -like 'http://*') { $candidates += ('https://' + $Url.Substring(7)) }   # prefer TLS, fall back to the original URL
    $candidates += $Url

    Invoke-WithRetry -Activity "Download $(Split-Path $Path -Leaf)" -ScriptBlock {
        $lastError = $null
        foreach ($candidate in $candidates) {
            try {
                if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force }
                Invoke-Web -Uri $candidate -OutFile $part | Out-Null
                $lastError = $null
                break
            }
            catch { $lastError = $_ }
        }
        if ($lastError) { throw $lastError }
        if ($Sha1) {
            $h = (Get-FileHash -LiteralPath $part -Algorithm SHA1).Hash
            if ($h -ne $Sha1.ToUpper()) { throw "SHA1 mismatch (expected $Sha1, got $h)" }
        }
    } | Out-Null
    Move-Item -LiteralPath $part -Destination $Path -Force
}

function Expand-UpdatePackage {
    param([string]$Package, [string]$Destination)
    $ErrorActionPreference = 'Continue'   # native tools write to stderr; don't turn that into terminating errors
    if (-not (Test-Path -LiteralPath $Destination)) { New-Item -ItemType Directory -Path $Destination -Force | Out-Null }
    if ($Package -like '*.cab') {
        $out = & "$env:SystemRoot\System32\expand.exe" "$Package" -F:* "$Destination" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "expand.exe failed ($LASTEXITCODE): $($out -join ' ')" }
    }
    elseif ($Package -like '*.exe') {
        $p = Start-Process -FilePath $Package -ArgumentList "/extract:`"$Destination`" /quiet" -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -ne 0) { throw "Self-extractor failed with exit code $($p.ExitCode)" }
    }
    elseif ($Package -like '*.msp') {
        Copy-Item -LiteralPath $Package -Destination $Destination -Force
    }
    return @(Get-ChildItem -LiteralPath $Destination -Filter '*.msp' -File -Recurse)
}

function Test-MicrosoftSignature {
    param([string]$Path, [string]$Signer = 'Microsoft')
    try {
        $sig  = Get-AuthenticodeSignature -LiteralPath $Path
        $subj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        return [pscustomobject]@{ Ok = ($sig.Status -eq 'Valid' -and $subj -match $Signer); Status = [string]$sig.Status; Subject = $subj }
    }
    catch { return [pscustomobject]@{ Ok = $false; Status = $_.Exception.Message; Subject = '' } }
}

# Decides whether an extracted .msp can be trusted. Many catalog .msp files carry no embedded
# Authenticode signature - the Microsoft signature is on the .cab they ship in, and the catalog
# also publishes the file's SHA1 (verified at download). Chain of trust, strongest first:
#   1. .msp itself signed by Microsoft
#   2. containing .cab/.exe signed by Microsoft
#   3. containing package matched the SHA1 published by the Update Catalog (HTTPS)
function Get-PatchTrust {
    param([string]$MspPath, $PackageSig, [string]$CatalogSha1)
    $name   = Split-Path $MspPath -Leaf
    $mspSig = Test-MicrosoftSignature $MspPath
    if ($mspSig.Ok) { return 'MspSignature' }
    if ($mspSig.Status -eq 'HashMismatch') { throw "$name is signed but its content does not match the signature (HashMismatch) - corrupt or tampered." }
    if ($PackageSig -and $PackageSig.Ok) {
        Write-Log "  $name has no embedded signature ($($mspSig.Status)); trusted via Microsoft-signed package." INFO
        return 'PackageSignature'
    }
    if ($CatalogSha1) {
        Write-Log "  $name and its package are unsigned; trusted via the SHA1 published by the Update Catalog." WARN
        return 'CatalogHash'
    }
    $pkgStatus = if ($PackageSig) { $PackageSig.Status } else { 'n/a' }
    throw "Cannot verify $name : msp signature $($mspSig.Status), package signature $pkgStatus, no catalog hash."
}

# Reads PatchCode, target ProductCodes and KB from an .msp via the Windows Installer COM API.
function Get-MspMetadata {
    param([string]$Path)
    $meta = [ordered]@{ PatchCode = $null; TargetProductCodes = @(); ObsoletedPatchCodes = @(); KB = $null; PatchDisplayName = $null }
    $installer = $null; $db = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $db  = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Path, 32))  # 32 = open as patch
        $si  = $db.GetType().InvokeMember('SummaryInformation', 'GetProperty', $null, $db, @(0))
        $template = [string]$si.GetType().InvokeMember('Property', 'GetProperty', $null, $si, @(7))   # target ProductCodes
        $revision = [string]$si.GetType().InvokeMember('Property', 'GetProperty', $null, $si, @(9))   # PatchCode + obsoleted codes
        $guids = @([regex]::Matches($revision, '\{[0-9A-Fa-f\-]{36}\}') | ForEach-Object { $_.Value.ToUpper() })
        if ($guids.Count -gt 0) { $meta.PatchCode = $guids[0] }
        if ($guids.Count -gt 1) { $meta.ObsoletedPatchCodes = @($guids[1..($guids.Count - 1)]) }
        $meta.TargetProductCodes = @([regex]::Matches($template, '\{[0-9A-Fa-f\-]{36}\}') | ForEach-Object { $_.Value.ToUpper() } | Select-Object -Unique)
        try {
            $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @('SELECT `Property`, `Value` FROM `MsiPatchMetadata`'))
            [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
            while ($true) {
                $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
                if ($null -eq $rec) { break }
                $prop = [string]$rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(1))
                $val  = [string]$rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(2))
                if ($prop -eq 'KBArticle Number') { $meta.KB = ($val -replace '\D', '') }
                if ($prop -eq 'DisplayName')      { $meta.PatchDisplayName = $val }
            }
            [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
        }
        catch { }
    }
    catch {
        Write-Log "  Could not read MSI metadata from $(Split-Path $Path -Leaf): $($_.Exception.Message)" WARN
    }
    finally {
        foreach ($o in @($db, $installer)) { if ($o) { try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($o) } catch { } } }
    }
    return [pscustomobject]$meta
}
#endregion

#region ------------------------------------------------------------------ Windows updates
function Get-OsUpdateKind {
    param([string]$Title)
    if ($Title -match 'Preview|Dynamic|Hotpatch|Safe OS|Setup|Feature update|Upgrade|Language|Internet Explorer|Flash|Security Only|Delta') { return $null }
    if ($Title -match 'Servicing Stack Update')                                    { return 'SSU' }
    if ($Title -match '(Cumulative Update|Quality Rollup) for \.NET Framework')     { return 'DotNet' }
    if ($Title -match 'Cumulative Update for (Microsoft )?Windows')                 { return 'LCU' }
    if ($Title -match 'Security Monthly Quality Rollup for Windows')                { return 'LCU' }   # Server 2012 / 2012 R2
    return $null
}

# SQL Server catalog row -> Kind (SP | SEC | CU), service-pack level and servicing branch.
function Get-SqlUpdateInfo {
    param($Row)
    $t = [string]$Row.Title
    $kind = $null
    if ($t -match 'Security Update' -or [string]$Row.Classification -match 'Security') { $kind = 'SEC' }
    elseif ($t -match 'Cumulative Update')                                                { $kind = 'CU' }
    elseif ([string]$Row.Classification -match 'Service Pack' -or $t -match '^(Microsoft )?SQL Server 20\d\d( R2)? Service Pack \d') { $kind = 'SP' }
    if (-not $kind) { return $null }

    $sp = 0
    $m = [regex]::Match($t, '(?:Service Pack|\bSP)\s*(\d)')
    if ($m.Success) { $sp = [int]$m.Groups[1].Value }

    $branch = ''
    if ($kind -eq 'SEC') {
        if ($t -match '\bGDR\b' -and $t -notmatch '\bCU\d*\b|\bQFE\b|\+\s*GDR') { $branch = 'GDR' }
        elseif ($t -match '\bCU\d*\b|\bQFE\b|Cumulative')                         { $branch = 'CU' }
        else                                                                       { $branch = 'Any' }
    }
    return [pscustomobject]@{ Kind = $kind; SpLevel = $sp; Branch = $branch }
}

# SQL package file name -> architecture and language ("SQLServer2014SP3-KB4022619-x64-ENU_<sha1>.exe")
function Get-SqlFileInfo {
    param([string]$FileName)
    $a = [regex]::Match($FileName, '[-_](x64|x86|ia64)(?=[-_.])', 'IgnoreCase')
    $l = [regex]::Match($FileName, '-(ENU|DEU|FRA|JPN|ESN|ITA|KOR|CHS|CHT|PTB|RUS|CSY|PLK|TRK|NLD|SVE|PTG|ARA|HEB|ELL|HUN|DAN|FIN|NOR)(?=[-_.])', 'IgnoreCase')
    return [pscustomobject]@{
        Arch = $(if ($a.Success) { $a.Groups[1].Value.ToLower() } else { $null })
        Lang = $(if ($l.Success) { $l.Groups[1].Value.ToUpper() } else { $null })
    }
}

# Build that a SQL package installs, from its file version. Accepted only when it belongs to the
# expected SQL version (e.g. 12.0.xxxx for 2014), so a self-extractor stub version is never used.
function Get-SqlPackageVersion {
    param([string]$Path, [string]$MajorMinor)
    try {
        $vi = (Get-Item -LiteralPath $Path).VersionInfo
        foreach ($s in @([string]$vi.ProductVersion, [string]$vi.FileVersion)) {
            $m = [regex]::Match($s, '^\s*(\d+)\.(\d+)\.(\d+)\.(\d+)')
            if (-not $m.Success) { continue }
            if ("$($m.Groups[1].Value).$($m.Groups[2].Value)" -ne $MajorMinor) { continue }
            if ([int]$m.Groups[3].Value -lt 1000) { continue }
            return "$($m.Groups[1].Value).$($m.Groups[2].Value).$($m.Groups[3].Value).$($m.Groups[4].Value)"
        }
    }
    catch { }
    return $null
}

function Get-DotNetTag {
    param([string]$Title)
    if ($Title -match '4\.8\.1') { return '4.8.1' }
    if ($Title -match '4\.8')    { return '4.8' }
    if ($Title -match '4\.7\.2') { return '4.7.2' }
    return 'other'
}

# First day of every month between From and To, newest first.
function Get-MonthList {
    param([datetime]$From, [datetime]$To)
    $first = (Get-Date -Year $From.Year -Month $From.Month -Day 1).Date
    $m     = (Get-Date -Year $To.Year -Month $To.Month -Day 1).Date
    $list  = @()
    while ($m -ge $first) { $list += $m; $m = $m.AddMonths(-1) }
    return $list
}

# Filters catalog rows to one Windows family + the selected architectures and adds them to $Found.
function Add-OsCatalogRow {
    param($Rows, $Fam, [string[]]$Arches, [hashtable]$Found, [hashtable]$Seen)
    $kept = 0
    foreach ($r in @($Rows)) {
        if ($r.Title -notmatch $Fam.Pattern) { continue }
        $kind = Get-OsUpdateKind $r.Title
        if (-not $kind) { continue }
        if ($kind -eq 'DotNet' -and $SkipDotNet) { continue }
        foreach ($arch in $Arches) {
            if ($r.Title -notmatch ('\b' + [regex]::Escape($arch) + '\b')) { continue }   # "x64-based" / "for x64" / "ARM64-based"
            $key = "$($r.UpdateId)|$arch"
            if ($Found.ContainsKey($key)) { continue }
            $tag = if ($kind -eq 'DotNet') { Get-DotNetTag $r.Title } else { '' }
            $dk  = '{0}|{1}|{2}|{3}|{4}' -f $Fam.Family, $arch, $kind, $tag, $r.KB
            if ($r.KB -and $Seen.ContainsKey($dk)) { continue }   # same KB listed as 22H2 and 23H2 etc.
            $Seen[$dk] = $true
            $sortDate = $r.Date
            $rm = [regex]::Match($r.Title, '^(\d{4})-(\d{2})\b')
            if ($rm.Success) { $sortDate = (Get-Date -Year ([int]$rm.Groups[1].Value) -Month ([int]$rm.Groups[2].Value) -Day 15).Date }
            $r | Add-Member -NotePropertyName Family    -NotePropertyValue $Fam.Family -Force
            $r | Add-Member -NotePropertyName Arch      -NotePropertyValue $arch -Force
            $r | Add-Member -NotePropertyName Kind      -NotePropertyValue $kind -Force
            $r | Add-Member -NotePropertyName DotNetTag -NotePropertyValue $tag -Force
            $r | Add-Member -NotePropertyName SortDate  -NotePropertyValue $sortDate -Force
            $Found[$key] = $r
            $kept++
        }
    }
    return $kept
}

# "Newest only" mode: stop scanning back once every architecture has its cumulative update
# (+ .NET within 12 months, + servicing stack within 24 months for Server 2019; Server 2012's
# SSUs come from one separate search, so they are not part of this check).
function Test-OsScanComplete {
    param($Fam, [string[]]$Arches, [hashtable]$Found, [int]$Scanned)
    foreach ($arch in $Arches) {
        $mine = @($Found.Values | Where-Object { $_.Family -eq $Fam.Family -and $_.Arch -eq $arch })
        if (-not @($mine | Where-Object { $_.Kind -eq 'LCU' })) { return $false }
        if (-not $SkipDotNet -and $Scanned -lt 12 -and -not @($mine | Where-Object { $_.Kind -eq 'DotNet' })) { return $false }
        if ($Fam.Ssu -and $Scanned -lt 24 -and -not @($mine | Where-Object { $_.Kind -eq 'SSU' })) { return $false }
    }
    return $true
}

# Reads the OS build (e.g. 19045.5247) an LCU installs, from the unattend XML inside the MSU.
# Best effort - newer MSU formats may not carry it; Script 2 then falls back to KB/date logic.
function Get-MsuTargetBuild {
    param([string]$Msu)
    $tmp = Join-Path $env:TEMP ('msu_' + [guid]::NewGuid().ToString('N'))
    $ErrorActionPreference = 'Continue'
    try {
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        & "$env:SystemRoot\System32\expand.exe" "$Msu" '-F:*.xml' "$tmp" 2>&1 | Out-Null
        foreach ($x in @(Get-ChildItem -LiteralPath $tmp -Filter '*.xml' -File -Recurse -ErrorAction SilentlyContinue)) {
            $txt = [string](Get-Content -LiteralPath $x.FullName -Raw -ErrorAction SilentlyContinue)
            $m = [regex]::Match($txt, 'Package_for_RollupFix"[^>]*?version="(\d+)\.(\d+)\.')
            if (-not $m.Success) { $m = [regex]::Match($txt, 'version="(\d+)\.(\d+)\.[^"]*"[^>]*?name="Package_for_RollupFix"') }
            if ($m.Success) { return "$($m.Groups[1].Value).$($m.Groups[2].Value)" }
        }
    }
    catch { }
    finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    return $null
}

# Large files (Windows LCUs are 0.5 - 4 GB): BITS with a live progress bar and resume,
# falling back to a direct download when BITS is unavailable.
function Save-LargeFile {
    param([string]$Url, [string]$Path, [string]$Sha1, [string]$Label)
    if ($Sha1 -and (Test-Path -LiteralPath $Path)) {
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash -eq $Sha1.ToUpper()) { return }
    }
    $part = "$Path.part"
    $src  = if ($Url -like 'http://*') { 'https://' + $Url.Substring(7) } else { $Url }
    $job  = $null
    try {
        Import-Module BitsTransfer -ErrorAction Stop
        if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force }
        $bits = @{ Source = $src; Destination = $part; Asynchronous = $true; DisplayName = 'OfficeWinPatchDownload'; Priority = 'Foreground'; ErrorAction = 'Stop' }
        if ($Proxy) { $bits.ProxyUsage = 'Override'; $bits.ProxyList = $Proxy }
        $job = Start-BitsTransfer @bits
        $transientSince = $null
        while ($job.JobState -in @('Queued', 'Connecting', 'Transferring', 'TransientError')) {
            if ($job.JobState -eq 'TransientError') {
                if (-not $transientSince) { $transientSince = Get-Date }
                elseif (((Get-Date) - $transientSince).TotalMinutes -gt 10) { throw "BITS transient error for 10 min: $($job.ErrorDescription)" }
            }
            else { $transientSince = $null }
            $tot = [double]$job.BytesTotal; $got = [double]$job.BytesTransferred
            if ($tot -gt 0 -and $tot -lt 1e15) {
                Write-Progress -Id 2 -ParentId 1 -Activity "Downloading $Label" -Status ('{0} of {1}' -f (Format-Size $got), (Format-Size $tot)) -PercentComplete ([int](100 * $got / $tot))
            }
            else { Write-Progress -Id 2 -ParentId 1 -Activity "Downloading $Label" -Status 'Connecting...' }
            Start-Sleep -Seconds 2
        }
        Write-Progress -Id 2 -Activity "Downloading $Label" -Completed
        if ($job.JobState -ne 'Transferred') { throw "BITS job ended in state $($job.JobState): $($job.ErrorDescription)" }
        Complete-BitsTransfer -BitsJob $job
        $job = $null
        if ($Sha1) {
            $h = (Get-FileHash -LiteralPath $part -Algorithm SHA1).Hash
            if ($h -ne $Sha1.ToUpper()) { throw "SHA1 mismatch (expected $Sha1, got $h)" }
        }
        Move-Item -LiteralPath $part -Destination $Path -Force
    }
    catch {
        if ($job) { try { Remove-BitsTransfer -BitsJob $job -ErrorAction SilentlyContinue } catch { } }
        Write-Log "  BITS download failed ($($_.Exception.Message)) - using direct download instead." WARN
        Save-VerifiedFile -Url $Url -Path $Path -Sha1 $Sha1
    }
}
#endregion

#region ------------------------------------------------------------------ PostgreSQL
# EDB download page (read once). Its rows link each installer as sbp.enterprisedb.com/getfile.jsp?fileid=N.
function Get-EdbDownloadPage {
    if ($null -ne $Script:EdbPageHtml) { return $Script:EdbPageHtml }
    $Script:EdbPageHtml = ''
    try {
        $r = Invoke-WithRetry -Activity 'Read EDB download page' -Attempts 2 -ScriptBlock { Invoke-Web -Uri $Script:PgEdbPage }
        $Script:EdbPageHtml = [string]$r.Content
    }
    catch { Write-Log "Could not read $Script:PgEdbPage ($($_.Exception.Message)) - only direct EDB file links will be tried." WARN }
    return $Script:EdbPageHtml
}

# Latest patch release + end-of-life date per major version: postgresql.org first, then the EDB
# download page (for a major postgresql.org does not list yet), then the built-in list (Dec-2026).
function Get-PgReleaseInfo {
    $map = @{}
    try {
        $r = Invoke-WithRetry -Activity 'Read postgresql.org/versions.json' -Attempts 2 -ScriptBlock { Invoke-Web -Uri $Script:PgVersionsUrl }
        $data = ([string]$r.Content) | ConvertFrom-Json
        foreach ($v in @($data | ForEach-Object { $_ })) {
            if (-not $v.major -or $null -eq $v.latestMinor) { continue }
            $map[[string]$v.major] = [pscustomobject]@{ Minor = [string]$v.latestMinor; Eol = [string]$v.eolDate; Supported = [bool]$v.supported; Source = 'postgresql.org' }
        }
        Write-Log "Latest PostgreSQL patch releases read from $Script:PgVersionsUrl" OK
    }
    catch { Write-Log "Could not read $Script:PgVersionsUrl ($($_.Exception.Message))." WARN }
    foreach ($mj in $Script:PgMajors) {
        if ($map.ContainsKey($mj)) { continue }
        $fb = $Script:PgFallback[$mj]
        $minor = $fb[0]; $src = 'built-in list'
        $html = Get-EdbDownloadPage
        if ($html) {
            $best = -1
            foreach ($m in [regex]::Matches($html, '(?<![\d.])' + [regex]::Escape($mj) + '\.(\d+)(?![\d.])')) { if ([int]$m.Groups[1].Value -gt $best) { $best = [int]$m.Groups[1].Value } }
            if ($best -ge 0) { $minor = [string]$best; $src = 'EDB download page' }
        }
        $map[$mj] = [pscustomobject]@{ Minor = $minor; Eol = $fb[1]; Supported = ([datetime]$fb[1] -gt (Get-Date)); Source = $src }
    }
    return $map
}

# Where a link really leads, WITHOUT downloading it: follows redirects (max 6) and returns the final
# URL, the file name (Content-Disposition or URL) and the size. $null if it does not end in a file.
function Resolve-DownloadTarget {
    param([string]$Url)
    $cur = $Url
    for ($hop = 0; $hop -lt 6; $hop++) {
        $req = [System.Net.HttpWebRequest]::Create($cur)
        $req.Method = 'GET'
        $req.AllowAutoRedirect = $false
        $req.Timeout = 60000
        $req.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) WindowsPowerShell/5.1'
        if ($Proxy) {
            $wp = New-Object System.Net.WebProxy($Proxy)
            if ($ProxyUseDefaultCredentials) { $wp.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials }
            $req.Proxy = $wp
        }
        $resp = $null
        try { $resp = $req.GetResponse() }
        catch [System.Net.WebException] { $resp = $_.Exception.Response }
        catch { $resp = $null }
        if (-not $resp) { return $null }
        $next = $null
        try {
            $code = [int]$resp.StatusCode
            if ($code -ge 300 -and $code -lt 400 -and $resp.Headers['Location']) {
                $next = ([uri]::new([uri]$cur, [string]$resp.Headers['Location'])).AbsoluteUri
            }
            elseif ($code -eq 200) {
                $name = $null
                $m = [regex]::Match([string]$resp.Headers['Content-Disposition'], 'filename\*?=(?:UTF-8'''')?"?([^";]+)"?', 'IgnoreCase')
                if ($m.Success) { $name = [uri]::UnescapeDataString($m.Groups[1].Value.Trim()) }
                if (-not $name) { $name = [uri]::UnescapeDataString((Split-Path ([uri]$cur).AbsolutePath -Leaf)) }
                return [pscustomobject]@{ Url = $cur; FileName = $name; Size = [int64]$resp.ContentLength }
            }
            else { return $null }
        }
        finally {
            try { $req.Abort() } catch { }     # never pull the body - only the headers are needed
            try { $resp.Close() } catch { }
        }
        $cur = $next
    }
    return $null
}

# The EDB 64-bit Windows installer of one exact version (e.g. 16.16). A link is accepted only when it
# really leads to postgresql-16.16-<n>-windows-x64.exe (EDB links have served stale builds before).
function Find-PgInstaller {
    param([string]$Version)
    $want = '^postgresql-' + [regex]::Escape($Version) + '-\d+-windows-x64\.exe$'
    $html = Get-EdbDownloadPage
    if ($html) {
        $ids = New-Object System.Collections.Generic.List[string]
        foreach ($vm in [regex]::Matches($html, '(?<![\d.])' + [regex]::Escape($Version) + '(?![\d.])')) {
            $seg = $html.Substring($vm.Index, [math]::Min(4000, $html.Length - $vm.Index))
            foreach ($im in [regex]::Matches($seg, 'getfile\.jsp\?fileid=(\d+)')) {
                if (-not $ids.Contains($im.Groups[1].Value)) { $ids.Add($im.Groups[1].Value) }
            }
        }
        $probes = 0
        foreach ($id in $ids) {
            $probes++
            if ($probes -gt 8) { break }
            $t = Resolve-DownloadTarget ($Script:PgEdbFileUrl + $id)
            if ($t -and $t.FileName -match $want) { Write-Log "  EDB download page: fileid=$id -> $($t.FileName)"; return $t }
        }
        if ($ids.Count) { Write-Log "  No link on the EDB download page leads to a $Version 64-bit Windows installer - trying direct file links." WARN }
    }
    for ($b = 6; $b -ge 1; $b--) {
        $t = Resolve-DownloadTarget "$Script:PgInstallerBase/postgresql-$Version-$b-windows-x64.exe"
        if ($t -and $t.FileName -match $want) { Write-Log "  Direct EDB link -> $($t.FileName)"; return $t }
    }
    return $null
}
#endregion

#region ------------------------------------------------------------------ manifest
$Script:PgEntries  = @{}   # key Major|Version -> entry
$Script:SqlEntries = @{}   # key UpdateId|Arch -> entry
$Script:DoneSql    = @{}   # key UpdateId|Arch -> $true when every file exists
$Script:OsEntries  = @{}   # key UpdateId -> entry
$Script:DoneOs     = @{}   # key UpdateId -> $true when every file exists
$Script:Sha1Cache  = @{}   # SHA1 -> full path (re-use checkpoint MSUs instead of re-downloading)
$Script:MsiEntries = @{}   # key UpdateId|SourceFile|MspFile -> entry
$Script:DoneSources = @{}  # key UpdateId|SourceFile -> $true
$Script:C2REntries = @{}   # key Channel|Arch -> entry

function Import-Manifest {
    $path = Join-Path $DownloadRoot 'manifest.json'
    if (-not (Test-Path -LiteralPath $path)) { return }
    try {
        $m = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($e in @($m.Msi)) {
            if (-not $e) { continue }
            $Script:MsiEntries["$($e.UpdateId)|$($e.SourceFile)|$($e.FileName)"] = $e
            if (Test-Path -LiteralPath (Join-Path $DownloadRoot $e.RelativePath)) { $Script:DoneSources["$($e.UpdateId)|$($e.SourceFile)"] = $true }
        }
        foreach ($e in @($m.C2R)) { if ($e) { $Script:C2REntries["$($e.Channel)|$($e.Arch)"] = $e } }
        foreach ($e in @($m.Os)) {
            if (-not $e) { continue }
            $Script:OsEntries[$e.UpdateId] = $e
            $allThere = $true
            foreach ($f in @($e.Files)) {
                $full = Join-Path $DownloadRoot $f.RelativePath
                if (Test-Path -LiteralPath $full) { if ($f.Sha1) { $Script:Sha1Cache[([string]$f.Sha1).ToUpper()] = $full } } else { $allThere = $false }
            }
            if ($allThere) { $Script:DoneOs[$e.UpdateId] = $true }
        }
        foreach ($e in @($m.Sql)) {
            if (-not $e) { continue }
            $key = "$($e.UpdateId)|$($e.Arch)"
            $Script:SqlEntries[$key] = $e
            $allThere = $true
            foreach ($f in @($e.Files)) { if (-not (Test-Path -LiteralPath (Join-Path $DownloadRoot $f.RelativePath))) { $allThere = $false } }
            if ($allThere) { $Script:DoneSql[$key] = $true }
        }
        foreach ($e in @($m.Pg)) { if ($e -and $e.Version) { $Script:PgEntries["$($e.Major)|$($e.Version)"] = $e } }
        Write-Log ("Existing manifest loaded: {0} MSI patch file(s), {1} C2R build(s), {2} Windows update(s), {3} SQL update(s), {4} PostgreSQL installer(s) - already-downloaded items will be skipped." -f $Script:MsiEntries.Count, $Script:C2REntries.Count, $Script:OsEntries.Count, $Script:SqlEntries.Count, $Script:PgEntries.Count)
    }
    catch { Write-Log "Existing manifest.json could not be read ($($_.Exception.Message)); a new one will be written." WARN }
}

function Save-Manifest {
    $path = Join-Path $DownloadRoot 'manifest.json'
    $obj = [ordered]@{
        SchemaVersion = 1
        Generator     = '1-Download-OfficePatches.ps1'
        Generated     = (Get-Date).ToString('s')
        DateRange     = '{0:yyyy-MM-dd}..{1:yyyy-MM-dd}' -f $StartDate, $EndDate
        Msi           = @($Script:MsiEntries.Values | Sort-Object Family, Arch, Date, KB)
        C2R           = @($Script:C2REntries.Values | Sort-Object Channel, Arch)
        Os            = @($Script:OsEntries.Values | Sort-Object Family, Arch, Kind, Date)
        Sql           = @($Script:SqlEntries.Values | Sort-Object Version, Arch, Kind, Date)
        Pg            = @($Script:PgEntries.Values | Sort-Object Major, Version)
    }
    $tmp = "$path.tmp"
    $obj | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $path -Force

    $csv = Join-Path $DownloadRoot 'manifest.csv'
    $rows = @()
    $rows += @($Script:MsiEntries.Values | Sort-Object Family, Arch, Date | ForEach-Object {
        [pscustomobject]@{ Type = 'MSI'; Product = "Office $($_.Family)"; Arch = $_.Arch; KB = $_.KB; Component = $_.Component
            Classification = $_.Classification; Date = $_.Date; Title = $_.Title; File = $_.RelativePath; PatchCode = $_.PatchCode }
    })
    $rows += @($Script:C2REntries.Values | ForEach-Object {
        [pscustomobject]@{ Type = 'C2R'; Product = $_.Channel; Arch = $_.Arch; KB = ''; Component = 'All apps'
            Classification = 'Cumulative build'; Date = $_.Downloaded; Title = "Build $($_.Version) ($($_.Languages -join ','))"; File = $_.RelativePath; PatchCode = '' }
    })
    $rows += @($Script:OsEntries.Values | Sort-Object Family, Arch, Kind, Date | ForEach-Object {
        [pscustomobject]@{ Type = 'OS'; Product = $_.Family; Arch = $_.Arch; KB = $_.KB; Component = $_.Kind
            Classification = $(if ($_.TargetBuild) { "Build $($_.TargetBuild)" } else { '' }); Date = $_.Date; Title = $_.Title; File = $_.RelativeDir; PatchCode = '' }
    })
    $rows += @($Script:SqlEntries.Values | Sort-Object Version, Arch, Kind, Date | ForEach-Object {
        [pscustomobject]@{ Type = 'SQL'; Product = "SQL Server $($_.Version)"; Arch = $_.Arch; KB = $_.KB
            Component = $(if ($_.Branch) { "$($_.Kind) SP$($_.SpLevel) $($_.Branch)" } else { "$($_.Kind) SP$($_.SpLevel)" })
            Classification = $(if ($_.TargetVersion) { "Build $($_.TargetVersion)" } else { '' }); Date = $_.Date; Title = $_.Title; File = $_.RelativeDir; PatchCode = '' }
    })
    $rows += @($Script:PgEntries.Values | Sort-Object Major, Version | ForEach-Object {
        [pscustomobject]@{ Type = 'PostgreSQL'; Product = "PostgreSQL $($_.Major)"; Arch = $_.Arch; KB = ''; Component = 'Server + pgAdmin'
            Classification = "Patch release $($_.Version)"; Date = $_.Downloaded; Title = $_.FileName; File = $_.RelativePath; PatchCode = '' }
    })
    if ($rows.Count) { $rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 }
}
#endregion

#region ------------------------------------------------------------------ main
$exitCode = 0
try {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    if ($ProxyUseDefaultCredentials -and -not $Proxy) {
        try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
    }

    $DownloadRoot = $DownloadRoot.TrimEnd('\')
    $LogDir = Join-Path $DownloadRoot 'Logs'
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    $Script:LogFile = Join-Path $LogDir ('Download_{0}.log' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))

    Write-Host ''
    Write-Host '=====================================================================' -ForegroundColor Cyan
    Write-Host '   Windows / SQL / PostgreSQL / Office Patch Downloader  (Step 1 of 2)' -ForegroundColor Cyan
    Write-Host '=====================================================================' -ForegroundColor Cyan
    Write-Log "Download folder : $DownloadRoot"
    Write-Log "Log file        : $Script:LogFile"
    Write-Log "PowerShell      : $($PSVersionTable.PSVersion) ($($ExecutionContext.SessionState.LanguageMode))"
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Write-Log 'PowerShell is in Constrained Language Mode on this machine. Run the downloader on an unrestricted workstation, or sign/allow-list the script.' WARN
    }
    if ($EndDate -lt $StartDate) { throw "EndDate ($EndDate) is before StartDate ($StartDate)." }

    Write-Log 'Checking internet access to the Microsoft Update Catalog...' STEP
    try { Invoke-WithRetry -Activity 'Catalog connectivity test' -Attempts 2 -ScriptBlock { Invoke-Web -Uri "$Script:CatalogBase/Home.aspx" } | Out-Null; Write-Log 'Catalog reachable.' OK }
    catch { throw "Cannot reach $Script:CatalogBase ($($_.Exception.Message)). Check internet/proxy access (use -Proxy http://proxy:port -ProxyUseDefaultCredentials)." }

    Import-Manifest

    # ---------------------------------------------------------------- product menu
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($fam in '2016', '2013', '2010') {
        foreach ($arch in 'x86', 'x64') {
            $items.Add([pscustomobject]@{ Type = 'MSI'; Family = $fam; Arch = $arch; Channel = $null; ProductId = $null
                Name = "Office $fam Pro Plus / Std / Visio / Project (MSI)"; Note = $Script:SupportNote[$fam] })
        }
    }
    foreach ($c in $Script:C2RChannels) {
        foreach ($arch in 'x86', 'x64') {
            $items.Add([pscustomobject]@{ Type = 'C2R'; Family = $null; Arch = $arch; Channel = $c.Channel; ProductId = $c.ProductId
                Name = $c.Name; Note = $Script:SupportNote[$c.Channel] })
        }
    }
    # Windows rows are appended last so existing -Select numbers for Office keep working
    foreach ($fam in $Script:OsFamilies) {
        foreach ($arch in $fam.Arches) {
            $items.Add([pscustomobject]@{ Type = 'OS'; Family = $fam.Family; Arch = $arch; Channel = $null; ProductId = $null
                Name = $fam.Name; Note = $fam.Note })
        }
    }
    # SQL Server rows come after all Windows rows
    foreach ($sv in $Script:SqlVersions) {
        foreach ($arch in 'x64', 'x86') {
            $items.Add([pscustomobject]@{ Type = 'SQL'; Family = $sv.Version; Arch = $arch; Channel = $null; ProductId = $null
                Name = $sv.Name; Note = $sv.Note })
        }
    }
    # PostgreSQL rows come last (64-bit only - EDB has no 32-bit Windows installers since version 11)
    foreach ($mj in $Script:PgMajors) {
        $eol  = [datetime]$Script:PgFallback[$mj][1]
        $note = if ($eol -gt (Get-Date)) { 'Supported to ' + $eol.ToString('MMM-yyyy') } else { 'EOL ' + $eol.ToString('MMM-yyyy') + ' (final release)' }
        $items.Add([pscustomobject]@{ Type = 'PG'; Family = $mj; Arch = 'x64'; Channel = $null; ProductId = $null
            Name = "PostgreSQL $mj (EDB Windows installer)"; Note = $note })
    }

    Write-Host ''
    Write-Host '  #   Product                                              Arch    Type  Lifecycle' -ForegroundColor White
    Write-Host '  --- ---------------------------------------------------- ------  ----  ------------'
    for ($i = 0; $i -lt $items.Count; $i++) {
        $it = $items[$i]
        $archLabel = switch ($it.Arch) { 'x64' { '64-bit' } 'arm64' { 'ARM64' } default { '32-bit' } }
        if ($i -gt 0 -and $it.Type -ne $items[$i - 1].Type) { Write-Host '' }
        $line = '  {0,3} {1,-52} {2,-6}  {3,-4}  {4}' -f ($i + 1), $it.Name, $archLabel, $it.Type, $it.Note
        switch ($it.Type) {
            'MSI'   { Write-Host $line }
            'C2R'   { Write-Host $line -ForegroundColor DarkCyan }
            'SQL'   { Write-Host $line -ForegroundColor Magenta }
            'PG'    { Write-Host $line -ForegroundColor Green }
            default { Write-Host $line -ForegroundColor DarkYellow }
        }
    }
    Write-Host ''
    Write-Host '  Tip: not sure which you have? On a target PC open Word > File > Account > About.'
    Write-Host '       "Click-to-Run" in that window = C2R. Otherwise it is MSI. Bitness is shown there too.'
    Write-Host '       Windows version: run "winver" on a target PC (the build number picks the row).'
    Write-Host '       SQL Server: 64-bit unless it was installed as 32-bit (rare); pick 32-bit only if you have such instances.'
    Write-Host '       PostgreSQL: pick the MAJOR version installed (psql --version: 16.4 -> row "PostgreSQL 16").'
    Write-Host ''

    if ($Select) { $picked = @($Select | Where-Object { $_ -ge 1 -and $_ -le $items.Count } | Sort-Object -Unique) }
    else { $picked = Read-MultiSelection -Prompt 'Select products to download (e.g. 1,2,8  or A = all, Q = quit)' -Max $items.Count }
    if ($picked -contains -1 -or -not $picked) { Write-Log 'Nothing selected - exiting.' WARN; exit 0 }
    $selected = @($picked | ForEach-Object { $items[$_ - 1] })
    foreach ($s in $selected) { Write-Log ("Selected: {0} [{1}] {2}" -f $s.Name, $s.Arch, $s.Type) }

    $msiSel = @($selected | Where-Object { $_.Type -eq 'MSI' })
    $c2rSel = @($selected | Where-Object { $_.Type -eq 'C2R' })
    $osSel  = @($selected | Where-Object { $_.Type -eq 'OS' })
    $sqlSel = @($selected | Where-Object { $_.Type -eq 'SQL' })
    $pgSel  = @($selected | Where-Object { $_.Type -eq 'PG' })

    if ($sqlSel.Count) {
        if (-not $SqlMode) {
            if ($Select) { $SqlMode = 'Latest' }
            else {
                Write-Host ''
                Write-Host '  SQL Server: security updates are cumulative within their branch, and each one needs the'
                Write-Host '  newest Service Pack as its baseline (the Service Pack is always downloaded).'
                Write-Host '    [1] Newest Service Pack + newest security update per branch (GDR and CU)  (recommended)'
                Write-Host '    [2] Every Service Pack and every security update in the catalog  (archive - about 1 GB each)'
                do { $a = Read-Host '  Choose 1 or 2 [1]' } until ($a -eq '' -or $a -eq '1' -or $a -eq '2')
                $SqlMode = if ($a -eq '2') { 'All' } else { 'Latest' }
            }
        }
        if (-not $SqlIncludeCU -and -not $Select) {
            $SqlIncludeCU = Read-YesNo '  Also download NON-security SQL cumulative updates (bug fixes only)?' $false
        }
    }

    if ($osSel.Count -and -not $OsMode) {
        if ($Select) { $OsMode = 'Latest' }
        else {
            Write-Host ''
            Write-Host '  Windows updates are cumulative - the newest one contains every earlier fix.'
            Write-Host '    [1] Newest update per Windows version  (recommended)'
            Write-Host ("    [2] Every monthly update {0:yyyy-MM} .. {1:yyyy-MM}  (archive only - each one is 0.5-4 GB)" -f $StartDate, $OsEndDate)
            do { $a = Read-Host '  Choose 1 or 2 [1]' } until ($a -eq '' -or $a -eq '1' -or $a -eq '2')
            $OsMode = if ($a -eq '2') { 'All' } else { 'Latest' }
        }
    }
    if ($osSel.Count -and -not $SkipDotNet -and -not $Select) {
        $SkipDotNet = -not (Read-YesNo '  Also download .NET Framework cumulative updates for these Windows versions?' $true)
    }

    # ---------------------------------------------------------------- options
    if ($msiSel.Count -and -not $Mode -and -not $Select) {
        Write-Host ''
        Write-Host '  Download mode for Office MSI patches:'
        Write-Host '    [1] FULLY PATCHED - newest patch of every Office component, any date  (recommended)'
        Write-Host '        Office MSI patches are cumulative per component, so this brings Office fully up to date.'
        Write-Host '    [2] Every patch in a date range  (archive; needed only if auditors check each KB)'
        do { $a = Read-Host '  Choose 1 or 2 [1]' } until ($a -eq '' -or $a -eq '1' -or $a -eq '2')
        $Mode = if ($a -eq '2') { 'All' } else { 'Latest' }
    }
    if ($msiSel.Count -and $Mode -eq 'All' -and -not $Select) {
        Write-Host ''
        Write-Host ("  MSI date range: {0:yyyy-MM-dd} .. {1:yyyy-MM-dd}" -f $StartDate, $EndDate)
        if (-not (Read-YesNo '  Keep this date range?' $true)) {
            do { $s = Read-Host '  Start date (yyyy-MM-dd)' } until ($s -match '^\d{4}-\d{2}-\d{2}$')
            do { $e = Read-Host '  End date   (yyyy-MM-dd)' } until ($e -match '^\d{4}-\d{2}-\d{2}$')
            $StartDate = [datetime]::ParseExact($s, 'yyyy-MM-dd', $null)
            $EndDate   = [datetime]::ParseExact($e, 'yyyy-MM-dd', $null)
            if ($EndDate -lt $StartDate) { throw 'End date is before start date.' }
        }
    }
    if ($msiSel.Count -and -not $SecurityOnly -and -not $Select) {
        $SecurityOnly = -not (Read-YesNo '  Office: include NON-security (bug-fix) patches too? (Yes = fully up to date)' $true)
    }
    if (-not $Mode) { $Mode = 'Latest' }

    if (-not $Languages) {
        if ($Select) { $Languages = @('en-us') }
        else {
            $ans = Read-Host '  Languages (comma separated, must cover every language installed on target PCs) [en-us]'
            $Languages = if ([string]::IsNullOrWhiteSpace($ans)) { @('en-us') } else { @($ans -split '[,;\s]+' | Where-Object { $_ }) }
        }
    }
    $Languages = @($Languages | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ -match '^[a-z]{2,3}(-[a-z0-9]{2,4}){1,2}$' } | Select-Object -Unique)
    if (-not $Languages) { $Languages = @('en-us') }

    $rangeText = if ($Mode -eq 'All') { '{0:yyyy-MM-dd}..{1:yyyy-MM-dd}' -f $StartDate, $EndDate } else { 'any date (newest per component)' }
    Write-Log ("Options: Office MSI mode {0} | dates {1} | security only {2} | languages {3}" -f $Mode, $rangeText, [bool]$SecurityOnly, ($Languages -join ','))

    if ($osSel.Count)  { Write-Log ("Windows options: mode {0} | .NET updates {1} | up to {2:yyyy-MM-dd}" -f $OsMode, (-not $SkipDotNet), $OsEndDate) }
    if ($sqlSel.Count) { Write-Log ("SQL options: mode {0} | security updates + service packs{1}" -f $SqlMode, $(if ($SqlIncludeCU) { ' + non-security CUs' } else { ' only (no bug-fix CUs)' })) }

    $stats = @{ MsiNew = 0; MsiSkipped = 0; MsiFailed = 0; C2ROk = 0; C2RFailed = 0; OsNew = 0; OsSkipped = 0; OsFailed = 0; SqlNew = 0; SqlSkipped = 0; SqlFailed = 0; PgNew = 0; PgSkipped = 0; PgFailed = 0 }

    # ================================================================ MSI phase
    if ($msiSel.Count) {
        Write-Log 'Searching the Microsoft Update Catalog (this takes a few minutes)...' STEP
        $found  = @{}
        $qTotal = 0; foreach ($m in $msiSel) { $qTotal += $Script:MsiComponents[$m.Family].Count }
        $qDone  = 0
        foreach ($item in $msiSel) {
            $archText = if ($item.Arch -eq 'x86') { '32-Bit' } else { '64-Bit' }
            $comps    = $Script:MsiComponents[$item.Family]
            foreach ($comp in $comps) {
                $qDone++
                $query = if ($comp -eq 'Office') { "Microsoft Office $($item.Family) $archText" } else { "$comp $($item.Family) $archText" }
                Write-Progress -Id 1 -Activity 'Searching Microsoft Update Catalog' -Status "[$qDone/$qTotal] $query" -PercentComplete ([int](100 * $qDone / $qTotal))
                try { $rows = Search-Catalog -Query $query }
                catch { Write-Log "  Search failed for '$query': $($_.Exception.Message)" ERROR; continue }

                $kept = 0
                foreach ($r in $rows) {
                    if ($found.ContainsKey($r.UpdateId)) { continue }
                    if ($r.Title -notmatch "\b$($item.Family)\b") { continue }
                    if ($r.Title -notmatch [regex]::Escape("$archText Edition")) { continue }
                    if ($r.Title -match $Script:ExcludeTitle) { continue }
                    if ($Mode -eq 'All' -and ($r.Date -lt $StartDate -or $r.Date -gt $EndDate)) { continue }
                    if ($SecurityOnly -and $r.Classification -notmatch 'Security|Service Pack') { continue }   # service packs are the patches' baseline

                    $component = 'Office'
                    foreach ($c in ($comps | Where-Object { $_ -ne 'Office' })) { if ($r.Title -match [regex]::Escape($c)) { $component = $c; break } }
                    $r | Add-Member -NotePropertyName Family    -NotePropertyValue $item.Family
                    $r | Add-Member -NotePropertyName Arch      -NotePropertyValue $item.Arch
                    $r | Add-Member -NotePropertyName Component -NotePropertyValue $component
                    $found[$r.UpdateId] = $r
                    $kept++
                }
                Write-Log ('  {0,-42} {1,4} result(s) read, {2,4} kept' -f $query, $rows.Count, $kept)
            }
        }
        Write-Progress -Id 1 -Activity 'Searching Microsoft Update Catalog' -Completed

        # Fully-patched mode: cross-check against Microsoft's official list of the latest patch per
        # component. Any listed KB the searches did not return (e.g. beyond the catalog's 1000-result
        # cap) is fetched directly by KB number.
        if ($Mode -eq 'Latest') {
            foreach ($fam in @($msiSel | Select-Object -ExpandProperty Family -Unique)) {
                if (-not $Script:MspListPages.ContainsKey($fam)) { continue }
                Write-Log "Cross-checking Office $fam against Microsoft's list of the latest .msp files..." STEP
                $msp = @(Get-OfficeMspList -Family $fam)
                if (-not $msp) { Write-Log "  The Office $fam list could not be read - continuing with the search results." WARN; continue }
                $archs = @($msiSel | Where-Object { $_.Family -eq $fam } | Select-Object -ExpandProperty Arch)
                $comps = $Script:MsiComponents[$fam]
                $have  = @{}
                foreach ($u in $found.Values) { if ($u.Family -eq $fam -and $u.KB) { $have["$($u.KB)|$($u.Arch)"] = $true } }
                $wanted = @()
                foreach ($m in $msp) {
                    if ($m.SecurityKB) { $wanted += $m.SecurityKB }
                    if ($m.NonSecurityKB -and -not $SecurityOnly) { $wanted += $m.NonSecurityKB }
                }
                $wanted  = @($wanted | Select-Object -Unique)
                $missing = @()
                foreach ($kb in $wanted) { foreach ($a in $archs) { if (-not $have["$kb|$a"]) { $missing += $kb; break } } }
                Write-Log ("  Microsoft lists {0} component(s) with {1} latest KB(s); {2} were not in the search results - fetching them by KB number." -f $msp.Count, $wanted.Count, $missing.Count)
                $i = 0
                foreach ($kb in $missing) {
                    $i++
                    Write-Progress -Id 1 -Activity "Office $fam - fetching listed KBs" -Status "[$i/$($missing.Count)] KB$kb" -PercentComplete ([int](100 * $i / [math]::Max(1, $missing.Count)))
                    try { $rows = @(Search-Catalog -Query "KB$kb") }
                    catch { Write-Log "  Search failed for KB$($kb): $($_.Exception.Message)" ERROR; continue }
                    $added = 0
                    foreach ($r in $rows) {
                        if ($found.ContainsKey($r.UpdateId)) { continue }
                        if ($r.Title -notmatch "\b$fam\b" -or $r.Title -match $Script:ExcludeTitle) { continue }
                        $arch = $null
                        foreach ($a in $archs) {
                            $at = if ($a -eq 'x86') { '32-Bit' } else { '64-Bit' }
                            if ($r.Title -match [regex]::Escape("$at Edition")) { $arch = $a }
                        }
                        if (-not $arch) { continue }
                        $component = 'Office'
                        foreach ($c in ($comps | Where-Object { $_ -ne 'Office' })) { if ($r.Title -match [regex]::Escape($c)) { $component = $c; break } }
                        $r | Add-Member -NotePropertyName Family    -NotePropertyValue $fam -Force
                        $r | Add-Member -NotePropertyName Arch      -NotePropertyValue $arch -Force
                        $r | Add-Member -NotePropertyName Component -NotePropertyValue $component -Force
                        $found[$r.UpdateId] = $r
                        $added++
                    }
                    if (-not $added) { Write-Log "  KB$kb (listed by Microsoft) is not in the Update Catalog for the selected bitness - it may be Download Center only." WARN }
                }
                Write-Progress -Id 1 -Activity "Office $fam - fetching listed KBs" -Completed
            }
        }
        Write-Log ("Catalog search complete: {0} Office update(s) found." -f $found.Count) OK

        # ------------------------------------------------ resolve download links
        Write-Log 'Resolving download links...' STEP
        $files = New-Object System.Collections.Generic.List[object]
        $n = 0; $total = [math]::Max(1, $found.Count)
        foreach ($u in $found.Values) {
            $n++
            Write-Progress -Id 1 -Activity 'Resolving download links' -Status "[$n/$($found.Count)] KB$($u.KB) $($u.Component) $($u.Family) $($u.Arch)" -PercentComplete ([int](100 * $n / $total))
            try { $links = @(Get-CatalogDownloadLink -UpdateId $u.UpdateId) }
            catch { Write-Log "  Could not get links for KB$($u.KB) ($($u.Title)): $($_.Exception.Message)" ERROR; $stats.MsiFailed++; continue }
            if (-not $links) { Write-Log "  No download link returned for KB$($u.KB) ($($u.Title))" WARN; continue }
            foreach ($l in $links) {
                $fileName  = Split-Path ([uri]$l).AbsolutePath -Leaf
                $base      = [IO.Path]::GetFileNameWithoutExtension($fileName)
                $patchName = $base; $sha1 = $null
                $hm = [regex]::Match($base, '^(.*)_([0-9a-fA-F]{40})$')
                if ($hm.Success) { $patchName = $hm.Groups[1].Value; $sha1 = $hm.Groups[2].Value }
                # language-specific packages (e.g. proof-de-de) - keep only selected languages
                $lm = [regex]::Match($patchName, '-([a-z]{2,3}-[a-z]{2,4})$', 'IgnoreCase')
                if ($lm.Success -and $Languages -notcontains $lm.Groups[1].Value.ToLower()) { continue }
                $files.Add([pscustomobject]@{ Update = $u; Url = $l; FileName = $fileName; PatchName = $patchName.ToLower(); Sha1 = $sha1 })
            }
            Start-Sleep -Milliseconds 120
        }
        Write-Progress -Id 1 -Activity 'Resolving download links' -Completed

        if ($Mode -eq 'Latest') {
            $before = $files.Count
            $latest = @($files | Group-Object { '{0}|{1}|{2}' -f $_.Update.Family, $_.Update.Arch, $_.PatchName } | ForEach-Object {
                $_.Group | Sort-Object -Property @{ Expression = { $_.Update.Date } }, @{ Expression = { [int64]('0' + $_.Update.KB) } } -Descending | Select-Object -First 1
            })
            $files = New-Object System.Collections.Generic.List[object]
            foreach ($f in $latest) { $files.Add($f) }
            Write-Log ("Fully-patched mode: {0} file(s) found, newest of each component kept: {1}." -f $before, $files.Count) OK
            foreach ($f in @($files | Sort-Object { $_.Update.Family }, { $_.Update.Arch }, PatchName)) {
                Write-Log ("    Office {0} {1,-3}  {2,-26} KB{3,-8} {4:yyyy-MM-dd}" -f $f.Update.Family, $f.Update.Arch, $f.PatchName, $f.Update.KB, $f.Update.Date)
            }
        }

        $estimate = 0; foreach ($f in $files) { $estimate += $f.Update.SizeBytes }
        Write-Log ("{0} MSI patch file(s) to process, approx. {1} download." -f $files.Count, (Format-Size $estimate)) STEP
        if ($files.Count -and -not $Select) {
            if (-not (Read-YesNo '  Start downloading the Office MSI patches?' $true)) { Write-Log 'Office MSI downloads skipped by user.' WARN; $files = New-Object System.Collections.Generic.List[object] }
        }

        # ------------------------------------------------ download loop
        $n = 0; $total = [math]::Max(1, $files.Count)
        foreach ($f in $files) {
            $n++
            $u = $f.Update
            $srcKey = "$($u.UpdateId)|$($f.FileName)"
            $kbTag  = if ($u.KB) { "KB$($u.KB)" } else { $u.UpdateId.Substring(0, 8) }
            $label  = "$kbTag $($f.PatchName) (Office $($u.Family) $($u.Arch))"
            Write-Progress -Id 1 -Activity 'Downloading MSI patches' -Status "[$n/$($files.Count)] $label" -PercentComplete ([int](100 * ($n - 1) / $total))

            if ($Script:DoneSources.ContainsKey($srcKey)) { $stats.MsiSkipped++; continue }

            $relDir = "MSI\Office$($u.Family)\$($u.Arch)\$($kbTag)_$($f.PatchName)"
            $dir    = Join-Path $DownloadRoot $relDir
            $pkg    = Join-Path $dir $f.FileName
            try {
                if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
                Save-VerifiedFile -Url $f.Url -Path $pkg -Sha1 $f.Sha1
                $msps = @(Expand-UpdatePackage -Package $pkg -Destination $dir)
                if (-not $msps) { throw 'No .msp found inside the downloaded package.' }

                $pkgSig = $null
                if ($pkg -notlike '*.msp') { $pkgSig = Test-MicrosoftSignature $pkg }

                foreach ($msp in $msps) {
                    $trust = Get-PatchTrust -MspPath $msp.FullName -PackageSig $pkgSig -CatalogSha1 $f.Sha1
                    $mspSha256 = (Get-FileHash -LiteralPath $msp.FullName -Algorithm SHA256).Hash
                    $meta = Get-MspMetadata $msp.FullName
                    $entry = [pscustomobject]@{
                        UpdateId            = $u.UpdateId
                        KB                  = $(if ($u.KB) { $u.KB } else { $meta.KB })
                        Title               = $u.Title
                        Family              = $u.Family
                        Arch                = $u.Arch
                        Component           = $u.Component
                        Classification      = $u.Classification
                        Date                = $u.Date.ToString('yyyy-MM-dd')
                        SourceFile          = $f.FileName
                        FileName            = $msp.Name
                        PatchName           = [IO.Path]::GetFileNameWithoutExtension($msp.Name).ToLower()
                        RelativePath        = (Join-Path $relDir $msp.Name)
                        SizeBytes           = $msp.Length
                        CabSha1             = $f.Sha1
                        MspSha256           = $mspSha256
                        Trust               = $trust
                        PatchCode           = $meta.PatchCode
                        TargetProductCodes  = @($meta.TargetProductCodes)
                        ObsoletedPatchCodes = @($meta.ObsoletedPatchCodes)
                        SourceUrl           = $f.Url
                    }
                    $Script:MsiEntries["$srcKey|$($msp.Name)"] = $entry
                }
                $Script:DoneSources[$srcKey] = $true
                if (-not $KeepCab -and $pkg -notlike '*.msp') { Remove-Item -LiteralPath $pkg -Force -ErrorAction SilentlyContinue }
                $stats.MsiNew++
                Write-Log "  [$n/$($files.Count)] OK  $label" OK
                if ($stats.MsiNew % 10 -eq 0) { Save-Manifest }
            }
            catch {
                $stats.MsiFailed++
                Write-Log "  [$n/$($files.Count)] FAILED $label : $($_.Exception.Message)" ERROR
            }
        }
        Write-Progress -Id 1 -Activity 'Downloading MSI patches' -Completed
        Save-Manifest
    }

    # ================================================================ Windows phase
    if ($osSel.Count) {
        Write-Log 'Searching the Microsoft Update Catalog for Windows updates (month by month)...' STEP
        $osFound = @{}   # UpdateId|Arch -> row
        $seen    = @{}   # Family|Arch|Kind|Tag|KB -> dedupe title variants (e.g. 22H2 and 23H2 entries of one KB)
        $famIds  = @($osSel | Select-Object -ExpandProperty Family -Unique)
        foreach ($famId in $famIds) {
            $fam    = @($Script:OsFamilies | Where-Object { $_.Family -eq $famId })[0]
            $arches = @($osSel | Where-Object { $_.Family -eq $famId } | Select-Object -ExpandProperty Arch)
            $since  = [datetime]::ParseExact($fam.Since + '-01', 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            $from   = if ($OsMode -eq 'All' -and $StartDate -gt $since) { $StartDate } else { $since }
            $months = @(Get-MonthList -From $from -To $OsEndDate)
            $terms  = if ($OsMode -eq 'All') { @($fam.Terms) } else { @($fam.Terms[0]) }   # newest updates are listed under the first term
            Write-Log ("  {0} [{1}] - {2}" -f $fam.Name, ($arches -join ', '), $(if ($OsMode -eq 'All') { "$($months.Count) month(s)" } else { 'newest first, stops when found' }))

            # Server 2012 / 2012 R2: one search lists every servicing stack update
            if ($fam.SsuQuery) {
                try {
                    $rows = @(Search-Catalog -Query $fam.SsuQuery)
                    $kept = Add-OsCatalogRow -Rows $rows -Fam $fam -Arches $arches -Found $osFound -Seen $seen
                    Write-Log ('    {0,-44} {1,3} result(s), {2,3} usable' -f $fam.SsuQuery, $rows.Count, $kept)
                }
                catch { Write-Log "  Search failed for '$($fam.SsuQuery)': $($_.Exception.Message)" ERROR }
            }

            $scanned = 0
            foreach ($mon in $months) {
                $scanned++
                $mTag = $mon.ToString('yyyy-MM')
                $queries = @()
                foreach ($t in $terms) {
                    $queries += "$mTag $($fam.Query) $t"
                    if ($fam.Ssu) { $queries += "$mTag Servicing Stack Update $t" }
                }
                foreach ($query in $queries) {
                    $pct = [int](100 * $scanned / [math]::Max(1, $months.Count))
                    Write-Progress -Id 1 -Activity "Searching catalog: $($fam.Name)" -Status $query -PercentComplete $pct
                    try { $rows = @(Search-Catalog -Query $query) }
                    catch { Write-Log "  Search failed for '$query': $($_.Exception.Message)" ERROR; continue }
                    $kept = Add-OsCatalogRow -Rows $rows -Fam $fam -Arches $arches -Found $osFound -Seen $seen
                    if ($rows.Count) { Write-Log ('    {0,-44} {1,3} result(s), {2,3} usable' -f $query, $rows.Count, $kept) }
                }
                if ($OsMode -eq 'Latest') {
                    if (Test-OsScanComplete -Fam $fam -Arches $arches -Found $osFound -Scanned $scanned) { break }
                    if ($scanned -ge 36) { Write-Log "  Scanned 36 months back without finding everything for $($fam.Name)." WARN; break }
                }
            }

            # ESU families (Windows 10 22H2, Server 2012/R2): also fetch the last public (non-ESU) month
            if ($OsMode -eq 'Latest' -and $fam.PublicEnd) {
                $publicEnd  = [datetime]::ParseExact($fam.PublicEnd, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                $havePublic = @($osFound.Values | Where-Object { $_.Family -eq $famId -and $_.Kind -eq 'LCU' -and $_.SortDate -le $publicEnd })
                if (-not $havePublic) {
                    $query = '{0:yyyy-MM} {1} {2}' -f $publicEnd, $fam.Query, $fam.Terms[0]
                    try {
                        $rows = @(Search-Catalog -Query $query)
                        $kept = Add-OsCatalogRow -Rows $rows -Fam $fam -Arches $arches -Found $osFound -Seen $seen
                        Write-Log ('    {0,-44} {1,3} result(s), {2,3} usable (last public update)' -f $query, $rows.Count, $kept)
                    }
                    catch { Write-Log "  Search failed for '$query': $($_.Exception.Message)" ERROR }
                }
            }

            foreach ($arch in $arches) {
                if (-not @($osFound.Values | Where-Object { $_.Family -eq $famId -and $_.Arch -eq $arch -and $_.Kind -eq 'LCU' })) {
                    Write-Log "  No cumulative update found for $($fam.Name) $arch. The catalog may be busy - re-run later (finished items are kept)." WARN
                }
            }
        }
        Write-Progress -Id 1 -Activity 'Searching catalog' -Completed

        $osList = @($osFound.Values)
        if ($OsMode -eq 'Latest') {
            $keep = @{}
            foreach ($g in ($osList | Group-Object { '{0}|{1}|{2}|{3}' -f $_.Family, $_.Arch, $_.Kind, $_.DotNetTag })) {
                $sorted = @($g.Group | Sort-Object -Property SortDate, Date)
                $keep["$($sorted[-1].UpdateId)|$($sorted[-1].Arch)"] = $sorted[-1]
                $gFam = @($Script:OsFamilies | Where-Object { $_.Family -eq $g.Group[0].Family })[0]
                if ($gFam.PublicEnd -and $g.Group[0].Kind -ne 'SSU') {
                    # also keep the last public (non-ESU) update for machines without an ESU licence
                    $publicEnd = [datetime]::ParseExact($gFam.PublicEnd, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                    $public = @($sorted | Where-Object { $_.SortDate -le $publicEnd })
                    if ($public) { $keep["$($public[-1].UpdateId)|$($public[-1].Arch)"] = $public[-1] }
                }
            }
            $osList = @($keep.Values)
        }
        $osList = @($osList | Sort-Object -Property Family, Arch, Kind, SortDate)
        foreach ($u in $osList) { Write-Log ("  -> {0,-8} {1,-6} {2,-6} KB{3,-8} {4:yyyy-MM}  {5}" -f $u.Family, $u.Arch, $u.Kind, $u.KB, $u.SortDate, $u.Title) }

        $osEstimate = 0; foreach ($u in $osList) { $osEstimate += $u.SizeBytes }
        Write-Log ("{0} Windows update(s) selected, approx. {1} download." -f $osList.Count, (Format-Size $osEstimate)) STEP
        if ($osList.Count -and -not $Select) {
            if (-not (Read-YesNo '  Start downloading the Windows updates?' $true)) { Write-Log 'Windows downloads skipped by user.' WARN; $osList = @() }
        }

        $n = 0; $total = [math]::Max(1, $osList.Count)
        foreach ($u in $osList) {
            $n++
            $kbTag = if ($u.KB) { "KB$($u.KB)" } else { $u.UpdateId.Substring(0, 8) }
            $label = "$($u.Kind) $kbTag $($u.Family) $($u.Arch)"
            Write-Progress -Id 1 -Activity 'Downloading Windows updates' -Status "[$n/$($osList.Count)] $label" -PercentComplete ([int](100 * ($n - 1) / $total))
            if ($Script:DoneOs.ContainsKey($u.UpdateId)) { $stats.OsSkipped++; Write-Log "  [$n/$($osList.Count)] already downloaded: $label"; continue }

            $suffix = if ($u.Kind -eq 'DotNet') { "_$($u.DotNetTag)" } else { '' }
            $relDir = "OS\$($u.Family)\$($u.Arch)\$($u.Kind)$($suffix)_$kbTag"
            $dir    = Join-Path $DownloadRoot $relDir
            try {
                if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
                $links = @(Get-CatalogDownloadLink -UpdateId $u.UpdateId)
                if (-not $links) { throw 'The catalog returned no download link.' }
                if ($links.Count -gt 1) { Write-Log "  $label consists of $($links.Count) files (e.g. checkpoint + update) - all are kept together." }

                $fileEntries = @()
                foreach ($l in $links) {
                    $fileName = Split-Path ([uri]$l).AbsolutePath -Leaf
                    $sha1 = $null
                    $hm = [regex]::Match([IO.Path]::GetFileNameWithoutExtension($fileName), '_([0-9a-fA-F]{40})$')
                    if ($hm.Success) { $sha1 = $hm.Groups[1].Value.ToUpper() }
                    $dest = Join-Path $dir $fileName

                    if ($sha1 -and -not (Test-Path -LiteralPath $dest) -and $Script:Sha1Cache.ContainsKey($sha1) -and (Test-Path -LiteralPath $Script:Sha1Cache[$sha1])) {
                        Write-Log "  Re-using already downloaded $fileName (no second download)"
                        Copy-Item -LiteralPath $Script:Sha1Cache[$sha1] -Destination $dest -Force
                    }
                    Save-LargeFile -Url $l -Path $dest -Sha1 $sha1 -Label "$label - $fileName"

                    $sig = Test-MicrosoftSignature $dest
                    $trust = 'Signature'
                    if (-not $sig.Ok) {
                        if ($sig.Status -eq 'HashMismatch') { throw "$fileName signature HashMismatch - corrupt or tampered." }
                        if (-not $sha1) { throw "$fileName is not Microsoft-signed ($($sig.Status)) and has no catalog hash." }
                        $trust = 'CatalogHash'
                        Write-Log "  $fileName has no valid embedded signature ($($sig.Status)); trusted via catalog SHA1." WARN
                    }
                    $fi = Get-Item -LiteralPath $dest
                    if ($sha1) { $Script:Sha1Cache[$sha1] = $dest }
                    $fileEntries += [pscustomobject]@{
                        FileName = $fileName; RelativePath = (Join-Path $relDir $fileName); Sha1 = $sha1
                        Sha256 = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash; Trust = $trust; SizeBytes = $fi.Length
                    }
                }

                # Primary package = the one named after this KB (others are checkpoint prerequisites)
                $primary = @($fileEntries | Where-Object { $u.KB -and $_.FileName -match "kb$($u.KB)" })
                if (-not $primary) { $primary = @($fileEntries | Sort-Object SizeBytes -Descending) }
                $primary = $primary[0]

                $targetBuild = $null
                $uFam = @($Script:OsFamilies | Where-Object { $_.Family -eq $u.Family })[0]
                if ($u.Kind -eq 'LCU' -and $uFam.Ubr -and $primary.FileName -like '*.msu') {
                    Write-Log "  Reading target OS build from $($primary.FileName) (can take a minute)..."
                    $targetBuild = Get-MsuTargetBuild (Join-Path $DownloadRoot $primary.RelativePath)
                    if ($targetBuild) { Write-Log "  Installs OS build $targetBuild" } else { Write-Log '  Build number not readable from this package format - Script 2 will use KB/date checks.' }
                }

                $sizeSum = 0; foreach ($fe in $fileEntries) { $sizeSum += $fe.SizeBytes }
                $Script:OsEntries[$u.UpdateId] = [pscustomobject]@{
                    UpdateId    = $u.UpdateId
                    KB          = $u.KB
                    Title       = $u.Title
                    Family      = $u.Family
                    Arch        = $u.Arch
                    Kind        = $u.Kind
                    DotNetTag   = $u.DotNetTag
                    Date        = $u.SortDate.ToString('yyyy-MM-dd')
                    TargetBuild = $targetBuild
                    RelativeDir = $relDir
                    PrimaryFile = $primary.FileName
                    Files       = @($fileEntries)
                    SizeBytes   = $sizeSum
                }
                $Script:DoneOs[$u.UpdateId] = $true
                $stats.OsNew++
                Write-Log "  [$n/$($osList.Count)] OK  $label ($(Format-Size $sizeSum))" OK
                Save-Manifest
            }
            catch {
                $stats.OsFailed++
                Write-Log "  [$n/$($osList.Count)] FAILED $label : $($_.Exception.Message)" ERROR
            }
        }
        Write-Progress -Id 1 -Activity 'Downloading Windows updates' -Completed
    }

    # ================================================================ SQL Server phase
    if ($sqlSel.Count) {
        Write-Log 'Searching the Microsoft Update Catalog for SQL Server updates...' STEP
        $sqlFound = @{}   # UpdateId -> catalog row (+ Version / Kind / SpLevel / Branch)
        foreach ($verId in @($sqlSel | Select-Object -ExpandProperty Family -Unique)) {
            $sv = @($Script:SqlVersions | Where-Object { $_.Version -eq $verId })[0]
            $queries = @("$($sv.Search) Security Update", "$($sv.Search) Service Pack")
            if ($SqlIncludeCU) { $queries += "$($sv.Search) Cumulative Update" }
            foreach ($query in $queries) {
                Write-Progress -Id 1 -Activity 'Searching catalog: SQL Server' -Status $query
                try { $rows = @(Search-Catalog -Query $query) }
                catch { Write-Log "  Search failed for '$query': $($_.Exception.Message)" ERROR; continue }
                $kept = 0
                foreach ($r in $rows) {
                    if ($sqlFound.ContainsKey($r.UpdateId)) { continue }
                    if ($r.Title -notmatch $sv.Pattern) { continue }
                    if ($r.Title -match $Script:SqlExcludeTitle) { continue }
                    $info = Get-SqlUpdateInfo $r
                    if (-not $info) { continue }
                    if ($info.Kind -eq 'CU' -and -not $SqlIncludeCU) { continue }
                    $r | Add-Member -NotePropertyName Version -NotePropertyValue $sv.Version -Force
                    $r | Add-Member -NotePropertyName Kind    -NotePropertyValue $info.Kind -Force
                    $r | Add-Member -NotePropertyName SpLevel -NotePropertyValue $info.SpLevel -Force
                    $r | Add-Member -NotePropertyName Branch  -NotePropertyValue $info.Branch -Force
                    $sqlFound[$r.UpdateId] = $r
                    $kept++
                }
                Write-Log ('    {0,-44} {1,3} result(s), {2,3} usable' -f $query, $rows.Count, $kept)
            }
        }
        Write-Progress -Id 1 -Activity 'Searching catalog: SQL Server' -Completed

        $sqlList = @()
        foreach ($g in @($sqlFound.Values | Group-Object Version)) {
            $all = @($g.Group)
            if ($SqlMode -eq 'All') { $sqlList += $all; continue }
            $maxSp = [int](($all | Measure-Object -Property SpLevel -Maximum).Maximum)
            $sps = @($all | Where-Object { $_.Kind -eq 'SP' -and $_.SpLevel -eq $maxSp } | Sort-Object Date)
            if ($sps) { $sqlList += $sps[-1] }
            else { Write-Log "  SQL Server $($g.Name): no Service Pack $maxSp package in the catalog - instances must already be on SP$maxSp." WARN }
            foreach ($k in @('SEC', 'CU')) {
                $newest = @{}
                foreach ($bg in @($all | Where-Object { $_.Kind -eq $k -and $_.SpLevel -eq $maxSp } | Group-Object Branch)) {
                    $sorted = @($bg.Group | Sort-Object -Property Date, @{ Expression = { [int64]('0' + $_.KB) } })
                    $newest[$bg.Name] = $sorted[-1]
                }
                # An unlabelled ("Any") security update is only kept if it is newer than the GDR/CU ones
                if ($newest.ContainsKey('Any')) {
                    foreach ($b in @('GDR', 'CU')) {
                        if ($newest.ContainsKey($b) -and $newest[$b].Date -ge $newest['Any'].Date) { $newest.Remove('Any'); break }
                    }
                }
                $sqlList += @($newest.Values)
            }
        }
        $sqlList = @($sqlList | Sort-Object -Property Version, SpLevel, Kind, Date)
        foreach ($u in $sqlList) { Write-Log ("  -> SQL {0,-6} SP{1} {2,-3} {3,-3} KB{4,-8} {5:yyyy-MM-dd}  {6}" -f $u.Version, $u.SpLevel, $u.Kind, $u.Branch, $u.KB, $u.Date, $u.Title) }
        foreach ($verId in @($sqlSel | Select-Object -ExpandProperty Family -Unique)) {
            if (-not @($sqlList | Where-Object { $_.Version -eq $verId })) { Write-Log "  Nothing found for SQL Server $verId. The catalog may be busy - re-run later." WARN }
        }

        $sqlArches = @{}
        foreach ($s in $sqlSel) { if (-not $sqlArches.ContainsKey($s.Family)) { $sqlArches[$s.Family] = @() }; $sqlArches[$s.Family] += $s.Arch }
        $langCodes = @($Languages | ForEach-Object { $Script:SqlLangCodes[$_] } | Where-Object { $_ })
        if (-not $langCodes) { $langCodes = @('ENU') }

        $sqlWork = @()
        foreach ($u in $sqlList) { foreach ($arch in @($sqlArches[$u.Version])) { $sqlWork += [pscustomobject]@{ Update = $u; Arch = $arch } } }
        $sqlEstimate = 0; foreach ($u in $sqlList) { $sqlEstimate += $u.SizeBytes }
        Write-Log ("{0} SQL Server package(s) selected, approx. {1} download (catalog size covers all architectures/languages)." -f $sqlWork.Count, (Format-Size $sqlEstimate)) STEP
        if ($sqlWork.Count -and -not $Select) {
            if (-not (Read-YesNo '  Start downloading the SQL Server updates?' $true)) { Write-Log 'SQL downloads skipped by user.' WARN; $sqlWork = @() }
        }

        $linkCache = @{}
        $n = 0; $total = [math]::Max(1, $sqlWork.Count)
        foreach ($w in $sqlWork) {
            $n++
            $u = $w.Update; $arch = $w.Arch
            $sv = @($Script:SqlVersions | Where-Object { $_.Version -eq $u.Version })[0]
            $kbTag  = if ($u.KB) { "KB$($u.KB)" } else { $u.UpdateId.Substring(0, 8) }
            $branch = if ($u.Branch) { "_$($u.Branch)" } else { '' }
            $label  = "SQL $($u.Version) $arch SP$($u.SpLevel) $($u.Kind)$($branch -replace '_', ' ') $kbTag"
            $key    = "$($u.UpdateId)|$arch"
            Write-Progress -Id 1 -Activity 'Downloading SQL Server updates' -Status "[$n/$($sqlWork.Count)] $label" -PercentComplete ([int](100 * ($n - 1) / $total))
            if ($Script:DoneSql.ContainsKey($key)) { $stats.SqlSkipped++; Write-Log "  [$n/$($sqlWork.Count)] already downloaded: $label"; continue }

            $relDir = "SQL\SQL$($u.Version)\$arch\SP$($u.SpLevel)_$($u.Kind)$($branch)_$kbTag"
            $dir    = Join-Path $DownloadRoot $relDir
            try {
                if (-not $linkCache.ContainsKey($u.UpdateId)) { $linkCache[$u.UpdateId] = @(Get-CatalogDownloadLink -UpdateId $u.UpdateId) }
                $links = @($linkCache[$u.UpdateId])
                if (-not $links) { throw 'The catalog returned no download link.' }

                $cands = @()
                foreach ($l in $links) {
                    $fileName = Split-Path ([uri]$l).AbsolutePath -Leaf
                    $fi = Get-SqlFileInfo $fileName
                    if ($fi.Arch -and $fi.Arch -ne $arch) { continue }
                    $cands += [pscustomobject]@{ Url = $l; FileName = $fileName; Lang = $fi.Lang }
                }
                if (-not $cands) { Write-Log "  [$n/$($sqlWork.Count)] $label - no $arch package in this update (skipped)." WARN; continue }
                $pick = @($cands | Where-Object { -not $_.Lang -or $langCodes -contains $_.Lang })
                if (-not $pick) {
                    $pick = @($cands | Where-Object { $_.Lang -eq 'ENU' })
                    if ($pick) { Write-Log "  $label is language-specific and has no package for $($langCodes -join ','); using English (ENU)." WARN }
                }
                if (-not $pick) { $pick = $cands }

                if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
                $fileEntries = @()
                foreach ($c in $pick) {
                    $sha1 = $null
                    $hm = [regex]::Match([IO.Path]::GetFileNameWithoutExtension($c.FileName), '_([0-9a-fA-F]{40})$')
                    if ($hm.Success) { $sha1 = $hm.Groups[1].Value.ToUpper() }
                    $dest = Join-Path $dir $c.FileName
                    if ($sha1 -and -not (Test-Path -LiteralPath $dest) -and $Script:Sha1Cache.ContainsKey($sha1) -and (Test-Path -LiteralPath $Script:Sha1Cache[$sha1])) {
                        Write-Log "  Re-using already downloaded $($c.FileName) (no second download)"
                        Copy-Item -LiteralPath $Script:Sha1Cache[$sha1] -Destination $dest -Force
                    }
                    Save-LargeFile -Url $c.Url -Path $dest -Sha1 $sha1 -Label "$label - $($c.FileName)"

                    $sig = Test-MicrosoftSignature $dest
                    $trust = 'Signature'
                    if (-not $sig.Ok) {
                        if ($sig.Status -eq 'HashMismatch') { throw "$($c.FileName) signature HashMismatch - corrupt or tampered." }
                        if (-not $sha1) { throw "$($c.FileName) is not Microsoft-signed ($($sig.Status)) and has no catalog hash." }
                        $trust = 'CatalogHash'
                        Write-Log "  $($c.FileName) has no valid embedded signature ($($sig.Status)); trusted via catalog SHA1." WARN
                    }
                    if ($sha1) { $Script:Sha1Cache[$sha1] = $dest }
                    $tv = Get-SqlPackageVersion -Path $dest -MajorMinor $sv.MajorMinor
                    $fileEntries += [pscustomobject]@{
                        FileName = $c.FileName; RelativePath = (Join-Path $relDir $c.FileName); Lang = $c.Lang; Sha1 = $sha1
                        Sha256 = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash; Trust = $trust
                        SizeBytes = (Get-Item -LiteralPath $dest).Length; TargetVersion = $tv
                    }
                }

                $primary = @($fileEntries | Where-Object { $_.Lang -eq 'ENU' -or -not $_.Lang })
                if (-not $primary) { $primary = $fileEntries }
                $targetVersion = @($fileEntries | Where-Object { $_.TargetVersion } | Select-Object -ExpandProperty TargetVersion -First 1)
                $tvText = if ($targetVersion) { [string]$targetVersion[0] } else { $null }
                if ($tvText) { Write-Log "  Installs SQL Server build $tvText" }
                else { Write-Log '  Build number not readable from this package - Script 2 will use KB checks for it.' }

                $sizeSum = 0; foreach ($fe in $fileEntries) { $sizeSum += $fe.SizeBytes }
                $Script:SqlEntries[$key] = [pscustomobject]@{
                    UpdateId      = $u.UpdateId
                    KB            = $u.KB
                    Title         = $u.Title
                    Version       = $u.Version
                    Arch          = $arch
                    Kind          = $u.Kind
                    SpLevel       = $u.SpLevel
                    Branch        = $u.Branch
                    Date          = $u.Date.ToString('yyyy-MM-dd')
                    TargetVersion = $tvText
                    RelativeDir   = $relDir
                    PrimaryFile   = $primary[0].FileName
                    Files         = @($fileEntries)
                    SizeBytes     = $sizeSum
                }
                $Script:DoneSql[$key] = $true
                $stats.SqlNew++
                Write-Log "  [$n/$($sqlWork.Count)] OK  $label ($(Format-Size $sizeSum))" OK
                Save-Manifest
            }
            catch {
                $stats.SqlFailed++
                Write-Log "  [$n/$($sqlWork.Count)] FAILED $label : $($_.Exception.Message)" ERROR
            }
        }
        Write-Progress -Id 1 -Activity 'Downloading SQL Server updates' -Completed
    }

    # ================================================================ PostgreSQL phase
    if ($pgSel.Count) {
        Write-Log 'Looking up the latest PostgreSQL patch releases...' STEP
        $pgInfo = Get-PgReleaseInfo
        $n = 0
        foreach ($item in $pgSel) {
            $n++
            $mj    = $item.Family
            $info  = $pgInfo[$mj]
            $ver   = "$mj.$($info.Minor)"
            $label = "PostgreSQL $ver (64-bit)"
            Write-Progress -Id 1 -Activity 'Downloading PostgreSQL installers' -Status "[$n/$($pgSel.Count)] $label" -PercentComplete ([int](100 * ($n - 1) / [math]::Max(1, $pgSel.Count)))
            if (-not $info.Supported) { Write-Log "  PostgreSQL $mj is end of life ($($info.Eol)) - $ver is its final patch release." WARN }

            $have = @($Script:PgEntries.Values | Where-Object { [string]$_.Major -eq $mj -and [string]$_.Version -eq $ver })
            if ($have -and (Test-Path -LiteralPath (Join-Path $DownloadRoot $have[0].RelativePath))) {
                $stats.PgSkipped++; Write-Log "  [$n/$($pgSel.Count)] already downloaded: $label"; continue
            }
            $relDir = "PG\PG$mj\x64"
            $dir    = Join-Path $DownloadRoot $relDir
            try {
                Write-Log "  $label (latest release from $($info.Source))"
                $target = Find-PgInstaller -Version $ver
                if (-not $target) { throw "No EDB 64-bit Windows installer found for $ver (EDB may not have published it yet, or no longer hosts it) - re-run later." }
                if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
                $fileName = $target.FileName
                $dest = Join-Path $dir $fileName
                try { Save-LargeFile -Url $target.Url -Path $dest -Sha1 $null -Label "$label - $fileName" }
                catch { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue; throw }
                $got = (Get-Item -LiteralPath $dest).Length
                if ($target.Size -gt 0 -and $got -ne $target.Size) {
                    Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
                    throw "Incomplete download ($got of $($target.Size) bytes) - file deleted, re-run."
                }

                $sig = Test-MicrosoftSignature -Path $dest -Signer 'EnterpriseDB'
                if (-not $sig.Ok) {
                    Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
                    throw "Signature check failed ($($sig.Status), signer '$($sig.Subject)') - file deleted."
                }
                $fi = Get-Item -LiteralPath $dest
                $Script:PgEntries["$mj|$ver"] = [pscustomobject]@{
                    Major        = $mj
                    Version      = $ver
                    Arch         = 'x64'
                    FileName     = $fileName
                    RelativePath = (Join-Path $relDir $fileName)
                    Sha256       = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
                    Signer       = [string]$sig.Subject
                    SizeBytes    = $fi.Length
                    EolDate      = $info.Eol
                    Supported    = $info.Supported
                    ReleaseNotes = "https://www.postgresql.org/docs/release/$ver/"
                    Downloaded   = (Get-Date).ToString('yyyy-MM-dd')
                }
                $stats.PgNew++
                Write-Log "  [$n/$($pgSel.Count)] OK  $label - $fileName ($(Format-Size $fi.Length), signed by EnterpriseDB)" OK
                Save-Manifest
            }
            catch {
                $stats.PgFailed++
                Write-Log "  [$n/$($pgSel.Count)] FAILED $label : $($_.Exception.Message)" ERROR
            }
        }
        Write-Progress -Id 1 -Activity 'Downloading PostgreSQL installers' -Completed
    }

    # ================================================================ C2R phase
    if ($c2rSel.Count) {
        Write-Log 'Preparing Click-to-Run downloads (Office Deployment Tool)...' STEP
        $c2rRoot = Join-Path $DownloadRoot 'C2R'
        New-Item -ItemType Directory -Path $c2rRoot -Force | Out-Null
        $setup = Join-Path $c2rRoot 'setup.exe'

        $needOdt = $true
        if (Test-Path -LiteralPath $setup) { if ((Test-MicrosoftSignature $setup).Ok) { $needOdt = $false } }
        if ($needOdt) {
            $odtOk = $false
            try {
                Write-Log "Downloading Office Deployment Tool from $Script:OdtUrl"
                Save-VerifiedFile -Url $Script:OdtUrl -Path $setup -Sha1 $null
                $odtOk = (Test-MicrosoftSignature $setup).Ok
            }
            catch { Write-Log "  Direct ODT link failed: $($_.Exception.Message)" WARN }
            if (-not $odtOk) {
                # Fallback: the self-extracting package from the Microsoft Download Center
                Write-Log "Getting the Office Deployment Tool package from $Script:OdtPage"
                $page = Invoke-WithRetry -Activity 'Read ODT download page' -Attempts 2 -ScriptBlock { Invoke-Web -Uri $Script:OdtPage }
                $m = [regex]::Match([string]$page.Content, 'https://download\.microsoft\.com/download/[^"''\s<>]+?officedeploymenttool[^"''\s<>]*?\.exe', 'IgnoreCase')
                if (-not $m.Success) { throw "No officedeploymenttool*.exe link found on $Script:OdtPage" }
                $pkg = Join-Path $c2rRoot (Split-Path ([uri]$m.Value).AbsolutePath -Leaf)
                Save-VerifiedFile -Url $m.Value -Path $pkg -Sha1 $null
                if (-not (Test-MicrosoftSignature $pkg).Ok) { throw "ODT package $pkg is not validly signed by Microsoft." }
                $ex = Join-Path $c2rRoot 'odt_extract'
                if (Test-Path -LiteralPath $ex) { Remove-Item -LiteralPath $ex -Recurse -Force }
                $pr = Start-Process -FilePath $pkg -ArgumentList "/extract:`"$ex`" /quiet" -Wait -PassThru -WindowStyle Hidden
                if ($pr.ExitCode -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $ex 'setup.exe'))) { throw "Extracting $pkg failed (exit $($pr.ExitCode))." }
                Copy-Item -LiteralPath (Join-Path $ex 'setup.exe') -Destination $setup -Force
                Remove-Item -LiteralPath $ex -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        $sig = Test-MicrosoftSignature $setup
        if (-not $sig.Ok) { throw "ODT setup.exe signature is not valid ($($sig.Status)). Aborting C2R downloads." }
        Write-Log "ODT ready: $setup (signed by $($sig.Subject))" OK

        $pinned = @{}
        $odtLogDir = Join-Path $LogDir 'ODT'
        New-Item -ItemType Directory -Path $odtLogDir -Force | Out-Null

        foreach ($item in $c2rSel) {
            if (-not $pinned.ContainsKey($item.Channel)) {
                $v = ''
                if (-not $Select) {
                    Write-Host ''
                    Write-Host "  $($item.Name): C2R builds are cumulative - the latest build contains every fix from 2020-2024 and later."
                    do { $v = (Read-Host '  Press Enter for the LATEST build, or type a specific build (e.g. 16.0.10417.20007)').Trim() }
                    until ($v -eq '' -or $v -match '^\d+\.\d+\.\d+\.\d+$')
                }
                $pinned[$item.Channel] = $v
            }
            $version  = $pinned[$item.Channel]
            $bits     = if ($item.Arch -eq 'x64') { '64' } else { '32' }
            $relPath  = "C2R\$($item.Channel)\$($item.Arch)"
            $target   = Join-Path $DownloadRoot $relPath
            New-Item -ItemType Directory -Path $target -Force | Out-Null

            $verAttr  = if ($version) { " Version=`"$version`"" } else { '' }
            $langXml  = ($Languages | ForEach-Object { "      <Language ID=`"$_`" />" }) -join "`r`n"
            $xml = @"
<Configuration>
  <Add SourcePath="$target" OfficeClientEdition="$bits" Channel="$($item.Channel)"$verAttr>
    <Product ID="$($item.ProductId)">
$langXml
    </Product>
  </Add>
  <Logging Level="Standard" Path="$odtLogDir" />
</Configuration>
"@
            $xmlPath = Join-Path $c2rRoot ("download_{0}_{1}.xml" -f $item.Channel, $item.Arch)
            Set-Content -LiteralPath $xmlPath -Value $xml -Encoding UTF8

            Write-Log ("Downloading {0} {1}-bit build {2} (several GB, please wait)..." -f $item.Channel, $bits, $(if ($version) { $version } else { '(latest)' })) STEP
            try {
                $proc = Start-Process -FilePath $setup -ArgumentList "/download `"$xmlPath`"" -WorkingDirectory $c2rRoot -PassThru -WindowStyle Hidden
                $null = $proc.Handle
                $started = Get-Date
                while (-not $proc.HasExited) {
                    $sum = (Get-ChildItem -LiteralPath $target -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
                    Write-Progress -Id 2 -Activity "ODT download: $($item.Channel) $bits-bit" -Status ('{0} downloaded - elapsed {1:hh\:mm\:ss}' -f (Format-Size ([double]$sum)), ((Get-Date) - $started))
                    Start-Sleep -Seconds 5
                }
                $proc.WaitForExit()
                Write-Progress -Id 2 -Activity "ODT download: $($item.Channel) $bits-bit" -Completed

                $dataDir = Join-Path $target 'Office\Data'
                $verDir = $null
                if (Test-Path -LiteralPath $dataDir) {
                    $verDir = Get-ChildItem -LiteralPath $dataDir -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
                        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
                }
                if ($proc.ExitCode -ne 0 -or -not $verDir) {
                    throw "ODT exit code $($proc.ExitCode); no build folder found. See ODT logs in $odtLogDir"
                }
                $Script:C2REntries["$($item.Channel)|$($item.Arch)"] = [pscustomobject]@{
                    Channel = $item.Channel; Arch = $item.Arch; Version = $verDir.Name; ProductId = $item.ProductId
                    Languages = @($Languages); RelativePath = $relPath; Downloaded = (Get-Date).ToString('yyyy-MM-dd')
                }
                $stats.C2ROk++
                Write-Log ("  OK  {0} {1}-bit build {2}" -f $item.Channel, $bits, $verDir.Name) OK
                Save-Manifest
            }
            catch {
                $stats.C2RFailed++
                Write-Log "  FAILED $($item.Channel) $bits-bit : $($_.Exception.Message)" ERROR
            }
        }
    }

    # ================================================================ summary
    $totalSize = (Get-ChildItem -LiteralPath $DownloadRoot -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    Write-Host ''
    Write-Log '===================== SUMMARY =====================' STEP
    if ($msiSel.Count) { Write-Log ("MSI patches : {0} downloaded, {1} already present, {2} failed" -f $stats.MsiNew, $stats.MsiSkipped, $stats.MsiFailed) }
    if ($c2rSel.Count) { Write-Log ("C2R builds  : {0} downloaded, {1} failed" -f $stats.C2ROk, $stats.C2RFailed) }
    if ($osSel.Count)  { Write-Log ("Windows     : {0} downloaded, {1} already present, {2} failed" -f $stats.OsNew, $stats.OsSkipped, $stats.OsFailed) }
    if ($sqlSel.Count) { Write-Log ("SQL Server  : {0} downloaded, {1} already present, {2} failed" -f $stats.SqlNew, $stats.SqlSkipped, $stats.SqlFailed) }
    if ($pgSel.Count)  { Write-Log ("PostgreSQL  : {0} downloaded, {1} already present, {2} failed" -f $stats.PgNew, $stats.PgSkipped, $stats.PgFailed) }
    Write-Log ("Folder size : {0}  ({1})" -f (Format-Size ([double]$totalSize)), $DownloadRoot)
    Write-Log "Manifest    : $(Join-Path $DownloadRoot 'manifest.json')"
    Write-Host ''
    Write-Host '  NEXT: copy the WHOLE folder (including manifest.json) to your share or the target PC,' -ForegroundColor Green
    Write-Host '        e.g. robocopy C:\OfficePatches \\fileserver\Patches\OfficePatches /E /Z' -ForegroundColor Green
    Write-Host '        then run 2-Install-OfficePatches.ps1 on the target machine as Administrator.' -ForegroundColor Green
    Write-Host ''
    if ($stats.MsiFailed -or $stats.C2RFailed -or $stats.OsFailed -or $stats.SqlFailed -or $stats.PgFailed) {
        $exitCode = 1
        Write-Log 'Some items failed - simply re-run the script; finished items are skipped.' WARN
    }
}
catch {
    $exitCode = 1
    Write-Log "FATAL: $($_.Exception.Message)" ERROR
    if ($_.ScriptStackTrace) { Write-Log $_.ScriptStackTrace ERROR }
}
finally {
    Write-Progress -Id 1 -Activity 'Done' -Completed
    Write-Progress -Id 2 -Activity 'Done' -Completed
}
exit $exitCode
#endregion
