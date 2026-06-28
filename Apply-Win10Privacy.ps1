#Requires -Version 5.1
<#
.SYNOPSIS
    Applies Windows 10 Pro (22H2) privacy and debloat settings from a fresh install checklist.

.DESCRIPTION
    Configures registry, services, scheduled tasks, startup apps, optional app removal,
    OneDrive, and Microsoft Edge policies. Run as Administrator.

.PARAMETER ConfigPath
    Path to config.json. Defaults to config.json beside this script.

.PARAMETER WhatIf
    Log actions without applying changes.

.PARAMETER SkipRebootPrompt
    Do not ask to reboot at the end.

.EXAMPLE
    .\Apply-Win10Privacy.ps1
    .\Apply-Win10Privacy.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ConfigPath,
    [switch]$SkipRebootPrompt
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    Write-Error 'Run this script as Administrator.'
    exit 1
}

$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ConfigPath) {
    $ConfigPath = Join-Path $ScriptRoot 'config.json'
}

$LogDir = Join-Path $ScriptRoot 'logs'
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}
$LogFile = Join-Path $LogDir ("apply-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK', 'SKIP')]
        [string]$Level = 'INFO'
    )
    $line = "[{0:yyyy-MM-dd HH:mm:ss}] [{1}] {2}" -f (Get-Date), $Level, $Message
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    switch ($Level) {
        'ERROR' { Write-Host $line -ForegroundColor Red }
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        'OK'    { Write-Host $line -ForegroundColor Green }
        'SKIP'  { Write-Host $line -ForegroundColor DarkGray }
        default { Write-Host $line }
    }
}

function Get-Config {
    if (-not (Test-Path $ConfigPath)) {
        Write-Log "Config not found at $ConfigPath - using built-in defaults." 'WARN'
        return @{
            options = @{
                uninstallOneDrive         = $true
                unlinkOneDrive            = $true
                safeSearchStrict          = $true
                disableGameMode           = $true
                attemptLocalAccountPrompt = $false
                clearActivityHistory      = $true
                clearSearchHistory        = $true
                deleteDiagnosticData      = $true
                configureEdge             = $true
            }
            startupAppsToDisable = @('OneDrive', 'Teams', 'Skype', 'Xbox', 'Cortana', 'Phone Link', 'Your Phone')
            appsToUninstall      = @()
            servicesToDisable    = @('DiagTrack', 'dmwappushservice', 'lfsvc', 'MapsBroker', 'RemoteRegistry', 'WerSvc', 'Fax', 'RetailDemo')
            scheduledTaskPaths   = @()
        }
    }
    return Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
}

function Set-RegValue {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [ValidateSet('String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord')]
        [string]$Type = 'DWord'
    )

    $action = "Set registry $Path\$Name = $Value ($Type)"
    if ($PSCmdlet.ShouldProcess($action, 'Set-RegValue')) {
        try {
            if (-not (Test-Path $Path)) {
                New-Item -Path $Path -Force | Out-Null
            }
            Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force
            Write-Log $action 'OK'
        }
        catch {
            Write-Log "$action - FAILED: $($_.Exception.Message)" 'ERROR'
        }
    }
}

function Disable-CapabilityAccess {
    param([string[]]$Capabilities)

    foreach ($cap in $Capabilities) {
        $paths = @(
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap"
        )
        foreach ($p in $paths) {
            Set-RegValue -Path $p -Name 'Value' -Value 'Deny' -Type 'String'
        }
    }
}

function Disable-StartupEntriesMatching {
    param([string[]]$Patterns)

    $runPaths = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )

    foreach ($runPath in $runPaths) {
        if (-not (Test-Path $runPath)) { continue }
        $props = Get-ItemProperty -Path $runPath -ErrorAction SilentlyContinue
        if (-not $props) { continue }

        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
            foreach ($pattern in $Patterns) {
                if ($prop.Name -match [regex]::Escape($pattern) -or "$($prop.Value)" -match [regex]::Escape($pattern)) {
                    $action = "Remove startup entry $($prop.Name) from $runPath"
                    if ($PSCmdlet.ShouldProcess($action, 'Disable-Startup')) {
                        try {
                            Remove-ItemProperty -Path $runPath -Name $prop.Name -Force -ErrorAction Stop
                            Write-Log $action 'OK'
                        }
                        catch {
                            Write-Log "$action - FAILED: $($_.Exception.Message)" 'ERROR'
                        }
                    }
                }
            }
        }
    }

    # StartupApproved (Task Manager Startup tab)
    $approvedPaths = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32'
    )
    foreach ($ap in $approvedPaths) {
        if (-not (Test-Path $ap)) { continue }
        $bytes = Get-ItemProperty -Path $ap -ErrorAction SilentlyContinue
        foreach ($prop in $bytes.PSObject.Properties) {
            if ($prop.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
            foreach ($pattern in $Patterns) {
                if ($prop.Name -match [regex]::Escape($pattern)) {
                    $action = "Disable StartupApproved entry $($prop.Name) in $ap"
                    if ($PSCmdlet.ShouldProcess($action, 'Disable-StartupApproved')) {
                        try {
                            # 03 00 00 00 00 00 00 00 00 00 00 00 = disabled
                            Set-ItemProperty -Path $ap -Name $prop.Name -Value ([byte[]](0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00)) -Type Binary -Force
                            Write-Log $action 'OK'
                        }
                        catch {
                            Write-Log "$action - FAILED: $($_.Exception.Message)" 'ERROR'
                        }
                    }
                }
            }
        }
    }
}

function Stop-DisableService {
    param([string]$Name)

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Log "Service not found: $Name" 'SKIP'
        return
    }
    $action = "Disable service $Name"
    if ($PSCmdlet.ShouldProcess($action, 'Stop-DisableService')) {
        try {
            if ($svc.Status -ne 'Stopped') {
                Stop-Service -Name $Name -Force -ErrorAction Stop
            }
            Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
            Write-Log $action 'OK'
        }
        catch {
            Write-Log "$action - FAILED: $($_.Exception.Message)" 'ERROR'
        }
    }
}

function Disable-ScheduledTaskSafe {
    param([string]$FullTaskPath)

    # Accept "\Folder\SubFolder\TaskName" and split into TaskPath + TaskName
    $normalized = $FullTaskPath.TrimEnd('\')
    if ($normalized -notmatch '^\\') { $normalized = '\' + $normalized }

    $lastSlash = $normalized.LastIndexOf('\')
    if ($lastSlash -le 0) {
        Write-Log "Invalid scheduled task path: $FullTaskPath" 'WARN'
        return
    }

    $taskPath = $normalized.Substring(0, $lastSlash + 1)
    $taskName = $normalized.Substring($lastSlash + 1)

    $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction SilentlyContinue
    if (-not $task) {
        Write-Log "Scheduled task not found: $FullTaskPath" 'SKIP'
        return
    }

    $action = "Disable scheduled task $taskPath$taskName"
    if ($PSCmdlet.ShouldProcess($action, 'Disable-ScheduledTask')) {
        try {
            Disable-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop | Out-Null
            Write-Log $action 'OK'
        }
        catch {
            Write-Log "$action - FAILED: $($_.Exception.Message)" 'ERROR'
        }
    }
}

function Remove-AppxSafe {
    param([string]$PackageNamePattern)

    $packages = Get-AppxPackage -AllUsers -Name "*$PackageNamePattern*" -ErrorAction SilentlyContinue
    if (-not $packages) {
        $packages = Get-AppxPackage -Name "*$PackageNamePattern*" -ErrorAction SilentlyContinue
    }
    if (-not $packages) {
        Write-Log "Appx not installed: $PackageNamePattern" 'SKIP'
        return
    }

    foreach ($pkg in $packages) {
        $action = "Remove Appx $($pkg.Name) ($($pkg.PackageFullName))"
        if ($PSCmdlet.ShouldProcess($action, 'Remove-Appx')) {
            try {
                Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop
                Write-Log $action 'OK'
            }
            catch {
                Write-Log "$action - FAILED: $($_.Exception.Message)" 'WARN'
            }
        }
    }

    $prov = Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -like "*$PackageNamePattern*" }
    foreach ($p in $prov) {
        $action = "Remove provisioned Appx $($p.DisplayName)"
        if ($PSCmdlet.ShouldProcess($action, 'Remove-AppxProvisioned')) {
            try {
                Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -ErrorAction Stop | Out-Null
                Write-Log $action 'OK'
            }
            catch {
                Write-Log "$action - FAILED: $($_.Exception.Message)" 'WARN'
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Setting modules (match Settings UI checklist)
# ---------------------------------------------------------------------------

function Set-PrivacyGeneral {
    Write-Log '=== Privacy -> General ===' 'INFO'
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name 'Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-338387Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-338388Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'Start_TrackProgs' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-338393Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-353694Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-353696Enabled' -Value 0
}

function Set-PrivacySpeech {
    Write-Log '=== Privacy -> Speech ===' 'INFO'
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' -Name 'HasAccepted' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization' -Name 'AllowInputPersonalization' -Value 0
}

function Set-PrivacyInkingTyping {
    Write-Log "=== Privacy -> Inking and typing personalization ===" 'INFO'
    Set-RegValue -Path 'HKCU:\Software\Microsoft\InputPersonalization' -Name 'RestrictImplicitInkCollection' -Value 1
    Set-RegValue -Path 'HKCU:\Software\Microsoft\InputPersonalization' -Name 'RestrictImplicitTextCollection' -Value 1
    Set-RegValue -Path 'HKCU:\Software\Microsoft\InputPersonalization' -Name 'TrainedDataStoreCollection' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\InputPersonalization\TrainedDataStore' -Name 'HarvestContacts' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Personalization\Settings' -Name 'AcceptedPrivacyPolicy' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Input\TIPC' -Name 'Enabled' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization' -Name 'AllowInputPersonalization' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization' -Name 'RestrictImplicitInkCollection' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization' -Name 'RestrictImplicitTextCollection' -Value 1
}

function Set-PrivacyDiagnostics {
    param([bool]$DeleteDiagnosticData)

    Write-Log "=== Privacy -> Diagnostics and feedback ===" 'INFO'
    # Basic telemetry on Pro (0 = Security/Enterprise only; 1 = Basic)
    Set-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' -Name 'AllowTelemetry' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'DisableEnterpriseAuthProxy' -Value 1
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Input\TIPC' -Name 'Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' -Name 'TailoredExperiencesWithDiagnosticDataEnabled' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'DoNotShowFeedbackNotifications' -Value 1
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Siuf\Rules' -Name 'NumberOfResultsToUpload' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Siuf\Rules' -Name 'PeriodInDays' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -Value 1
    # Hide "View diagnostic data" toggle behavior via policy
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'DisableOneSettingsDownloads' -Value 1

    if ($DeleteDiagnosticData -and $PSCmdlet.ShouldProcess('Clear diagnostic data', 'Set-PrivacyDiagnostics')) {
        try {
            # Windows 10 1809+ storage sense / diagnostic delete
            $diagPaths = @(
                "$env:ProgramData\Microsoft\Diagnosis",
                "$env:LOCALAPPDATA\Diagnostics",
                "$env:LOCALAPPDATA\Temp\Diagnostics"
            )
            foreach ($dp in $diagPaths) {
                if (Test-Path $dp) {
                    Remove-Item -Path $dp -Recurse -Force -ErrorAction SilentlyContinue
                    Write-Log "Cleared diagnostic folder: $dp" 'OK'
                }
            }
        }
        catch {
            Write-Log "Delete diagnostic data - partial: $($_.Exception.Message)" 'WARN'
        }
    }
}

function Set-PrivacyActivityHistory {
    param([bool]$ClearHistory)

    Write-Log '=== Privacy -> Activity history ===' 'INFO'
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'PublishUserActivities' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'UploadUserActivities' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' -Name 'PublishUserActivities' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' -Name 'UploadUserActivities' -Value 0

    if ($ClearHistory -and $PSCmdlet.ShouldProcess('Clear activity history', 'Set-PrivacyActivityHistory')) {
        try {
            $dbPath = "$env:LOCALAPPDATA\ConnectedDevicesPlatform"
            if (Test-Path $dbPath) {
                Get-ChildItem $dbPath -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    $db = Join-Path $_.FullName 'ActivitiesCache.db'
                    if (Test-Path $db) {
                        Remove-Item $db -Force -ErrorAction SilentlyContinue
                        Write-Log "Removed activity DB: $db" 'OK'
                    }
                }
            }
            # Settings UI clear command (Win10 1803+)
            if (Get-Command Clear-ActivityHistory -ErrorAction SilentlyContinue) {
                Clear-ActivityHistory -ErrorAction SilentlyContinue
                Write-Log 'Ran Clear-ActivityHistory' 'OK'
            }
        }
        catch {
            Write-Log "Clear activity history - $($_.Exception.Message)" 'WARN'
        }
    }
}

function Set-PrivacyLocation {
    Write-Log '=== Privacy -> Location ===' 'INFO'
    Set-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -Name 'Value' -Value 'Deny' -Type 'String'
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -Name 'Value' -Value 'Deny' -Type 'String'
    Set-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc' -Name 'Start' -Value 4
}

function Set-PrivacyDeviceAccess {
    Write-Log '=== Privacy -> Camera, Microphone, Voice, App permissions ===' 'INFO'
    Disable-CapabilityAccess @(
        'webcam', 'microphone', 'notifications', 'userAccountInformation', 'contacts',
        'appointments', 'phoneCall', 'phoneCallHistory', 'email', 'userDataTasks',
        'chat', 'radios', 'bluetoothSync', 'appDiagnostics', 'automaticFileDownloads',
        'documentsLibrary', 'picturesLibrary', 'videosLibrary', 'broadFileSystemAccess'
    )

    # Voice activation - deny global + common apps
    $voicePaths = @(
        'voiceActivation',
        'voiceActivation\Microsoft.Windows.Cortana_cw5n1h2txyewy',
        'voiceActivation\Microsoft.XboxApp_8wekyb3d8bbwe'
    )
    foreach ($vp in $voicePaths) {
        Set-RegValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$vp" -Name 'Value' -Value 'Deny' -Type 'String'
        Set-RegValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$vp" -Name 'Value' -Value 'Deny' -Type 'String'
    }

    # Background apps - disable globally
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' -Name 'GlobalUserDisabled' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground_UserInControlOfTheseApps' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground_ForceDenyTheseApps' -Value 1
}

function Set-CortanaDisabled {
    Write-Log '=== Cortana ===' 'INFO'
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'AllowCortana' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'AllowCortanaAboveLock' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search' -Name 'CortanaEnabled' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'AllowSearchToUseLocation' -Value 0
    Remove-AppxSafe -PackageNamePattern 'Microsoft.549981C3F5F10'
}

function Set-SearchSettings {
    param(
        [bool]$SafeSearchStrict,
        [bool]$ClearSearchHistory
    )

    Write-Log "=== Search -> Permissions and History / Searching Windows ===" 'INFO'
    if ($SafeSearchStrict) {
        Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'SafeSearchMode' -Value 2
    }
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'AllowCloudSearch' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'ConnectedSearchUseWeb' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\SearchSettings' -Name 'IsDeviceSearchHistoryEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search' -Name 'HistoryViewEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search' -Name 'DeviceHistoryViewEnabled' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'AllowCloudSearch' -Value 0

    # Enhanced indexing off - classic indexing only
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'AllowIndexingEncryptedStoresOrItems' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -Name 'PreventIndexingUncPaths' -Value 1
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search' -Name 'AllowSearchToUseLocation' -Value 0

    # Exclude common personal folders from index
    $excludeFolders = @(
        "$env:USERPROFILE\Documents",
        "$env:USERPROFILE\Pictures",
        "$env:USERPROFILE\Videos",
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop"
    )
    foreach ($folder in $excludeFolders) {
        if (Test-Path $folder) {
            $action = "Exclude from search index: $folder"
            if ($PSCmdlet.ShouldProcess($action, 'Search-Exclude')) {
                try {
                    $shell = New-Object -ComObject Shell.Application
                    $dir = $shell.Namespace($folder)
                    if ($dir) {
                        $dir.InvokeVerb('pintohome') | Out-Null  # no-op fallback
                    }
                    # Use indexing API via registry
                    $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows Search\Gather\Windows\SystemIndex\ExcludePaths'
                    if (-not (Test-Path $regPath)) {
                        New-Item -Path $regPath -Force | Out-Null
                    }
                    $keyName = ($folder -replace '[\\:]', '_')
                    Set-ItemProperty -Path $regPath -Name $keyName -Value $folder -Force -ErrorAction SilentlyContinue
                    Write-Log $action 'OK'
                }
                catch {
                    Write-Log "$action - $($_.Exception.Message)" 'WARN'
                }
            }
        }
    }

    if ($ClearSearchHistory -and $PSCmdlet.ShouldProcess('Clear search history', 'Set-SearchSettings')) {
        try {
            Remove-Item -Path "$env:LOCALAPPDATA\Packages\Microsoft.Windows.Cortana_*\LocalState\DeviceSearchHistory" -Recurse -Force -ErrorAction SilentlyContinue
            $searchHist = "$env:LOCALAPPDATA\Microsoft\Windows\Search\Data"
            if (Test-Path $searchHist) {
                Remove-Item -Path $searchHist -Recurse -Force -ErrorAction SilentlyContinue
                Write-Log 'Cleared device search history data' 'OK'
            }
        }
        catch {
            Write-Log "Clear search history - $($_.Exception.Message)" 'WARN'
        }
    }
}

function Set-AccountSyncOff {
    Write-Log '=== Accounts -> Sync your settings ===' 'INFO'
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableSettingSync' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableSettingSyncUserOverride' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableApplicationSettingSync' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableAppSyncSettingSync' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableBrowserSettingSync' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableCredentialsSettingSync' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableDesktopThemeSettingSync' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisablePersonalizationSettingSync' -Value 2
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' -Name 'DisableWindowsSettingSync' -Value 2
}

function Show-LocalAccountNote {
    param([bool]$ShowPrompt)

    Write-Log '=== Accounts -> Local account ===' 'INFO'
    Write-Log 'Microsoft account -> local account cannot be safely automated without data loss risk.' 'WARN'
    Write-Log 'Manual: Settings -> Accounts -> Your info -> Sign in with a local account instead.' 'WARN'
    if ($ShowPrompt) {
        Write-Host ''
        Write-Host 'ACTION REQUIRED: Switch to a local account manually in Settings -> Accounts -> Your info.' -ForegroundColor Yellow
        Write-Host ''
    }
}

function Set-DeliveryOptimization {
    Write-Log "=== Update and Security -> Delivery Optimization ===" 'INFO'
    Set-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config' -Name 'DODownloadMode' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' -Name 'DODownloadMode' -Value 0
}

function Set-GamingOff {
    param([bool]$DisableGameMode)

    Write-Log '=== Gaming ===' 'INFO'
    Set-RegValue -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AllowAutoGameMode' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'UseNexusForGameBarEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AudioCaptureEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'CursorCaptureEnabled' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR' -Value 0
    if ($DisableGameMode) {
        Set-RegValue -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AllowAutoGameMode' -Value 0
        Set-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled' -Value 0
    }
}

function Set-NotificationsOff {
    Write-Log "=== System -> Notifications and actions ===" 'INFO'
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-310093Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-338389Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SoftLandingEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'RotatingLockScreenEnabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name 'SubscribedContent-353698Enabled' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'ShowSyncProviderNotifications' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement' -Name 'ScoobeSystemSettingEnabled' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -Name 'DisableSoftLanding' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -Name 'DisableWindowsConsumerFeatures' -Value 1
}

function Set-StartMenuPrivacy {
    Write-Log '=== Personalization -> Start ===' 'INFO'
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'Start_IrisRecommendations' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'Start_TrackDocs' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'Start_ShowRecentDocs' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'Start_ShowRecentApps' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'Start_ShowSuggestions' -Value 0
}

function Set-OneDriveDisabled {
    param(
        [bool]$Unlink,
        [bool]$Uninstall
    )

    Write-Log '=== OneDrive ===' 'INFO'
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Name 'DisableFileSyncNGSC' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Name 'DisableFileSync' -Value 1

    Disable-StartupEntriesMatching @('OneDrive')

    $oneDriveExe = "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe"
    if ($Unlink -and (Test-Path $oneDriveExe) -and $PSCmdlet.ShouldProcess('Unlink OneDrive', 'Set-OneDriveDisabled')) {
        try {
            & $oneDriveExe /shutdown 2>$null
            Start-Sleep -Seconds 2
            & $oneDriveExe /unlink /shutdown 2>$null
            Write-Log 'OneDrive unlinked (/unlink /shutdown)' 'OK'
        }
        catch {
            Write-Log "OneDrive unlink - $($_.Exception.Message)" 'WARN'
        }
    }

    if ($Uninstall -and $PSCmdlet.ShouldProcess('Uninstall OneDrive', 'Set-OneDriveDisabled')) {
        $uninstallers = @(
            "$env:SystemRoot\SysWOW64\OneDriveSetup.exe",
            "$env:SystemRoot\System32\OneDriveSetup.exe"
        )
        foreach ($setup in $uninstallers) {
            if (Test-Path $setup) {
                try {
                    Start-Process -FilePath $setup -ArgumentList '/uninstall' -Wait -NoNewWindow
                    Write-Log "Ran OneDrive uninstall: $setup" 'OK'
                }
                catch {
                    Write-Log "OneDrive uninstall failed: $($_.Exception.Message)" 'WARN'
                }
            }
        }
    }
}

function Set-EdgePrivacy {
    Write-Log '=== Microsoft Edge policies ===' 'INFO'
    $edgePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    Set-RegValue -Path $edgePolicy -Name 'PersonalizationReportingEnabled' -Value 0
    Set-RegValue -Path $edgePolicy -Name 'ShoppingAssistantEnabled' -Value 0
    Set-RegValue -Path $edgePolicy -Name 'SyncDisabled' -Value 1
    Set-RegValue -Path $edgePolicy -Name 'AutofillAddressEnabled' -Value 0
    Set-RegValue -Path $edgePolicy -Name 'AutofillCreditCardEnabled' -Value 0
    Set-RegValue -Path $edgePolicy -Name 'PasswordManagerEnabled' -Value 0
    Set-RegValue -Path $edgePolicy -Name 'SearchSuggestEnabled' -Value 0
    Set-RegValue -Path $edgePolicy -Name 'ConfigureDoNotTrack' -Value 1
    Set-RegValue -Path $edgePolicy -Name 'MetricsReportingEnabled' -Value 0
}

function Set-ExtraTelemetryHardening {
    Write-Log '=== Extra registry hardening (beyond Settings UI) ===' 'INFO'
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'DisableTelemetryOptInChangeNotification' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'DisableTelemetryOptInSettingsUx' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'MaxTelemetryAllowed' -Value 1
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds' -Name 'EnableFeeds' -Value 0
    Set-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' -Name 'AllowNewsAndInterests' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'ShowTaskViewButton' -Value 0
    Set-RegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'TaskbarDa' -Value 0
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host '  Win10 Privacy and Fresh Install Settings' -ForegroundColor Cyan
Write-Host '  ======================================' -ForegroundColor Cyan
Write-Host "  Log: $LogFile"
Write-Host ''

$config = Get-Config
$opt = $config.options

Write-Log 'Starting Apply-Win10Privacy.ps1' 'INFO'
Write-Log "Config: $ConfigPath" 'INFO'
if ($WhatIfPreference) { Write-Log 'WHATIF mode - no changes will be applied.' 'WARN' }

Set-PrivacyGeneral
Set-PrivacySpeech
Set-PrivacyInkingTyping
Set-PrivacyDiagnostics -DeleteDiagnosticData ([bool]$opt.deleteDiagnosticData)
Set-PrivacyActivityHistory -ClearHistory ([bool]$opt.clearActivityHistory)
Set-PrivacyLocation
Set-PrivacyDeviceAccess
Set-CortanaDisabled
Set-SearchSettings -SafeSearchStrict ([bool]$opt.safeSearchStrict) -ClearSearchHistory ([bool]$opt.clearSearchHistory)
Set-AccountSyncOff
Show-LocalAccountNote -ShowPrompt ([bool]$opt.attemptLocalAccountPrompt)
Set-DeliveryOptimization
Set-GamingOff -DisableGameMode ([bool]$opt.disableGameMode)
Set-NotificationsOff
Set-StartMenuPrivacy

Write-Log '=== Apps -> Startup ===' 'INFO'
Disable-StartupEntriesMatching -Patterns $config.startupAppsToDisable

Write-Log '=== Apps -> Uninstall ===' 'INFO'
foreach ($app in $config.appsToUninstall) {
    Remove-AppxSafe -PackageNamePattern $app
}

Set-OneDriveDisabled -Unlink ([bool]$opt.unlinkOneDrive) -Uninstall ([bool]$opt.uninstallOneDrive)

Write-Log '=== Services ===' 'INFO'
foreach ($svc in $config.servicesToDisable) {
    Stop-DisableService -Name $svc
}

Write-Log '=== Task Scheduler ===' 'INFO'
foreach ($task in $config.scheduledTaskPaths) {
    Disable-ScheduledTaskSafe -FullTaskPath $task
}

# Also disable common CEIP / telemetry tasks by wildcard
$taskRoots = @(
    '\Microsoft\Windows\Application Experience\',
    '\Microsoft\Windows\Customer Experience Improvement Program\',
    '\Microsoft\Windows\Feedback\',
    '\Microsoft\Windows\Maps\',
    '\Microsoft\Windows\DiskDiagnostic\'
)
foreach ($root in $taskRoots) {
    Get-ScheduledTask -TaskPath $root -ErrorAction SilentlyContinue | ForEach-Object {
        Disable-ScheduledTaskSafe -FullTaskPath ($root + $_.TaskName)
    }
}

if ($opt.configureEdge) {
    Set-EdgePrivacy
}

Set-ExtraTelemetryHardening

Write-Host ''
Write-Log 'Finished. Some changes require sign-out or reboot to fully apply.' 'OK'
Write-Log "Full log: $LogFile" 'INFO'

if (-not $SkipRebootPrompt -and -not $WhatIfPreference) {
    $answer = Read-Host 'Reboot now? (y/N)'
    if ($answer -match '^[Yy]$') {
        Restart-Computer -Force
    }
}
