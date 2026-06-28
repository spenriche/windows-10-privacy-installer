# Win10 Fresh Install Privacy Tool

Automates the Windows 10 Pro (22H2) privacy/debloat checklist for post-reinstall setup.

## Quick start

1. Copy this folder to your PC (e.g. `C:\windows-privacy-auto-installer`).
2. **Right-click `Run-Win10Privacy.bat` → Run as administrator**
3. Reboot when prompted (recommended).

Dry run (no changes):

```powershell
powershell -ExecutionPolicy Bypass -File .\Apply-Win10Privacy.ps1 -WhatIf
```

## What it does

| Section | Method |
|---------|--------|
| Privacy → General, Speech, Inking, Diagnostics, Activity, Location | Registry + policies |
| Camera, Mic, Voice, App permissions, Background apps | CapabilityAccessManager |
| Cortana | Policy + Appx removal |
| Search (cloud/history/indexing) | Policy + cleanup |
| Sync settings | Group Policy registry |
| Delivery Optimization | Registry |
| Gaming (Game Bar, DVR) | Registry |
| Notifications & Start suggestions | Registry |
| Startup apps (OneDrive, Teams, etc.) | Run keys + StartupApproved |
| Bloat Appx uninstall | `Remove-AppxPackage` |
| OneDrive | Policy, unlink, optional uninstall |
| Services (DiagTrack, etc.) | `Set-Service Disabled` |
| Telemetry scheduled tasks | `Disable-ScheduledTask` |
| Edge privacy | Edge ADMX registry policies |
| Extra hardening | News/feeds, telemetry caps |

## Config (`config.json`)

Edit before running:

```json
"options": {
  "uninstallOneDrive": true,
  "unlinkOneDrive": true,
  "safeSearchStrict": true,
  "disableGameMode": true,
  "clearActivityHistory": true,
  "clearSearchHistory": true,
  "deleteDiagnosticData": true,
  "configureEdge": true
}
```

Add/remove apps in `appsToUninstall`, startup names in `startupAppsToDisable`, services, and scheduled tasks as needed.

## Manual steps (not fully automatable)

- **Local account**: Settings → Accounts → Your info → Sign in with a local account instead
- **Remove Microsoft account**: Do this *before* switching to local if you want it gone from Email & accounts
- **Sign out of Cortana**: Handled via policy; sign-out UI may still appear once
- Some Settings toggles only refresh after **sign-out** or **reboot**

## Logs

Each run writes to `logs\apply-YYYYMMDD-HHmmss.log`.

## Requirements

- Windows 10 Pro 22H2 (most keys work on other Win10 builds)
- PowerShell 5.1+
- Administrator

## Safety notes

- Creates registry keys; does not delete user files (except diagnostic/activity cache folders when enabled).
- App uninstalls are **permanent** for listed Appx packages.
- OneDrive uninstall removes sync; back up data first.

## Files

- `Run-Win10Privacy.bat` — double-click launcher (auto-elevates)
- `Apply-Win10Privacy.ps1` — main script
- `config.json` — toggles and lists
