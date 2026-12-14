# Build and release StarPhone Compatibility v1.0.2

Use PowerShell 7 and the existing xmake/MSVC setup. The initialized CommonLibSF checkout remains at `../starfield-phone/plugin/lib/commonlibsf`. Back up the v1.0.1 DLL and source before applying the source update.

## 1. Production build

```powershell
Set-Location C:\Projects\Starfield\StarPhoneCompatibility
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Release.ps1 -Action Build
xmake build starphone-profile-tests
xmake run starphone-profile-tests
xmake build starphone-startup-tests
xmake run starphone-startup-tests
```

The build script disables forced signature scanning and records the exact DLL hash. Output: `build\windows\x64\releasedbg\SAD_StarPhoneCompatibility.dll`.

## 2. Test embedded profile

Disable the temporary 1.5.2 external-profile mod. Leave original StarPhone installed. Replace only our compatibility DLL in the separate compatibility mod. Restart with native DualSense USB connected. Confirm v1.0.2.0, matched **built-in profile**, input hook, holster guard and glyph hook ACTIVE in the log. Check hold Down, Cross/Circle, D-pad navigation, drawn-weapon close/redraw and F7. Do not package until these pass. The external-profile run passed eight checks; the rebuilt DLL passed the final smoke test. Bluetooth and SAD-off tests for 1.5.2 are not separately documented.

## 3. Release

Manually package the validated DLL at `SFSE\Plugins\SAD_StarPhoneCompatibility.dll` (README optional), or use the existing `Release.ps1 -Action Package` if desired. Do not include the original upstream DLL, the temporary profile, or development files. Keep 1.5.1 support and publish as v1.0.2 only after final verification.
