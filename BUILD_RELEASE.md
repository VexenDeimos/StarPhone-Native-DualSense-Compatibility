# Build and release StarPhone Compatibility v1.0.1

Use Windows PowerShell 5.1 and the existing MSVC/xmake environment. The project expects the initialized CommonLibSF checkout at `../starfield-phone/plugin/lib/commonlibsf`; no upstream PhoneTest code is built or packaged. Back up your working v1.0.0 DLL and source before applying this update.

## 1. Build production DLL

```powershell
cd C:\Projects\Starfield\StarPhoneCompatibility
powershell -NoProfile -ExecutionPolicy Bypass -File .\Release.ps1 -Action Build
```

This explicitly disables `signature_scan_test`, clears cached configuration, rebuilds the plugin and records the SHA256 of the output in `release-work\build-receipt.json`. The production DLL is `build\windows\x64\releasedbg\SAD_StarPhoneCompatibility.dll`.

## 2. Smoke test

Replace the existing standalone compatibility DLL in your separate compatibility mod with the new DLL. Do not replace PhoneTest.dll; disable the previous replacement patch and flag file. Keep SAD, Steam Input and DSX disabled for the native USB test.

- Launch Starfield with DualSense connected over USB; verify the compatibility log reports v1.0.1.0, a matched built-in profile (for Nexus 1.5.1), input hook, holster guard and glyph hook ACTIVE. There must be no DEVELOPMENT TEST MODE line.
- Hold D-pad Down without releasing, then close with Circle. Repeat with a drawn weapon, including release during holstering; confirm the gun model does not disappear when redrawn. Check short D-pad taps, navigation, Cross/Circle and keyboard/controller prompts.
- Recommended final sanity checks: USB with SAD on, Bluetooth with SAD on, DSX Xbox 360 emulation with SAD off. Restart between modes.

Save the log from the successful native USB run, before switching controller modes. Do not package an untested build. The earlier v0.3.0 forced-scan test passed all 13 items, but that does not replace a production-mode check.

## 3. Package after passing

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Release.ps1 -Action Package
```

Confirm the smoke test when prompted. The script verifies the DLL hash against the production build receipt and stages exactly `SFSE\Plugins\SAD_StarPhoneCompatibility.dll` and `README.txt`. It writes `dist\StarPhone_Pro_Max_Native_DualSense_Compatibility_v1.0.1.zip` and its SHA256 sidecar. It does not upload anything. Keep the original upstream DLL out of the archive.

Upload the installable ZIP under Optional Files on the SAD Nexus page, version 1.0.1. Use `NEXUS_DESCRIPTION.txt` for listing copy. The separate source ZIP can be kept as a source release or used to initialize a separate GitHub repository. Choose a source license before publishing; no new license is assigned by this package.

## Scope and verification

This candidate adds bounded controller-detection retries at SFSE startup, retaining the native translation, gesture guard, glyph hooks and profile validation. Run `xmake build starphone-startup-tests` and `xmake run starphone-startup-tests`. Validate ordinary USB startup with SAD disabled, startup retry if observed, USB and Bluetooth with SAD, and DSX XInput passthrough. If no Sony controller is found by the last startup stage, the patch remains inactive. Windows compilation and hardware regression testing passed. Delayed detection retry passed automated testing but was not observed during live testing.
