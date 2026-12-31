# StarPhone compatibility patch v1.0.3

## Build the DLL

Extract the archive into `C:\Projects\Starfield`. It creates `StarPhoneCompatibility_Latest` with all the patch source files and the built-in StarPhone Pro Max 1.5.4 profile. Keep the original project separate.

Use xmake and MSVC with your existing CommonLibSF checkout at `C:\Projects\Starfield\starfield-phone\plugin\lib\commonlibsf`. The build reads that dependency directly. It does not use the previous patch directory.

```powershell
Set-Location "C:\Projects\Starfield\StarPhoneCompatibility_Latest"
.\Release.ps1 -Action Build
```

This runs the profile and startup tests, disables forced scanning, compiles the plugin, checks both Windows version fields for 1.0.3.0 and prints the DLL path and SHA256. The build receipt identifies the exact binary. Keep that binary for the release once tested.

## Test with StarPhone 1.5.4

In MO2, keep StarPhone enabled. Disable the temporary 1.5.4 external profile if you tried it. Replace only the old compatibility DLL in its own mod with `build\windows\x64\releasedbg\SAD_StarPhoneCompatibility.dll`, under `SFSE\Plugins`. Keep the current PhoneTest.ini and controller opening gesture.

Connect the pad before launching. In SAD_StarPhoneCompatibility.log, check for `matched built-in profile fc9744cf` and ACTIVE for input, holster protection and glyphs. Check opening with a weapon drawn, navigation, Cross, Circle, weapon redraw and keyboard prompt switching. Test Bluetooth through SAD. No other StarPhone files belong in the patch archive.

## Optional external test profile

If testing with the older v1.0.2 patch DLL, the exact 1.5.4 profile can be installed in a separate mod under `SFSE\Plugins\SAD_StarPhoneCompatibility\`. The log will say `matched external profile fc9744cf`. The v1.0.3 DLL includes the same profile.
