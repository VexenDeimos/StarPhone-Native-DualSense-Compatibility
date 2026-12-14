StarPhone Pro Max - Native DualSense Compatibility Patch
Version 1.0.2 | VexenDeimos

SAD IS NOT REQUIRED FOR NATIVE USB OPERATION.
This standalone SFSE plugin is hosted on the Starfield Advanced DualSense (SAD)
Nexus page but is maintained independently. It never replaces PhoneTest.dll.

REQUIREMENTS
- Starfield and a compatible Starfield Script Extender (SFSE).
- StarPhone Pro Max: https://www.nexusmods.com/starfield/mods/18959
- DualSense or DualSense Edge in native USB mode; turn off Steam Input and
  controller emulation, and ensure the physical controller is visible to the game.
- For Bluetooth native-style DualSense input, install and enable SAD:
  https://github.com/VexenDeimos/Starfield-Advanced-DualSense

INSTALLATION
1. Install StarPhone Pro Max and its requirements normally.
2. Install this optional archive as its own mod using your mod manager. For manual
   installation, merge the archive's SFSE folder into Starfield's Data folder.
   The final path is Data\SFSE\Plugins\SAD_StarPhoneCompatibility.dll.
3. If upgrading from the early development replacement patch, disable that patch
   (including its flag file) and restore the original PhoneTest.dll. Remove any
   older copy of SAD_StarPhoneCompatibility.dll. No flag or configuration is needed.
4. Connect the controller before starting Starfield via SFSE.

FEATURES
- Correct native DualSense button mappings in StarPhone, including D-pad navigation.
- Hold D-pad Down to open the phone with the default opening gesture; no release
  required. Cross selects, Circle goes back. Other original gestures are retained.
- Monochrome PlayStation face-button glyphs; keyboard prompts remain unchanged.
- Holster-transition guard for the intermittent invisible first-person weapon issue.
- Original Xbox/XInput behavior and glyphs preserved in passthrough mode.
- Known-build profiles plus conservative automatic signature fallback for updates.

COMPATIBILITY / LIMITATIONS
Supports StarPhone Pro Max 1.5.1 and 1.5.2. The 1.5.2 exact-hash profile
passed eight native controller regression checks using the v1.0.1 DLL and
an external profile. The v1.0.2 production DLL passed the final smoke test.
The new profile is built in; remove the temporary external profile test mod.
Version 1.0.1 passed native USB, Bluetooth through SAD, and DSX Xbox 360 emulation testing. Detection
remains bounded to SFSE startup; hot-swapping controller families is unsupported.
Nexus StarPhone Pro Max 1.5.1 was tested in-game on DualSense Edge over USB
(with and without SAD), Bluetooth (with SAD), and DSX Xbox 360 emulation.
Standard DualSense and physical Xbox hardware have not been independently tested.
Controller detection retries at later SFSE startup stages if no Sony or XInput
controller is detected. Once a family decision is made, it remains fixed for
the session. Restart Starfield before changing controller family or emulation mode. If Sony and XInput devices are both detected,
or controller detection is inconclusive, the patch defaults to original behavior.
Bluetooth without SAD is not supported by Starfield's native DualSense input path.
Future StarPhone releases are not guaranteed compatible. Unknown builds must pass
signature and runtime validation; rejected builds remain unmodified by the patch.
If the glyph hook alone cannot be validated, input-only compatibility is possible.
No game files, original mod assets, or original PhoneTest.dll are replaced.

TROUBLESHOOTING
- Check Documents\My Games\Starfield\SFSE\Logs\SAD_StarPhoneCompatibility.log
  (SFSE's actual log folder may vary with your Documents configuration).
- Look for controller detection, a matching profile or automatic signature match,
  native DualSense input hook ACTIVE, hold-to-open holster guard ACTIVE, and
  monochrome DualSense glyph hook ACTIVE.
- If native USB fails, fully close DSX/disable Steam Input, ensure HidHide does not
  hide the physical controller from Starfield, and restart with the controller connected.
- Report the StarPhone version, controller model, connection type, whether SAD is
  enabled, and the compatibility log when reporting issues.

UNINSTALLATION
Exit Starfield, then disable/remove this standalone mod. Leave StarPhone installed.
The patch does not add an ESP/ESM or save-specific configuration.

CREDITS
Stevenzsc - StarPhone Pro Max and its published source:
https://github.com/Stevenzsc/starfield-phone
VexenDeimos - Starfield Advanced DualSense and this compatibility patch.
This is an independent compatibility plugin, not an official StarPhone release.
No upstream PhoneTest.dll, PDB, or StarPhone game assets are redistributed.
