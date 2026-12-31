# Changelog

## 1.0.3

- Add native DualSense compatibility for StarPhone Pro Max 1.5.4 using the matching upstream debug symbols.
- Retain 1.5.1 and 1.5.2 support, existing controller settings and PlayStation prompts.
- Check the profile inventory and startup behavior during the Windows build, then verify the file and product versions.

## 1.0.2

- Add StarPhone Pro Max 1.5.2 exact-hash profile, validated with the v1.0.1 DLL.
- Retain both earlier profiles, conservative fallback, and runtime hooks unchanged.
- Production build smoke test passed.

## 1.0.1

- Bounded controller-detection retries during SFSE startup; existing functionality retained.

## 1.0.0 - Initial public release candidate

- Standalone native DualSense compatibility for StarPhone Pro Max; no main SAD dependency for USB.
- Correct controller button mappings, monochrome PlayStation prompts and original keyboard/XInput prompts.
- Natural hold-to-open with protection against the intermittent first-person weapon animation conflict.
- Known-build SHA256 profiles, optional trusted external profiles, and conservative automatic signature fallback for compatible updates.
- No original StarPhone DLL replacement or extra configuration required.
