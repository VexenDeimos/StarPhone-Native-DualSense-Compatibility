set_project("SADStarPhoneCompatibility")
set_version("1.0.3")
set_languages("c++23")
add_rules("mode.debug", "mode.releasedbg")
-- Reuse the already initialized CommonLibSF checkout. No StarPhone source is compiled here.
includes(path.join(os.scriptdir(), "../starfield-phone/plugin/lib/commonlibsf"))
add_requires("minhook")
option("signature_scan_test")
    set_default(false)
    set_showmenu(true)
    set_description("Development only: bypass exact profiles to exercise the signature fallback")
option_end()
target("SAD_StarPhoneCompatibility")
    set_version("1.0.3")
    set_values("commonlib.plugin.install", false)
    add_rules("commonlibsf.plugin", {
        name = "SAD_StarPhoneCompatibility",
        author = "VexenDeimos",
        description = "Standalone StarPhone native DualSense compatibility"
    })
    add_files("src/main.cpp")
    add_includedirs("src", "generated")
    add_defines("NOMINMAX", "WIN32_LEAN_AND_MEAN")
    if has_config("signature_scan_test") then
        add_defines("SAD_SIGNATURE_SCAN_TEST")
    end
    add_packages("minhook")
    add_syslinks("hid", "setupapi", "bcrypt")
    add_cxflags("/utf-8")

target("starphone-startup-tests")
    set_kind("binary")
    set_default(false)
    add_files("tests/startup_detection.cpp")
    add_includedirs("src")

target("starphone-profile-tests")
    set_kind("binary")
    set_rundir("$(projectdir)")
    set_default(false)
    add_files("tests/profile.cpp")
    add_includedirs("src", "generated")
