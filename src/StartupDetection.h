#pragma once
namespace compat {
// Run only from the SFSE startup message callback. Never switch a controller
// family mid-session. XInput or an uncertain XInput result is conservative.
enum class StartupDecision { Wait, InstallNative, Passthrough, Ignore };
struct StartupDetection {
    bool finished=false;
    unsigned attempts=0;
    constexpr StartupDecision observe(bool sony, bool xinputOrUnknown, bool finalStage) noexcept {
        if(finished) return StartupDecision::Ignore;
        ++attempts;
        if(xinputOrUnknown) { finished=true; return StartupDecision::Passthrough; }
        if(sony) { finished=true; return StartupDecision::InstallNative; }
        if(finalStage || attempts>=4) { finished=true; return StartupDecision::Passthrough; }
        return StartupDecision::Wait;
    }
};
}
