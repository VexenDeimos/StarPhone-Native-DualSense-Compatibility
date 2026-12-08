#pragma once
#include <cstdint>
namespace compat {
// Game thread only. Forward the original hold immediately. Only its automatic
// holster continuation is deferred, not the opening of an already holstered phone.
struct GestureGate {
    static constexpr std::uint64_t settleMs = 500, requestTimeoutMs = 5000;
    static constexpr std::uint32_t down = 0x2;
    enum class State { Idle, Armed, Settling };
    State state = State::Idle;
    std::uint64_t deadline = 0, stableSince = 0;
    bool wasDown = false;
    void reset() noexcept { state = State::Idle; deadline = stableSince = 0; wasDown = false; }
    // Original OpenGesture result is never lost when no continuation is pending.
    bool update(bool originalGesture, std::uint32_t buttons, int weapon, std::uint64_t now) noexcept {
        if (state != State::Idle && (now >= deadline || (buttons & ~down))) reset();
        if (originalGesture) {
            reset();
            if (weapon != 0 && buttons == down) {
                state = State::Armed; deadline = now + requestTimeoutMs; wasDown = true;
            }
            return true;
        }
        if (state != State::Settling) return false;
        if (weapon != 0) { reset(); return false; } // never open over a redrawn weapon
        const bool isDown = (buttons & down) != 0;
        if (isDown && !wasDown) { reset(); return false; } // a new press is a new intent
        if (!isDown && wasDown) stableSince = now; // release during settle restarts timer
        wasDown = isDown;
        if (now - stableSince < settleMs) return false;
        reset();
        return true; // return through upstream Tick's normal menu/weapon checks
    }
    // Upstream has cleared g_holstering before calling TogglePhone(true).
    // Defer that continuation once; Tick will re-enter via TogglePhone(false).
    bool deferAfterHolster(std::uint32_t buttons, int weapon, std::uint64_t now) noexcept {
        if (state != State::Armed || now >= deadline) { reset(); return false; }
        if (weapon != 0 || (buttons & ~down)) { reset(); return true; } // cancel unsafe continuation
        state = State::Settling; deadline = now + requestTimeoutMs;
        stableSince = now; wasDown = (buttons & down) != 0;
        return true;
    }
};
}
