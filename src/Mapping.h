#pragma once
#include <cstdint>
namespace compat {
// Return raw Xbox-event IDs expected by FeedGame, not its internal trigger masks.
constexpr std::uint32_t map(std::uint32_t v) noexcept {
    switch(v) {
    case 0x10: return 1; case 0x40: return 2; case 0x80: return 4; case 0x20: return 8;
    case 8: return 0x10; case 2: return 0x40; case 4: return 0x80;
    case 0x400: return 0x100; case 0x800: return 0x200;
    case 0x4000: return 0x1000; case 0x2000: return 0x2000;
    case 0x8000: return 0x4000; case 0x1000: return 0x8000;
    case 9: case 10: return v;
    default: return 0;
    }
}
}
