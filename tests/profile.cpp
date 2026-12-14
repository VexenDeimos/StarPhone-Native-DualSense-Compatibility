#include "Profile.h"
#include "targets.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace {
void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}
}

int main() {
    std::string current;
    try {
        std::size_t profiles = 0, entries = 0, rejections = 0;
        for (const auto& b : targets::builtins) {
            current = "profiles/" + compat::hashString(b.sha) + ".targets";
            std::ifstream raw(current);
            require(raw.is_open(), "cannot open " + std::filesystem::absolute(current).string());
            std::ostringstream ss;
            ss << raw.rdbuf();
            require(!raw.bad() && !ss.fail(), "cannot read profile");
            const auto text = ss.str();
            compat::Profile p{};
            std::istringstream valid(text);
            require(compat::readProfile(valid, b.sha, p), "valid profile rejected");
            require(p.imageSize == b.imageSize && p.sha == b.sha, "profile metadata mismatch");
            for (std::size_t i = 0; i < p.entries.size(); ++i) {
                const auto name = std::string(compat::names[i]);
                require(p.entries[i].rva == b.entries[i].rva, name + ": RVA mismatch");
                require(p.entries[i].bytes == b.entries[i].bytes, name + ": entry bytes mismatch");
                ++entries;
            }
            auto reject = [&](const std::string& input, const compat::Hash& sha, const char* reason) {
                std::istringstream s(input);
                compat::Profile candidate{};
                require(!compat::readProfile(s, sha, candidate), std::string("accepted invalid profile: ") + reason);
                ++rejections;
            };
            reject(text + "extra", b.sha, "trailing content");
            require(text.size() >= 10, "profile unexpectedly short");
            reject(text.substr(0, text.size() - 10), b.sha, "truncated profile");
            auto wrong = b.sha; wrong[0] ^= 1;
            reject(text, wrong, "incorrect SHA256");
            const auto feed = text.find("feed ");
            const auto key = text.find("key ");
            require(feed != std::string::npos && key != std::string::npos, "missing entry labels");
            auto bad = text;
            bad.replace(feed + 5, 8, "ffffffff");
            reject(bad, b.sha, "out-of-range RVA");
            bad = text;
            bad.replace(key + 4, 8, text.substr(feed + 5, 8));
            reject(bad, b.sha, "duplicate RVA");
            ++profiles;
            std::cout << "PASS: " << current << '\n';
        }
        require(profiles == targets::builtins.size() && profiles > 0, "no profiles tested");
        std::cout << "PASS: " << profiles << " profiles, " << entries << " function entries, "
                  << rejections << " invalid-profile rejections\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << current << ": " << e.what() << '\n';
        return 1;
    }
}
