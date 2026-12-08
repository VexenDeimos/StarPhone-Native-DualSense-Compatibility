#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <istream>
#include <algorithm>
namespace compat {
struct Entry { std::uint32_t rva{}; std::array<unsigned char,16> bytes{}; };
using Hash = std::array<unsigned char,32>;
inline constexpr std::array<std::string_view,9> names{"feed","key","setPad","disc","ring","openGesture","any","toggle","weaponState"};
enum Index : std::size_t { Feed, Key, SetPad, Disc, Ring, OpenGesture, Any, Toggle, WeaponState };
struct Profile { std::uint32_t imageSize{}; Hash sha{}; std::array<Entry,9> entries{}; };
inline int nibble(char c) { if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10; if(c>='A'&&c<='F')return c-'A'+10;return -1; }
template<std::size_t N> bool hex(std::string_view s,std::array<unsigned char,N>& out) {
    if(s.size()!=N*2)return false;
    for(std::size_t i=0;i<N;++i){int a=nibble(s[2*i]),b=nibble(s[2*i+1]);if(a<0||b<0)return false;out[i]=static_cast<unsigned char>(a*16+b);}return true;
}
inline bool number(std::string_view s,std::uint32_t& out) { std::array<unsigned char,4> b{};if(!hex(s,b))return false;out=0;for(auto c:b)out=(out<<8)|c;return true; }
inline std::string hashString(const Hash& sha) { std::string s;constexpr char chars[]="0123456789abcdef";for(auto c:sha){s+=chars[c>>4];s+=chars[c&15];}return s; }
// Only bounded, complete, versioned profiles. A profile is trusted executable-hook configuration, not an untrusted download.
inline bool readProfile(std::istream& in,const Hash& expected,Profile& out) {
    Profile p{}; std::string tag,sha,size;
    if(!(in>>tag>>sha>>size)||tag!="SADSP_PROFILE_V1"||!hex(sha,p.sha)||p.sha!=expected||!number(size,p.imageSize)||p.imageSize<4096||p.imageSize>0x40000000)return false;
    for(std::size_t i=0;i<names.size();++i){
        std::string key,rva,sig;auto& e=p.entries[i];
        if(!(in>>key>>rva>>sig)||key!=names[i]||!number(rva,e.rva)||!hex(sig,e.bytes)||e.rva<4096||e.rva>=p.imageSize||p.imageSize-e.rva<16||std::all_of(e.bytes.begin(),e.bytes.end(),[](auto b){return b==0;}))return false;
        for(std::size_t j=0;j<i;++j)if(e.rva==p.entries[j].rva)return false;
    }
    std::string extra;if(in>>extra)return false;if(!in.eof()||in.bad())return false;out=p;return true;
}
}
