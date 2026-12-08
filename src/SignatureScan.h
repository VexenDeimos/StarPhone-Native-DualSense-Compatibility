#pragma once
#include "Profile.h"
#include "signatures.h"
#include <span>
#include <vector>
#include <cstring>
#include <limits>
#include <map>
#include <optional>
#include <iterator>

namespace compat::scan {
using Bytes=std::span<const unsigned char>;
inline std::uint32_t u32(Bytes b,std::size_t i) {
    return std::uint32_t(b[i]) | std::uint32_t(b[i+1])<<8 | std::uint32_t(b[i+2])<<16 | std::uint32_t(b[i+3])<<24;
}
inline std::uint16_t u16(Bytes b,std::size_t i) {return std::uint16_t(b[i])|std::uint16_t(b[i+1])<<8;}
struct Section {std::uint32_t rva,size,raw,rawSize,role;};
struct Image {
    Bytes bytes; std::uint32_t imageSize{};std::vector<Section> sections;std::map<std::uint32_t,std::uint32_t> unwind;
    explicit Image(Bytes b):bytes(b){}
    const Section* section(std::uint32_t rva,std::size_t n=1) const {
        for(const auto& s:sections)if(rva>=s.rva&&std::uint64_t(rva-s.rva)+n<=s.size)return &s;
        return nullptr;
    }
    Bytes read(std::uint32_t rva,std::size_t n) const {
        auto s=section(rva,n);if(!s||std::uint64_t(rva-s->rva)+n>s->rawSize)return {};
        return bytes.subspan(std::size_t(s->raw)+(rva-s->rva),n);
    }
    bool init(){
        if(bytes.size()<0x100||bytes.size()>128u*1024u*1024u||u16(bytes,0)!=0x5a4d)return false;
        const std::size_t p=u32(bytes,0x3c);if(p>bytes.size()-24||u32(bytes,p)!=0x4550||u16(bytes,p+4)!=0x8664)return false;
        const auto count=u16(bytes,p+6),optSize=u16(bytes,p+20);const auto opt=p+24;
        if(!count||count>96||optSize<144||opt+optSize>bytes.size()||u16(bytes,opt)!=0x20b||u32(bytes,opt+108)<4)return false;
        imageSize=u32(bytes,opt+56);if(imageSize<4096||imageSize>0x40000000)return false;
        const auto sect=opt+optSize;if(std::uint64_t(sect)+40u*count>bytes.size())return false;
        for(unsigned i=0;i<count;++i){auto o=sect+i*40;Section s{u32(bytes,o+12),u32(bytes,o+8),u32(bytes,o+20),u32(bytes,o+16),u32(bytes,o+36)&0xe0000000u};
            if(!s.size||s.rva<4096||std::uint64_t(s.rva)+s.size>imageSize||std::uint64_t(s.raw)+s.rawSize>bytes.size())return false;
            for(const auto& old:sections)if(s.rva<std::uint64_t(old.rva)+old.size&&old.rva<std::uint64_t(s.rva)+s.size)return false;
            sections.push_back(s);
        }
        const auto rva=u32(bytes,opt+112+24),size=u32(bytes,opt+112+28);
        if(!rva||!size||size%12||size/12>200000)return false;
        auto pdata=read(rva,size);if(pdata.size()!=size)return false;
        for(std::size_t i=0;i<pdata.size();i+=12){auto a=u32(pdata,i),b=u32(pdata,i+4);const auto* s=section(a,b>a?b-a:0);
            if(!a||b<=a||!s||!(s->role&0x20000000u)||!unwind.emplace(a,b).second)return false;
        }return true;
    }
};
inline constexpr auto count=std::size(signatures::functions);
inline constexpr auto groups=std::size(signatures::checks);
using Addresses=std::array<std::uint32_t,count>;
using Targets=std::array<std::uint32_t,groups>;
struct Result {Profile profile{};Addresses addresses{};};
using DigestFn=bool(*)(Bytes,Hash&);
inline bool matches(Bytes b,const signatures::Function& f,DigestFn digest){
    if(b.size()!=f.size)return false;
    std::vector<unsigned char> normalized(b.begin(),b.end());
    for(std::size_t i=0;i<f.refCount;++i){auto off=signatures::refs[f.firstRef+i].offset;std::fill_n(normalized.begin()+off,4,0);}
    for(std::size_t i=0;i<f.logCount;++i){auto off=signatures::logOffsets[f.firstLog+i];auto v=u32(b,off);if(!v||v>100000)return false;std::fill_n(normalized.begin()+off,4,0);}
    Hash hash{};return digest(normalized,hash)&&!std::memcmp(hash.data(),f.digest,hash.size());
}

inline bool shape(const Image& pe,std::uint32_t r,const signatures::Function& f){
    auto it=pe.unwind.lower_bound(r);
    if(it!=pe.unwind.begin()&&std::prev(it)->second>r)return false;
    for(std::size_t i=0;i<f.unwindCount;++i){const auto& u=signatures::unwind[f.firstUnwind+i];if(it==pe.unwind.end()||it->first!=r+u.begin||it->second!=r+u.end)return false;++it;}
    return it==pe.unwind.end()||it->first>=r+f.size;
}
inline bool references(const Image& pe,std::uint32_t r,const signatures::Function& f,Targets& targets){
    const auto body=pe.read(r,f.size);
    for(std::size_t i=0;i<f.refCount;++i){const auto& ref=signatures::refs[f.firstRef+i];const auto& check=signatures::checks[ref.group];
        const auto dest=std::int64_t(r)+ref.end+static_cast<std::int32_t>(u32(body,ref.offset));
        if(dest<=0||dest>=pe.imageSize)return false;
        const auto d=static_cast<std::uint32_t>(dest);const auto* s=pe.section(d);if(!s||s->role!=check.role)return false;
        if(check.size){auto b=pe.read(d,check.size);if(b.size()!=check.size||std::memcmp(b.data(),check.bytes,check.size))return false;}
        auto& prev=targets[ref.group];if(prev&&prev!=d)return false;
        if(!prev){for(std::size_t j=0;j<targets.size();++j)if(j!=ref.group&&targets[j]==d)return false;prev=d;}
    }return true;
}
inline bool resolve(Bytes bytes,const Hash& sha,Result& out,std::string& why,DigestFn digest){
    Image pe(bytes);if(!pe.init()){why="invalid PE or unwind table";return false;}
    Result result{};Targets targets{};
    // Full unwind-backed procedures first. Any is a tiny leaf accessor and is only
    // accepted after the OpenGesture/Tick references establish its shared g_now target.
    constexpr std::array<std::size_t,count> order{0,1,2,3,4,5,7,8,9,6};
    for(auto idx:order){const auto& f=signatures::functions[idx];std::uint32_t found=0;Targets foundTargets{};unsigned hits=0;
        auto tryAt=[&](std::uint32_t r){const auto b=pe.read(r,f.size);if(b.size()!=f.size||!shape(pe,r,f)||!matches(b,f,digest))return;
            if(idx==compat::Any){auto leaf=pe.read(r,16);if(leaf.size()!=16||!std::all_of(leaf.begin()+7,leaf.end(),[](auto v){return v==0xcc;}))return;}
            Targets candidate=targets;if(!references(pe,r,f,candidate))return;
            if(++hits==1){found=r;foundTargets=candidate;}
        };
        if(idx==compat::Any){for(const auto& s:pe.sections)if(s.role&0x20000000u){auto b=pe.read(s.rva,std::min(s.size,s.rawSize));for(std::size_t i=0;i+16<=b.size();++i)if(b[i]==0x8b&&b[i+1]==0x05&&b[i+6]==0xc3)tryAt(s.rva+static_cast<std::uint32_t>(i));}}
        else {const auto& first=signatures::unwind[f.firstUnwind];for(const auto& [r,end]:pe.unwind)if(end-r==first.end)tryAt(r);}
        if(hits!=1){why=std::string(f.name)+": "+std::to_string(hits)+" validated candidates";return false;}
        result.addresses[idx]=found;targets=foundTargets;
    }
    for(std::size_t i=0;i<groups;++i){const auto& c=signatures::checks[i];if(!targets[i]||(c.target>=0&&targets[i]!=result.addresses[static_cast<std::size_t>(c.target)])){why="cross-function target mismatch";return false;}}
    for(std::size_t i=0;i<count;++i)for(std::size_t j=i+1;j<count;++j){auto a=result.addresses[i],b=result.addresses[j];if(a<std::uint64_t(b)+signatures::functions[j].size&&b<std::uint64_t(a)+signatures::functions[i].size){why="overlapping procedures";return false;}}
    result.profile.sha=sha;result.profile.imageSize=pe.imageSize;
    for(std::size_t i=0;i<names.size();++i){auto& e=result.profile.entries[i];e.rva=result.addresses[i];auto b=pe.read(e.rva,e.bytes.size());if(b.size()!=e.bytes.size()){why="entry bytes unavailable";return false;}std::copy(b.begin(),b.end(),e.bytes.begin());}
    out=result;why.clear();return true;
}
}
