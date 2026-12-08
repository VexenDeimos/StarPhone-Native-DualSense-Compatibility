#include "SignatureScan.h"
#include <fstream>
#include <iostream>
#include <cassert>
#include <iterator>
#include <filesystem>
#include <openssl/sha.h>
using namespace compat;
bool digest(scan::Bytes b,Hash& out){return SHA256(b.data(),b.size(),out.data())!=nullptr;}
int main(int argc,char** argv){
    if(argc<2)return 2;
    for(int i=1;i<argc;++i){std::ifstream f(argv[i],std::ios::binary);std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(f)),{});assert(!bytes.empty());
        scan::Result r{};std::string why;
        if(!scan::resolve(bytes,{},r,why,&digest)){std::cerr<<argv[i]<<": "<<why<<'\n';return 1;}
        std::cout<<argv[i]<<": PASS";for(auto a:r.addresses)std::cout<<" "<<std::hex<<a;std::cout<<'\n';
        scan::Image pe(bytes);assert(pe.init());
        // Corrupt a real opcode in FeedGame (not a masked displacement) and reject.
        const auto* s=pe.section(r.addresses[0]);assert(s);auto offset=s->raw+r.addresses[0]-s->rva;auto old=bytes[offset];bytes[offset]^=0x01;
        scan::Result bad{};assert(!scan::resolve(bytes,{},bad,why,&digest));bytes[offset]=old;
        // Redirect Any's RIP-relative pointer to another writable address: alias checks must reject.
        s=pe.section(r.addresses[6]);assert(s);offset=s->raw+r.addresses[6]-s->rva+2;old=bytes[offset];bytes[offset]^=0x04;
        assert(!scan::resolve(bytes,{},bad,why,&digest));bytes[offset]=old;
        // Change Tick's first opcode: no automatic hooks if the caller cannot be verified.
        s=pe.section(r.addresses[9]);assert(s);offset=s->raw+r.addresses[9]-s->rva;old=bytes[offset];bytes[offset]^=1;
        assert(!scan::resolve(bytes,{},bad,why,&digest));bytes[offset]=old;
        // Duplicate the leaf accessor into unused executable padding, preserving its RIP target.
        // Ambiguity must reject even though both candidates individually look valid.
        auto original=pe.read(r.addresses[6],16);const auto target=std::int64_t(r.addresses[6])+6+static_cast<std::int32_t>(scan::u32(original,2));
        std::uint32_t duplicate=0;
        for(const auto& sec:pe.sections){if(!(sec.role&0x20000000u))continue;auto code=pe.read(sec.rva,std::min(sec.size,sec.rawSize));
            for(std::size_t j=0;j+16<=code.size();++j){auto candidate=sec.rva+static_cast<std::uint32_t>(j);if(!scan::shape(pe,candidate,signatures::functions[6]))continue;
                if(std::all_of(code.begin()+j,code.begin()+j+16,[](auto v){return v==0xcc;})){duplicate=candidate;break;}}
            if(duplicate)break;
        }
        assert(duplicate);s=pe.section(duplicate);assert(s);offset=s->raw+duplicate-s->rva;std::array<unsigned char,16> padding{};std::copy_n(bytes.begin()+offset,16,padding.begin());
        std::copy(original.begin(),original.end(),bytes.begin()+offset);auto displacement=static_cast<std::uint32_t>(target-duplicate-6);
        for(unsigned j=0;j<4;++j)bytes[offset+2+j]=static_cast<unsigned char>(displacement>>(8*j));
        assert(!scan::resolve(bytes,{},bad,why,&digest));assert(why.find("any: 2")!=std::string::npos);std::copy(padding.begin(),padding.end(),bytes.begin()+offset);
        // Truncation and invalid header.
        assert(!scan::resolve(std::span<const unsigned char>(bytes).first(64),{},bad,why,&digest));
        std::cout<<"Mutation, ambiguity and truncation rejection PASS\n";
    }
}
