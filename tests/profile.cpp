#include "Profile.h"
#include "targets.h"
#include <cassert>
#include <fstream>
#include <sstream>
int main(){
    for(const auto& b:targets::builtins){
        auto path="profiles/"+compat::hashString(b.sha)+".targets";
        std::ifstream f(path);assert(f);compat::Profile p{};assert(compat::readProfile(f,b.sha,p));assert(p.imageSize==b.imageSize);
        for(size_t i=0;i<p.entries.size();++i){assert(p.entries[i].rva==b.entries[i].rva);assert(p.entries[i].bytes==b.entries[i].bytes);}
        std::ifstream raw(path);std::ostringstream ss;ss<<raw.rdbuf();auto text=ss.str();
        {std::istringstream s(text+"extra");assert(!compat::readProfile(s,b.sha,p));}
        {std::istringstream s(text.substr(0,text.size()-10));assert(!compat::readProfile(s,b.sha,p));}
        {auto wrong=b.sha;wrong[0]^=1;std::istringstream s(text);assert(!compat::readProfile(s,wrong,p));}
        {auto bad=text;auto i=bad.find("feed ");bad.replace(i+5,8,"ffffffff");std::istringstream s(bad);assert(!compat::readProfile(s,b.sha,p));}
        {auto bad=text;auto i=bad.find("key ");auto j=bad.find("feed ");bad.replace(i+4,8,bad.substr(j+5,8));std::istringstream s(bad);assert(!compat::readProfile(s,b.sha,p));}
    }
}
