#include "SFSE/SFSE.h"
#include <Windows.h>
#include <hidsdi.h>
#include <setupapi.h>
#include <bcrypt.h>
#include <Xinput.h>
#include <MinHook.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>
#include "Mapping.h"
#include "StartupDetection.h"
#include "GestureGate.h"
#include "Profile.h"
#include "targets.h"
#include "SignatureScan.h"
#undef ERROR

namespace {
using Feed = void(*)(std::uint32_t,float,float);
using SetPad = void(*)(bool);
enum class OpenMode : int { Off, HoldDpadDown, HoldView, LbRb, Sticks };
using OpenGesture = bool(*)(OpenMode);
using Any = std::uint32_t(*)();
using Toggle = void(*)(bool);
using WeaponState = int(*)();
// Canvas is opaque: never inspect its private layout. Helpers use the reviewed MSVC x64 ABI.
struct Canvas;
struct Rgb { std::uint8_t r,g,b; };
static_assert(sizeof(Rgb)==3);
using KeyCap = void(*)(Canvas&,int,int,int,int,const char*,float,int,int);
using Disc = void(*)(Canvas&,float,float,float,Rgb,float);
using Ring = void(*)(Canvas&,float,float,float,float,Rgb,float);
Feed originalFeed=nullptr;
OpenGesture originalOpenGesture=nullptr;
Any anyButtons=nullptr;
Toggle originalToggle=nullptr;
WeaponState weaponState=nullptr;
compat::GestureGate gestureGate;
SetPad originalSetPad=nullptr;
KeyCap originalKeyCap=nullptr;
Disc disc=nullptr;
Ring ring=nullptr;
std::atomic_bool padPrompts{false};
std::atomic_bool glyphReady{false};

bool sonyPresent() {
    GUID guid{}; HidD_GetHidGuid(&guid);
    HDEVINFO info=SetupDiGetClassDevsW(&guid,nullptr,nullptr,DIGCF_PRESENT|DIGCF_DEVICEINTERFACE);
    if(info==INVALID_HANDLE_VALUE) return false;
    bool found=false;
    for(DWORD i=0;;++i) {
        SP_DEVICE_INTERFACE_DATA data{}; data.cbSize=sizeof(data);
        if(!SetupDiEnumDeviceInterfaces(info,nullptr,&guid,i,&data)) break;
        DWORD n=0; SetupDiGetDeviceInterfaceDetailW(info,&data,nullptr,0,&n,nullptr);
        if(n<sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W)) continue;
        std::vector<std::uint8_t> storage(n);
        auto* detail=reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(storage.data());
        detail->cbSize=sizeof(*detail);
        if(!SetupDiGetDeviceInterfaceDetailW(info,&data,detail,n,nullptr,nullptr)) continue;
        HANDLE h=CreateFileW(detail->DevicePath,0,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,0,nullptr);
        if(h==INVALID_HANDLE_VALUE) continue;
        HIDD_ATTRIBUTES attr{}; attr.Size=sizeof(attr);
        bool match=HidD_GetAttributes(h,&attr) && attr.VendorID==0x054c && (attr.ProductID==0x0ce6 || attr.ProductID==0x0df2);
        CloseHandle(h);
        if(match){found=true;break;}
    }
    SetupDiDestroyDeviceInfoList(info);
    return found;
}
// Treat any XInput pad (including Steam Input/DSX virtual pad) as ambiguous.
bool xinputPresentOrUnknown() {
    using GetState=DWORD(WINAPI*)(DWORD,XINPUT_STATE*);
    for(auto name:{L"xinput1_4.dll",L"xinput1_3.dll",L"xinput9_1_0.dll"}) {
        HMODULE m=LoadLibraryExW(name,nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(!m) continue;
        auto get=reinterpret_cast<GetState>(GetProcAddress(m,"XInputGetState"));
        if(!get){FreeLibrary(m);continue;}
        bool active=false;
        for(DWORD i=0;i<4;++i){XINPUT_STATE s{}; auto rc=get(i,&s);if(rc!=ERROR_DEVICE_NOT_CONNECTED){active=true;break;}}
        FreeLibrary(m);return active;
    }
    return true;
}

bool shaBytes(compat::scan::Bytes bytes,compat::Hash& out) {
    if(bytes.empty()||bytes.size()>0xffffffffu)return false;
    BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_HASH_HANDLE h=nullptr;DWORD size=0,got=0;bool ok=false;
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return false;
    if(BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&size),sizeof(size),&got,0)>=0){
        std::vector<unsigned char> obj(size);
        if(BCryptCreateHash(alg,&h,obj.data(),size,nullptr,0,0)>=0){
            ok=BCryptHashData(h,const_cast<unsigned char*>(bytes.data()),static_cast<ULONG>(bytes.size()),0)>=0&&BCryptFinishHash(h,out.data(),static_cast<ULONG>(out.size()),0)>=0;
            BCryptDestroyHash(h);
        }
    }
    BCryptCloseAlgorithmProvider(alg,0);return ok;
}

// The identity check and scanner must see the same bounded file snapshot.
bool snapshot(const std::filesystem::path& path,std::vector<unsigned char>& bytes,compat::Hash& out) {
    std::error_code ec;const auto n=std::filesystem::file_size(path,ec);
    if(ec||n<4096||n>128u*1024u*1024u)return false;
    bytes.resize(static_cast<std::size_t>(n));std::ifstream f(path,std::ios::binary);
    if(!f.read(reinterpret_cast<char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()))||f.peek()!=std::char_traits<char>::eof()||f.bad())return false;
    return shaBytes(bytes,out);
}

// Unknown builds must match the entire reviewed procedures in live executable
// memory, not just their first 16 bytes. Check each page before reading it.
bool mappedCodeEquals(HMODULE mod,std::uint32_t rva,compat::scan::Bytes expected){
    if(expected.empty())return false;
    auto* p=reinterpret_cast<const unsigned char*>(mod)+rva;std::size_t done=0;
    while(done<expected.size()){
        MEMORY_BASIC_INFORMATION mbi{};if(!VirtualQuery(p+done,&mbi,sizeof(mbi))||mbi.State!=MEM_COMMIT||mbi.Type!=MEM_IMAGE||mbi.AllocationBase!=mod||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS)))return false;
        const DWORD readableExec=PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY;
        if(!(mbi.Protect&readableExec))return false;
        const auto regionEnd=reinterpret_cast<std::uintptr_t>(mbi.BaseAddress)+mbi.RegionSize;
        const auto cursor=reinterpret_cast<std::uintptr_t>(p+done);if(regionEnd<=cursor)return false;
        const auto chunk=std::min(expected.size()-done,static_cast<std::size_t>(regionEnd-cursor));
        if(std::memcmp(p+done,expected.data()+done,chunk))return false;
        done+=chunk;
    }return true;
}
bool mappedSignatureGroup(HMODULE mod,const std::vector<unsigned char>& bytes,const compat::scan::Result& found){
    compat::scan::Image pe(bytes);if(!pe.init())return false;
    for(std::size_t i=0;i<found.addresses.size();++i){const auto r=found.addresses[i];const auto& f=signatures::functions[i];
        if(!mappedCodeEquals(mod,r,pe.read(r,f.size)))return false;
        for(std::size_t j=0;j<f.unwindCount;++j){const auto& u=signatures::unwind[f.firstUnwind+j];DWORD64 base=0;
            auto* entry=RtlLookupFunctionEntry(reinterpret_cast<DWORD64>(mod)+r+u.begin,&base,nullptr);
            if(!entry||base!=reinterpret_cast<DWORD64>(mod)||entry->BeginAddress!=r+u.begin||entry->EndAddress!=r+u.end)return false;
        }
        if(i==compat::Any){DWORD64 base=0;if(RtlLookupFunctionEntry(reinterpret_cast<DWORD64>(mod)+r,&base,nullptr))return false;}
    }return true;
}

bool selectProfile(const compat::Hash& sha,compat::Profile& out) {
    for(const auto& p:targets::builtins)if(p.sha==sha){out=p;REX::INFO("StarPhone compatibility: matched built-in profile {}",compat::hashString(sha));return true;}
    const auto path=std::filesystem::path("Data")/"SFSE"/"Plugins"/"SAD_StarPhoneCompatibility"/(compat::hashString(sha)+".targets");
    std::error_code ec;auto size=std::filesystem::file_size(path,ec);
    if(ec||size==0||size>4096)return false;
    std::ifstream f(path,std::ios::binary);
    if(!f||!compat::readProfile(f,sha,out))return false;
    REX::INFO("StarPhone compatibility: matched external profile {}",compat::hashString(sha));return true;
}
void* checked(HMODULE mod,const compat::Profile& profile,compat::Index index) {
    const auto& e=profile.entries[index];
    if(!e.rva || e.rva>=profile.imageSize || profile.imageSize-e.rva<e.bytes.size())return nullptr;
    auto* p=reinterpret_cast<unsigned char*>(mod)+e.rva;
    MEMORY_BASIC_INFORMATION mbi{};
    if(!VirtualQuery(p,&mbi,sizeof(mbi))||mbi.State!=MEM_COMMIT||mbi.AllocationBase!=mod || (mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS)))return nullptr;
    const DWORD executable=PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY;
    if(!(mbi.Protect&executable))return nullptr;
    auto end=reinterpret_cast<std::uintptr_t>(mbi.BaseAddress)+mbi.RegionSize;
    if(end-reinterpret_cast<std::uintptr_t>(p)<e.bytes.size()||std::memcmp(p,e.bytes.data(),e.bytes.size()))return nullptr;
    // The leaf Any accessor has no unwind entry. All other reviewed targets must be function starts.
    if(index==compat::Any){if(p[0]!=0x8b||p[1]!=0x05||p[6]!=0xc3)return nullptr;}
    else {DWORD64 base=0;auto* fn=RtlLookupFunctionEntry(reinterpret_cast<DWORD64>(p),&base,nullptr);
        if(!fn||base!=reinterpret_cast<DWORD64>(mod)||fn->BeginAddress!=e.rva||fn->EndAddress<=e.rva||fn->EndAddress>profile.imageSize)return nullptr;}
    return p;
}
void feedHook(std::uint32_t code,float value,float held) {
    // Session is intentionally exclusive native DS; do not hot-swap controller families in this preview.
    const auto mapped=compat::map(code);
    if(mapped) originalFeed(mapped,value,held);
}
std::uint64_t nowMs() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}
bool openGestureHook(OpenMode mode) {
    const bool original = originalOpenGesture(mode);
    if (mode != OpenMode::HoldDpadDown) { gestureGate.reset(); return original; }
    if (!original && gestureGate.state == compat::GestureGate::State::Idle) return false;
    const auto previous = gestureGate.state;
    const bool ready = gestureGate.update(original, anyButtons(), weaponState(), nowMs());
    if (original && gestureGate.state == compat::GestureGate::State::Armed)
        REX::INFO("StarPhone compatibility: normal D-pad hold forwarded; tracking holster transition");
    if (!original && ready && previous == compat::GestureGate::State::Settling)
        REX::INFO("StarPhone compatibility: holster settle complete; forwarding opening intent through Tick");
    return ready;
}
void toggleHook(bool afterHolster) {
    if (afterHolster && gestureGate.state == compat::GestureGate::State::Armed) {
        if (gestureGate.deferAfterHolster(anyButtons(), weaponState(), nowMs())) {
            REX::INFO("StarPhone compatibility: holster continuation deferred or cancelled; state {}", static_cast<int>(gestureGate.state));
            return;
        }
    } else if (!afterHolster && gestureGate.state == compat::GestureGate::State::Settling) {
        // A separate keyboard/user toggle wins over the pending controller request.
        gestureGate.reset();
    }
    originalToggle(afterHolster);
}
void setPadHook(bool pad) {
    padPrompts.store(pad,std::memory_order_relaxed);
    originalSetPad(pad);
}
void line(Canvas& c,float x0,float y0,float x1,float y1,float width,Rgb ink) {
    const auto n=std::max(1,int(std::ceil(std::hypot(x1-x0,y1-y0)*2)));
    for(int i=0;i<=n;++i){float t=float(i)/float(n);disc(c,x0+(x1-x0)*t,y0+(y1-y0)*t,width*0.5f,ink,1.f);}
}
void keyCapHook(Canvas& c,int x,int y,int w,int h,const char* key,float px,int dx,int dy) {
    if(!glyphReady.load(std::memory_order_acquire)||!padPrompts.load(std::memory_order_relaxed)||!key||!key[0]||key[1]||h<8||h>256||w<1||w>4096){originalKeyCap(c,x,y,w,h,key,px,dx,dy);return;}
    char k=key[0]; if(k!='A'&&k!='B'&&k!='X'&&k!='Y'){originalKeyCap(c,x,y,w,h,key,px,dx,dy);return;}
    float cx=float(x)+float(w)*.5f,cy=float(y)+float(h)*.5f,r=float(h)*.5f-1.f,s=r*.49f,t=std::max(1.f,r*.14f);
    const Rgb dark{52,62,73},edge{170,181,193},ink{245,245,245};
    disc(c,cx,cy,r,dark,1.f);ring(c,cx,cy,r,t*.75f,edge,1.f);
    if(k=='A'){line(c,cx-s,cy-s,cx+s,cy+s,t,ink);line(c,cx+s,cy-s,cx-s,cy+s,t,ink);}
    else if(k=='B'){ring(c,cx,cy,s,t,ink,1.f);}
    else if(k=='X'){line(c,cx-s,cy-s,cx+s,cy-s,t,ink);line(c,cx+s,cy-s,cx+s,cy+s,t,ink);line(c,cx+s,cy+s,cx-s,cy+s,t,ink);line(c,cx-s,cy+s,cx-s,cy-s,t,ink);}
    else {line(c,cx,cy-s,cx+s,cy+s,t,ink);line(c,cx+s,cy+s,cx-s,cy+s,t,ink);line(c,cx-s,cy+s,cx,cy-s,t,ink);}
}

template<class F> bool create(void* address,F detour,F& original) {
    return address&&MH_CreateHook(address,reinterpret_cast<void*>(detour),reinterpret_cast<void**>(&original))==MH_OK;
}
void install(HMODULE mod) {
    wchar_t path[32768]{}; auto len=GetModuleFileNameW(mod,path,32768);
    compat::Hash sha{};compat::Profile profile{};std::vector<unsigned char> bytes;
    if(!len||len>=32768||!snapshot(path,bytes,sha)){REX::WARN("StarPhone compatibility: could not read/hash PhoneTest.dll; no hooks installed");return;}
    #ifdef SAD_SIGNATURE_SCAN_TEST
    REX::INFO("StarPhone compatibility: DEVELOPMENT TEST MODE; forcing automatic signature scan");
    const bool exactProfile=false;
#else
    const bool exactProfile=selectProfile(sha,profile);
#endif
    compat::scan::Result scanned{};
    if(!exactProfile){
        REX::INFO("StarPhone compatibility: unknown SHA256 {}; trying conservative signature fallback",compat::hashString(sha));
        std::string reason;if(!compat::scan::resolve(bytes,sha,scanned,reason,&shaBytes)){
            REX::WARN("StarPhone compatibility: automatic signature match rejected: {}; no hooks installed",reason);return;
        }
        profile=scanned.profile;
    }
    auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(mod);
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<0||dos->e_lfanew>4096)return;
    auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(reinterpret_cast<const unsigned char*>(mod)+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||nt->OptionalHeader.SizeOfImage!=profile.imageSize){REX::WARN("StarPhone compatibility: mapped image mismatch; inactive");return;}
    if(!exactProfile){
        if(!mappedSignatureGroup(mod,bytes,scanned)){REX::WARN("StarPhone compatibility: scanned procedures differ in mapped image; no hooks installed");return;}
        REX::INFO("StarPhone compatibility: automatic signature match validated (10 procedures, 998 references); checking hook entry points");
    }
    auto feed=checked(mod,profile,compat::Feed);auto key=checked(mod,profile,compat::Key);auto set=checked(mod,profile,compat::SetPad);
    disc=reinterpret_cast<Disc>(checked(mod,profile,compat::Disc));ring=reinterpret_cast<Ring>(checked(mod,profile,compat::Ring));
    auto gesture=checked(mod,profile,compat::OpenGesture);auto toggle=checked(mod,profile,compat::Toggle);
    anyButtons=reinterpret_cast<Any>(checked(mod,profile,compat::Any));weaponState=reinterpret_cast<WeaponState>(checked(mod,profile,compat::WeaponState));
    // Input normalization without the known-good holster guard reintroduces the v0.1.0 bug.
    if(!feed||!gesture||!toggle||!anyButtons||!weaponState){REX::WARN("StarPhone compatibility: input/holster group not verified; inactive");return;}
    auto status=MH_Initialize();if(status!=MH_OK&&status!=MH_ERROR_ALREADY_INITIALIZED){REX::ERROR("StarPhone compatibility: MinHook initialization failed");return;}
    if(!create(feed,&feedHook,originalFeed)){REX::ERROR("StarPhone compatibility: input hook creation failed");return;}
    if(!create(gesture,&openGestureHook,originalOpenGesture)){MH_RemoveHook(feed);REX::ERROR("StarPhone compatibility: gesture hook creation failed");return;}
    if(!create(toggle,&toggleHook,originalToggle)){MH_RemoveHook(gesture);MH_RemoveHook(feed);REX::ERROR("StarPhone compatibility: toggle hook creation failed");return;}
    if(MH_QueueEnableHook(feed)!=MH_OK||MH_QueueEnableHook(gesture)!=MH_OK||MH_QueueEnableHook(toggle)!=MH_OK||MH_ApplyQueued()!=MH_OK){
        MH_DisableHook(feed);MH_DisableHook(gesture);MH_DisableHook(toggle);MH_RemoveHook(feed);MH_RemoveHook(gesture);MH_RemoveHook(toggle);
        REX::ERROR("StarPhone compatibility: input/holster hook group enable failed; inactive");return;
    }
    REX::INFO("StarPhone compatibility: native DualSense input hook ACTIVE (session mode)");
    REX::INFO("StarPhone compatibility: hold-to-open holster guard ACTIVE");
    if(!key||!set||!disc||!ring){REX::WARN("StarPhone compatibility: glyph addresses unavailable; input-only");return;}
    if(!create(set,&setPadHook,originalSetPad)){REX::WARN("StarPhone compatibility: prompt-mode hook failed; input-only");return;}
    if(!create(key,&keyCapHook,originalKeyCap)){MH_RemoveHook(set);REX::WARN("StarPhone compatibility: glyph hook failed; input-only");return;}
    if(MH_EnableHook(set)!=MH_OK){MH_RemoveHook(set);MH_RemoveHook(key);REX::WARN("StarPhone compatibility: prompt-mode enable failed; input-only");return;}
    if(MH_EnableHook(key)!=MH_OK){MH_DisableHook(set);MH_RemoveHook(set);MH_RemoveHook(key);REX::WARN("StarPhone compatibility: glyph enable failed; input-only");return;}
    glyphReady.store(true,std::memory_order_release);
    REX::INFO("StarPhone compatibility: monochrome DualSense glyph hook ACTIVE");
}
compat::StartupDetection startupDetection;
unsigned seenStartupStages=0;
void message(SFSE::MessagingInterface::Message* msg) {
    if(!msg||startupDetection.finished)return;
    using M=SFSE::MessagingInterface;
    unsigned stage=0;
    const char* name=nullptr;
    switch(msg->type){
        case M::kPostLoad: stage=1;name="PostLoad";break;
        case M::kPostPostLoad: stage=2;name="PostPostLoad";break;
        case M::kPostDataLoad: stage=4;name="PostDataLoad";break;
        case M::kPostPostDataLoad: stage=8;name="PostPostDataLoad";break;
        default:return;
    }
    if(seenStartupStages&stage)return;
    seenStartupStages|=stage;
    try{
        auto mod=GetModuleHandleW(L"PhoneTest.dll");
        if(!mod){startupDetection.finished=true;REX::WARN("StarPhone compatibility: PhoneTest.dll absent; inactive");return;}
        const bool sony=sonyPresent(),xbox=xinputPresentOrUnknown();
        const auto decision=startupDetection.observe(sony,xbox,stage==8);
        REX::INFO("StarPhone compatibility: controller detection stage={} attempt={} Sony={} XInput-present-or-unknown={}",name,startupDetection.attempts,sony,xbox);
        switch(decision){
            case compat::StartupDecision::Wait:
                REX::INFO("StarPhone compatibility: no native controller detected yet; retry at next SFSE startup stage");return;
            case compat::StartupDecision::InstallNative: install(mod);return;
            case compat::StartupDecision::Passthrough:
                REX::INFO("StarPhone compatibility: passthrough (no hooks installed); restart when changing controller family");return;
            default:return;
        }
    }catch(...){startupDetection.finished=true;REX::ERROR("StarPhone compatibility: setup exception; no retry");}
}
}
SFSE_PLUGIN_LOAD(const SFSE::LoadInterface* sfse) {
    SFSE::Init(sfse);
    if(const auto* m=SFSE::GetMessagingInterface();!m||!m->RegisterListener(message)){REX::ERROR("StarPhone compatibility: listener unavailable");}
    return true;
}
