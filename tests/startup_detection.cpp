#include "StartupDetection.h"
using namespace compat;
constexpr bool late(){ StartupDetection s; return s.observe(false,false,false)==StartupDecision::Wait && s.observe(false,false,false)==StartupDecision::Wait && s.observe(true,false,false)==StartupDecision::InstallNative && s.observe(true,false,true)==StartupDecision::Ignore; }
constexpr bool xbox(){ StartupDetection s; return s.observe(true,true,false)==StartupDecision::Passthrough && s.observe(true,false,true)==StartupDecision::Ignore; }
constexpr bool none(){ StartupDetection s; return s.observe(false,false,false)==StartupDecision::Wait && s.observe(false,false,true)==StartupDecision::Passthrough && s.observe(true,false,true)==StartupDecision::Ignore; }
constexpr bool immediate(){ StartupDetection s; return s.observe(true,false,false)==StartupDecision::InstallNative && s.observe(false,false,true)==StartupDecision::Ignore; }
constexpr bool limit(){ StartupDetection s; for(int i=0;i<3;i++)if(s.observe(false,false,false)!=StartupDecision::Wait)return false; return s.observe(false,false,false)==StartupDecision::Passthrough; }
constexpr bool laterXbox(){ StartupDetection s; return s.observe(false,false,false)==StartupDecision::Wait && s.observe(false,true,false)==StartupDecision::Passthrough && s.observe(true,false,true)==StartupDecision::Ignore; }
static_assert(late()&&xbox()&&none()&&immediate()&&limit()&&laterXbox());
int main(){}
