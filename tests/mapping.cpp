#include "Mapping.h"
#include <array>
#include <utility>
constexpr std::pair<unsigned,unsigned> cases[] = {{0x10,1},{0x40,2},{0x80,4},{0x20,8},{8,0x10},{2,0x40},{4,0x80},{0x400,0x100},{0x800,0x200},{0x4000,0x1000},{0x2000,0x2000},{0x8000,0x4000},{0x1000,0x8000},{9,9},{10,10},{0,0},{11,0},{12,0},{0x200000,0}};
static_assert([]{for(auto [a,b]: cases) if(compat::map(a)!=b) return false;return true;}());
int main(){}
