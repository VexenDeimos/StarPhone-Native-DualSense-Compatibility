#include "GestureGate.h"
#include <cassert>
int main(){
    using G=compat::GestureGate; G g;
    assert(!g.update(false,2,3,0)); // short press
    assert(!g.update(false,0,3,100));
    assert(g.update(true,2,0,500)); assert(g.state==G::State::Idle); // already holstered
    assert(g.update(true,2,3,1000)); // starts upstream holstering while still held
    assert(g.state==G::State::Armed);
    assert(g.deferAfterHolster(2,0,1500));
    assert(!g.update(false,2,0,1999)); assert(g.update(false,2,0,2000)); // no release needed
    assert(!g.update(false,2,0,2100));
    assert(g.update(true,2,3,3000)); assert(g.deferAfterHolster(2,0,3500));
    assert(!g.update(false,0,0,3700)); assert(!g.update(false,0,0,4199));
    assert(g.update(false,0,0,4200)); // early release extends settle
    assert(g.update(true,2,3,5000)); assert(g.deferAfterHolster(0,0,5500));
    assert(!g.update(false,0,0,5999)); assert(g.update(false,0,0,6000)); // release during holster
    assert(g.update(true,2,3,7000)); assert(g.deferAfterHolster(0,0,7500));
    assert(!g.update(false,0,3,7600)); assert(!g.update(false,0,0,8500)); // redraw cancels
    assert(g.update(true,2,3,9000)); assert(g.deferAfterHolster(0,0,9500));
    assert(!g.update(false,0x2000,0,9600)); assert(!g.update(false,0,0,10500)); // other button cancels
    assert(g.update(true,2,3,11000)); assert(g.deferAfterHolster(0,0,11500));
    assert(!g.update(false,2,0,11600)); assert(!g.update(false,0,0,12500)); // new press cancels
    assert(g.update(true,2,3,13000)); assert(!g.update(false,2,3,18000));
    assert(!g.deferAfterHolster(2,0,18001)); // expired request not intercepted
    assert(g.update(true,2,3,19000)); assert(g.deferAfterHolster(2,3,19500));
    assert(g.state==G::State::Idle); // upstream stale away flag must not open
    assert(g.update(true,2,3,20000)); assert(g.deferAfterHolster(2,0,20500));
    g.reset(); assert(!g.update(false,2,0,22000));
    assert(!g.deferAfterHolster(0,0,23000)); // keyboard continuation unchanged
}
