#!/usr/bin/env python3
"""PE reader used by profile_tool.py. The old header-generating calibrator has been retired."""
import argparse, ctypes as C, hashlib, pathlib, struct, sys

NAMES = {'feed':('Gamepad','FeedGame'), 'key':('Kit','KeyCap'), 'setPad':('Ui','SetPadPrompts'), 'disc':('Gfx','Disc'), 'ring':('Gfx','Ring'), 'openGesture':('Gamepad','OpenGesture'), 'any':('Gamepad','Any'), 'toggle':("`anonymous namespace'",'TogglePhone'), 'weaponState':('Stats','WeaponState')}

class PE:
    def __init__(self,path):
        self.path=path; self.data=path.read_bytes(); d=self.data
        if d[:2]!=b'MZ': raise ValueError('Not a PE file: '+str(path))
        pe=struct.unpack_from('<I',d,0x3c)[0]
        if d[pe:pe+4]!=b'PE\0\0': raise ValueError('Bad PE signature')
        machine,n,*_,opt_size,_=struct.unpack_from('<HHIIIHH',d,pe+4)
        opt=pe+24
        if machine!=0x8664 or struct.unpack_from('<H',d,opt)[0]!=0x20b: raise ValueError('Expected x64 PE32+ DLL')
        self.image_size=struct.unpack_from('<I',d,opt+56)[0]
        self.sections=[]
        for i in range(n):
            off=opt+opt_size+i*40
            name=d[off:off+8].split(b'\0')[0]; vs,rva,sz,raw=struct.unpack_from('<IIII',d,off+8)
            flags=struct.unpack_from('<I',d,off+36)[0]
            if raw+sz>len(d): raise ValueError('Truncated PE section')
            self.sections.append((name,rva,vs,raw,sz,flags))
        if struct.unpack_from('<I',d,opt+108)[0]<4: raise ValueError('No exception directory')
        rva,sz=struct.unpack_from('<II',d,opt+112+3*8)
        if not rva or not sz or sz%12: raise ValueError('Missing x64 runtime function directory')
        self.functions={}
        blob=self.read(rva,sz)
        for begin,end,_ in struct.iter_unpack('<III',blob):
            if 0<begin<end<=self.image_size: self.functions[begin]=end
    def read(self,rva,size):
        for _,start,vs,raw,sz,_ in self.sections:
            if start<=rva and rva-start+size<=sz:
                pos=raw+rva-start;return self.data[pos:pos+size]
        raise ValueError(f'RVA {rva:X} not backed by file data')
    def executable(self,rva,size):
        return any(flags&0x20000000 and start<=rva and rva-start+size<=min(vs or sz,sz) for _,start,vs,raw,sz,flags in self.sections)
    def body(self,rva):
        end=self.functions.get(rva,0);size=end-rva
        if size<16 or size>65536 or not self.executable(rva,size): raise ValueError(f'Unverified function boundary at {rva:X}')
        return self.read(rva,size)
    def matching(self,body):
        result=[]
        for _,start,vs,raw,sz,flags in self.sections:
            if not flags&0x20000000: continue
            blob=self.data[raw:raw+min(vs or sz,sz)]; p=blob.find(body)
            while p>=0:
                rva=start+p
                if self.functions.get(rva)==rva+len(body):result.append(rva)
                p=blob.find(body,p+1)
        return result


if __name__=="__main__":
    print("Use profile_tool.py instead; existing built-in profiles are pre-calibrated.",file=sys.stderr)
    sys.exit(1)
