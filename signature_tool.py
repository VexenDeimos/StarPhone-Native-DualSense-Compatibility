import sys,pathlib,subprocess,re,struct,collections,json,argparse,hashlib
from calibrate import PE
from profile_tool import msf,records,resolve
names=['Gamepad::FeedGame','Kit::KeyCap','Ui::SetPadPrompts','Gfx::Disc','Gfx::Ring','Gamepad::OpenGesture','Gamepad::Any',"`anonymous namespace'::TogglePhone",'Stats::WeaponState',"`anonymous namespace'::Tick"]
keys=['feed','key','setPad','disc','ring','openGesture','any','toggle','weaponState','tick']
def procs(p):
 s=msf(p);d=s[3];pos=64;end=64+struct.unpack_from('<I',d,24)[0];out={}
 while pos<end:
  stream=struct.unpack_from('<H',d,pos+34)[0];symbytes=struct.unpack_from('<I',d,pos+36)[0];q=d.index(b'\0',pos+64,end);q=d.index(b'\0',q+1,end);pos=(q+4)&~3
  if stream==0xffff or not symbytes:continue
  for kind,rec in records(s[stream][:symbytes],4):
   if kind not in (0x110f,0x1110,0x1146,0x1147) or len(rec)<36:continue
   n=rec[35:].split(b'\0')[0].decode('ascii','replace')
   if n in names:
    off,seg=struct.unpack_from('<IH',rec,28);assert seg==1;assert n not in out;out[n]=(off+4096,struct.unpack_from('<I',rec,12)[0])
 return [out[n] for n in names]
def parse(pe,r,size):
 base=struct.unpack_from('<Q',pe.data,struct.unpack_from('<I',pe.data,0x3c)[0]+24+24)[0]
 s=subprocess.check_output(['llvm-objdump','-d',f'--start-address={base+r}',f'--stop-address={base+r+size}',str(pe.path)],text=True)
 body=pe.read(r,size);mask=bytearray(b'\xff'*size);refs=[];covered=0
 for l in s.splitlines():
  m=re.match(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)\s*(.*)$',l)
  if not m:continue
  addr=int(m[1],16)-base;bs=bytes.fromhex(m[2]);ins=m[3];off=addr-r
  assert off==covered and body[off:off+len(bs)]==bs,(l,off,covered);covered+=len(bs)
  dest=None
  if '%rip' in ins:
   z=re.search(r'#\s*0x([0-9a-f]+)',ins);assert z,l;dest=int(z[1],16)-base
  elif (z:=re.match(r'(?:callq|jmp|j\w+)\s+0x([0-9a-f]+)',ins)):
   d=int(z[1],16)-base
   if not r<=d<r+size:dest=d
  if dest is not None:
   disp=struct.pack('<i',dest-(addr+len(bs)));poss=[i for i in range(len(bs)-3) if bs[i:i+4]==disp];assert len(poss)==1,(l,poss)
   k=off+poss[0];mask[k:k+4]=b'\0'*4;refs.append((k,off+len(bs),dest))
 assert covered==size,(hex(r),covered,size)
 return body,mask,refs
# These immediate operands were independently checked against the exact upstream
# REX::INFO source lines in both reference commits. No other immediate is masked.
LOG_SLOTS={7:[313,546],9:[946,1321,1734,3092,3311,3686,3910,4331,4454,5291,5724,10624,11896,12951,13533,13639,14088]}
EXPECTED_HASHES=['2bdec8e7dfc29b280d95379bc91ecf1e13ea9229321be72f71d8c111e916618e','c22839760fcb9e957550f14bf1e2e2b5929e72ab0373f24bdd69d305e30a1bdd']
def section_role(pe,r):
 for name,start,vs,raw,sz,flags in pe.sections:
  if start<=r<start+vs:return flags&0xe0000000
 raise ValueError('Reference outside PE sections')
def generate(paths,out):
 ps=[PE(p) for p in paths]
 assert [hashlib.sha256(p.data).hexdigest() for p in ps]==EXPECTED_HASHES,'Only the two reviewed original builds are accepted by this generator'
 for p in ps:resolve(p.path,p.path.with_suffix('.pdb'))
 pr=[procs(p.path.with_suffix('.pdb')) for p in ps];data=[[parse(p,*rs) for rs in rr] for p,rr in zip(ps,pr)]
 groups={};reverse={};checks=[];refs_flat=[];functions=[];unwind=[];logs=[]
 for i,key in enumerate(keys):
  (a,mask,ar),(b,bmask,br)=[d[i] for d in data]
  assert len(a)==len(b) and mask==bmask and len(ar)==len(br)
  for off in LOG_SLOTS.get(i,[]):
   v,w=struct.unpack_from('<I',a,off)[0],struct.unpack_from('<I',b,off)[0];assert w-v==(1 if i==7 else 3) and 1<=v<100000
   assert mask[off:off+4]==b'\xff'*4;mask[off:off+4]=b'\0'*4
  assert bytes(x&z for x,z in zip(a,mask))==bytes(x&z for x,z in zip(b,mask)),key
  r,size=pr[0][i]; r2,size2=pr[1][i];assert size==size2
  uw=[(x-r,y-r) for x,y in ps[0].functions.items() if r<=x<r+size]
  uw2=[(x-r2,y-r2) for x,y in ps[1].functions.items() if r2<=x<r2+size]
  assert uw==uw2 and (i==6 or (uw and uw[0][0]==0)),key
  start_ref=len(refs_flat);start_uw=len(unwind);start_log=len(logs)
  for (off,end,dest),(o2,e2,d2) in zip(ar,br):
   assert (off,end)==(o2,e2)
   if dest not in groups:
    assert d2 not in reverse;groups[dest]=len(checks);reverse[d2]=dest
    role=section_role(ps[0],dest);assert role==section_role(ps[1],d2)
    try:
     sample=ps[0].read(dest,8); other=ps[1].read(d2,8)
    except ValueError:sample=other=b''
    if role&0x80000000 or sample!=other:sample=b''
    # Cross-link to the start of a reviewed function, if applicable.
    target=next((j for j,(rr,_) in enumerate(pr[0]) if rr==dest),-1)
    if target>=0:assert pr[1][target][0]==d2
    checks.append((role,sample,target))
   else:assert reverse.get(d2)==dest
   refs_flat.append((off,end,groups[dest]))
  unwind.extend(uw);logs.extend(LOG_SLOTS.get(i,[]));functions.append((key,a,mask,start_ref,len(ar),start_uw,len(uw),start_log,len(LOG_SLOTS.get(i,[]))))
 def lit(bs):return '\n'.join('    "'+''.join('\\x%02x'%v for v in bs[i:i+64])+'"' for i in range(0,len(bs),64))
 with out.open('w') as f:
  f.write('// Generated from two reviewed, matching PDB/DLL pairs; do not edit manually.\n#pragma once\n#include <cstdint>\n#include <cstddef>\nnamespace signatures {\nstruct Ref {uint32_t offset,end,group;};\nstruct Check {uint32_t role; const char* bytes; size_t size; int target;};\nstruct Range {uint32_t begin,end;};\nstruct Function {const char* name; const char* digest; uint32_t size,firstRef,refCount,firstUnwind,unwindCount,firstLog,logCount;};\n')
  for key,a,mask,*_ in functions:
   digest=hashlib.sha256(bytes(x&z for x,z in zip(a,mask))).digest()
   f.write(f'inline constexpr char {key}_digest[] =\n{lit(digest)};\n')
  f.write('inline constexpr Ref refs[] = {\n'+''.join(f'{{{o},{e},{g}}},\n' for o,e,g in refs_flat)+'};\n')
  f.write('inline constexpr Check checks[] = {\n'+''.join('{0x%08x,"%s",%d,%d},\n'%(role,''.join('\\x%02x'%v for v in sample),len(sample),target) for role,sample,target in checks)+'};\n')
  f.write('inline constexpr Range unwind[] = {\n'+''.join(f'{{{x},{y}}},\n' for x,y in unwind)+'};\n')
  f.write('inline constexpr uint32_t logOffsets[] = {'+','.join(map(str,logs))+'};\n')
  f.write('inline constexpr Function functions[] = {\n'+''.join(f'{{"{key}",{key}_digest,{len(a)},{sr},{nr},{su},{nu},{sl},{nl}}},\n' for key,a,m,sr,nr,su,nu,sl,nl in functions)+'};\n}\n')
 print(f'Generated {len(functions)} full procedure signatures, {len(refs_flat)} references, {len(checks)} target groups')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('reference_a',type=pathlib.Path);p.add_argument('reference_b',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,default=pathlib.Path('generated/signatures.h'));a=p.parse_args();generate([a.reference_a,a.reference_b],a.output)
