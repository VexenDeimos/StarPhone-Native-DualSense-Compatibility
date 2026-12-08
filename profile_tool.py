#!/usr/bin/env python3
"""Offline version-profile builder for original PhoneTest DLL + matching full PDB.
Uses MSF 7/CodeView records, not guessed prologue patterns. No process memory access.
Review upstream source/ABI before approving any profile for distribution.
"""
import argparse, hashlib, pathlib, struct, sys
from calibrate import PE

SYMBOLS = {
 'feed': '?FeedGame@Gamepad@@YAXIMM@Z',
 'key': '?KeyCap@Kit@@YAXAEAUCanvas@Gfx@@HHHHPEBDMHH@Z',
 'setPad': '?SetPadPrompts@Ui@@YAX_N@Z',
 'disc': '?Disc@Gfx@@YAXAEAUCanvas@1@MMMURgb@1@M@Z',
 'ring': '?Ring@Gfx@@YAXAEAUCanvas@1@MMMMURgb@1@M@Z',
 'openGesture': '?OpenGesture@Gamepad@@YA_NW4Open@1@@Z',
 'any': '?Any@Gamepad@@YAIXZ',
 'toggle': "`anonymous namespace'::TogglePhone",
 'weaponState': '?WeaponState@Stats@@YAHXZ',
}

def msf(path):
 d=path.read_bytes()
 if not d.startswith(b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0'): raise ValueError('Expected full MSF 7 PDB')
 bs,_,nb,ds,_,bm=struct.unpack_from('<6I',d,32)
 if bs not in (512,1024,2048,4096,8192,16384,32768) or nb*bs>len(d): raise ValueError('Invalid MSF dimensions')
 def pages(ids):
  if any(i>=nb for i in ids): raise ValueError('Bad MSF page')
  return b''.join(d[i*bs:(i+1)*bs] for i in ids)
 count=(ds+bs-1)//bs
 if count*4>bs: raise ValueError('Unsupported multi-page directory map')
 dr=pages(struct.unpack_from('<'+'I'*count,d,bm*bs))[:ds]
 n=struct.unpack_from('<I',dr)[0]; sizes=struct.unpack_from('<'+'I'*n,dr,4); pos=4+4*n; streams=[]
 for size in sizes:
  if size==0xffffffff: streams.append(b'');continue
  count=(size+bs-1)//bs; ids=struct.unpack_from('<'+'I'*count,dr,pos);pos+=4*count;streams.append(pages(ids)[:size])
 return streams

def records(blob,start=0):
 pos=start
 while pos+4<=len(blob):
  length,kind=struct.unpack_from('<HH',blob,pos)
  if length<2 or pos+2+length>len(blob): raise ValueError('Invalid CodeView record')
  yield kind,blob[pos+4:pos+2+length]
  pos+=length+2
 if pos!=len(blob): raise ValueError('Trailing CodeView bytes')

def resolve(dll,pdb):
 pe=PE(dll);d=pe.data; hdr=struct.unpack_from('<I',d,0x3c)[0]+24
 debug,sz=struct.unpack_from('<II',d,hdr+112+6*8)
 ids=[]
 for entry in struct.iter_unpack('<IIHHIIII',pe.read(debug,sz)):
  if entry[4]==2:
   cv=pe.read(entry[6],entry[5]);
   if cv.startswith(b'RSDS'): ids.append((cv[4:20],struct.unpack_from('<I',cv,20)[0]))
 streams=msf(pdb); info=streams[1]; age=struct.unpack_from('<I',info,8)[0]
 if ids!=[(info[12:28],age)]: raise ValueError('PDB GUID/age does not match DLL')
 dbi=streams[3]; sym=struct.unpack_from('<H',dbi,20)[0]; modsize=struct.unpack_from('<I',dbi,24)[0]
 if struct.unpack_from('<I',dbi,8)[0]!=age: raise ValueError('DBI age mismatch')
 hits={k:set() for k in SYMBOLS}; proc_sizes=set()
 for kind,rec in records(streams[sym]):
  if kind!=0x110e or len(rec)<11:continue
  flags,off,seg=struct.unpack_from('<IIH',rec);name=rec[10:].split(b'\0')[0].decode('ascii','replace')
  for k,v in SYMBOLS.items():
   if k!='toggle' and name==v and flags&2: hits[k].add((seg,off))
 pos=64;end=64+modsize
 while pos<end:
  if pos+64>end:raise ValueError('Bad DBI module')
  stream=struct.unpack_from('<H',dbi,pos+34)[0]; symbytes=struct.unpack_from('<I',dbi,pos+36)[0]
  q=dbi.index(b'\0',pos+64,end);q=dbi.index(b'\0',q+1,end);pos=(q+4)&~3
  if stream==0xffff or not symbytes:continue
  blob=streams[stream][:symbytes]
  if len(blob)!=symbytes or blob[:4]!=b'\x04\0\0\0':raise ValueError('Bad module symbol stream')
  for kind,rec in records(blob,4):
   if kind not in (0x110f,0x1110,0x1146,0x1147) or len(rec)<36:continue
   if rec[35:].split(b'\0')[0].decode('ascii','replace')!=SYMBOLS['toggle']:continue
   off,seg=struct.unpack_from('<IH',rec,28); hits['toggle'].add((seg,off));proc_sizes.add(struct.unpack_from('<I',rec,12)[0])
 entries={}
 for k,v in hits.items():
  if len(v)!=1:raise ValueError(f'{k}: missing/ambiguous symbol ({len(v)})')
  seg,off=next(iter(v));
  if not 1<=seg<=len(pe.sections):raise ValueError('Invalid symbol segment')
  rva=pe.sections[seg-1][1]+off
  if k=='any':
   body=pe.read(rva,16)
   if not pe.executable(rva,16) or body[:2]!=b'\x8b\x05' or body[6:]!=b'\xc3'+b'\xcc'*9:raise ValueError('Unexpected Any leaf accessor')
  else:body=pe.body(rva)
  if k=='toggle' and proc_sizes!={len(body)}:raise ValueError('TogglePhone size disagrees with unwind boundary')
  entries[k]=(rva,pe.read(rva,16));print(f'{k}: 0x{rva:08X} ({len(body)} bytes)')
 if len({r for r,_ in entries.values()})!=len(entries):raise ValueError('Duplicate entry addresses')
 # Known calling relationship: TogglePhone must directly call WeaponState.
 body=pe.body(entries['toggle'][0]); r=entries['toggle'][0]
 if not any(b==0xe8 and i+5<=len(body) and r+i+5+struct.unpack_from('<i',body,i+1)[0]==entries['weaponState'][0] for i,b in enumerate(body)):raise ValueError('Expected TogglePhone -> WeaponState call absent')
 return pe.image_size,hashlib.sha256(d).hexdigest(),entries

def profile(size,digest,entries):
 return 'SADSP_PROFILE_V1\n'+digest+'\n'+f'{size:08x}\n'+''.join(f'{k} {r:08x} {b.hex()}\n' for k,(r,b) in entries.items())

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--reference',required=True,type=pathlib.Path);p.add_argument('--pdb',type=pathlib.Path);p.add_argument('--target',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,default=pathlib.Path('profiles'));p.add_argument('--reviewed-source',action='store_true',help='Confirm source and ABI reviewed before generating candidate');a=p.parse_args()
 if not a.reviewed_source:raise ValueError('Review relevant upstream source and ABI, then use --reviewed-source')
 if a.target and a.target.read_bytes()!=a.reference.read_bytes():raise ValueError('Target differs from matching reference DLL; refusing')
 size,digest,entries=resolve(a.reference,a.pdb or a.reference.with_suffix('.pdb'))
 a.output.mkdir(parents=True,exist_ok=True);out=a.output/(digest+'.targets');out.write_text(profile(size,digest,entries),encoding='ascii');print('Candidate profile:',out)
if __name__=='__main__':
 try:main()
 except (ValueError,OSError,struct.error,IndexError) as e:print('PROFILE FAILED:',e,file=sys.stderr);sys.exit(1)
