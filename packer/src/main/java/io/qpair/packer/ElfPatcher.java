package io.qpair.packer;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
/** Adds DT_NEEDED to an ELF shared object, PairIP-style, without rewriting
 * code, relocations or symbols. Append-only: copy .dynstr and the dynamic
 * array to a new tail region, append the needed name to the copied string
 * table (prefix extension, so existing string offsets stay valid), prepend
 * DT_NEEDED so the dependency and its integrity constructor load first,
 * then point PT_DYNAMIC and the highest PT_LOAD at the copies. Anything
 * not provably safe is rejected; caller keeps original bytes, logs skip. */
final class ElfPatcher {
 record Result(byte[] bytes, boolean patched, boolean alreadyLinked, String reason,
   List<String> neededBefore, List<String> neededAfter, int machine, boolean is64) {}
 private static final int PT_LOAD=1, PT_DYNAMIC=2;
 private static final long DT_NULL=0, DT_NEEDED=1, DT_STRSZ=10, DT_STRTAB=5, DT_SONAME=14, DT_DEBUG=21;
 private static final int SHT_DYNAMIC=6, SHT_STRTAB=3;
 private static final long MAX_GAP=2L*1024*1024;
 private ElfPatcher(){}
 static Result addNeeded(byte[] orig, String name){
  try{
   Elf elf=Elf.parse(orig); List<String> before=elf.needed();
   if(before.contains(name)) return new Result(orig,false,true,"already DT_NEEDED "+name,before,before,elf.machine,elf.is64);
   byte[] patched=elf.appendNeeded(name);
   Elf check=Elf.parse(patched); List<String> after=check.needed();
   List<String> expected=new ArrayList<>(); expected.add(name); expected.addAll(before);
   if(!after.equals(expected)) throw new Reject("post-patch DT_NEEDED mismatch: "+after);
   String sb=elf.soname(), sa=check.soname();
   if(sb==null?sa!=null:!sb.equals(sa)) throw new Reject("post-patch DT_SONAME changed");
   return new Result(patched,true,false,"ok",before,after,elf.machine,elf.is64);
  }catch(Reject r){ return new Result(orig,false,false,r.getMessage(),List.of(),List.of(),-1,false); }
 }
 static List<String> neededOf(byte[] b){ try{return Elf.parse(b).needed();}catch(Reject r){return List.of();} }
 static boolean isElf(byte[] b){ return b.length>4&&b[0]==0x7f&&b[1]==69&&b[2]==76&&b[3]==70; }
 private static final class Reject extends Exception{ Reject(String m){super(m);} }
 private record Phdr(long offset,int type,long flags,long pOffset,long vaddr,long filesz,long memsz,long align){}
 private record Dyn(long tag,long val){}
 private static final class Elf{
  final byte[] b; final boolean is64; final int machine;
  final long shoff; final int shentsize,shnum;
  final List<Phdr> phdrs=new ArrayList<>();
  Phdr dynamic; List<Dyn> dyns; long strtabVaddr,strsz,strtabOff;
  private Elf(byte[] b,boolean is64,int machine,long shoff,int shentsize,int shnum){
   this.b=b;this.is64=is64;this.machine=machine;this.shoff=shoff;this.shentsize=shentsize;this.shnum=shnum;}
  static Elf parse(byte[] b) throws Reject{
   if(!isElf(b)||b.length<52) throw new Reject("not an ELF file");
   int cls=b[4]&0xff,data=b[5]&0xff;
   if(cls!=1&&cls!=2) throw new Reject("unknown ELF class "+cls);
   if(data!=1) throw new Reject("only little-endian ELF is supported");
   boolean is64=cls==2; int type=u16(b,16),machine=u16(b,18);
   if(type!=3) throw new Reject("not ET_DYN (type="+type+")");
   long phoff,shoff; int phentsize,phnum,shentsize,shnum;
   if(is64){ if(b.length<64) throw new Reject("truncated ELF64 header");
    phoff=u64(b,32);shoff=u64(b,40);phentsize=u16(b,54);phnum=u16(b,56);shentsize=u16(b,58);shnum=u16(b,60);
   }else{ phoff=u32(b,28);shoff=u32(b,32);phentsize=u16(b,42);phnum=u16(b,44);shentsize=u16(b,46);shnum=u16(b,48); }
   if(phnum==0||phnum==0xffff) throw new Reject("extended program header count unsupported");
   if(phentsize<(is64?56:32)) throw new Reject("bad e_phentsize "+phentsize);
   if(phoff<0||phoff+(long)phnum*phentsize>b.length) throw new Reject("program headers out of bounds");
   Elf e=new Elf(b,is64,machine,shoff,shentsize,shnum);
   for(int i=0;i<phnum;i++){ long o=phoff+(long)i*phentsize; Phdr p;
    if(is64) p=new Phdr(o,(int)u32(b,o),u32(b,o+4),u64(b,o+8),u64(b,o+16),u64(b,o+32),u64(b,o+40),u64(b,o+48));
    else p=new Phdr(o,(int)u32(b,o),u32(b,o+24),u32(b,o+4),u32(b,o+8),u32(b,o+16),u32(b,o+20),u32(b,o+28));
    e.phdrs.add(p);
    if(p.type==PT_DYNAMIC){ if(e.dynamic!=null) throw new Reject("multiple PT_DYNAMIC segments"); e.dynamic=p; }
   }
   if(e.dynamic==null) throw new Reject("no PT_DYNAMIC segment");
   long dynEnt=is64?16:8;
   if(e.dynamic.filesz%dynEnt!=0||e.dynamic.filesz==0) throw new Reject("bad PT_DYNAMIC size");
   if(e.dynamic.pOffset+e.dynamic.filesz>b.length) throw new Reject("PT_DYNAMIC out of bounds");
   e.dyns=new ArrayList<>(); boolean terminated=false;
   for(long o=e.dynamic.pOffset;o<e.dynamic.pOffset+e.dynamic.filesz;o+=dynEnt){
    long tag=is64?u64(b,o):(int)u32(b,o); long val=is64?u64(b,o+8):u32(b,o+4);
    e.dyns.add(new Dyn(tag,val)); if(tag==DT_NULL){terminated=true;break;}
   }
   if(!terminated) throw new Reject("dynamic array has no DT_NULL terminator");
   Long strtab=null,strsz=null;
   for(Dyn d:e.dyns){ if(d.tag==DT_STRTAB)strtab=d.val; if(d.tag==DT_STRSZ)strsz=d.val; }
   if(strtab==null||strsz==null||strsz<=0) throw new Reject("missing DT_STRTAB/DT_STRSZ");
   e.strtabVaddr=strtab;e.strsz=strsz;e.strtabOff=e.vaddrToOffset(strtab,strsz);
   return e;
  }
  long vaddrToOffset(long vaddr,long size) throws Reject{
   for(Phdr p:phdrs){ if(p.type!=PT_LOAD)continue;
    if(vaddr>=p.vaddr&&vaddr+size<=p.vaddr+p.filesz&&p.pOffset+(vaddr-p.vaddr)+size<=b.length)
     return p.pOffset+(vaddr-p.vaddr); }
   throw new Reject("virtual address 0x"+Long.toHexString(vaddr)+" not backed by a PT_LOAD file range");
  }
  String dynString(long off) throws Reject{
   if(off<0||off>=strsz) throw new Reject("dynamic string offset out of range: "+off);
   long start=strtabOff+off,end=start;
   while(end<strtabOff+strsz&&b[(int)end]!=0)end++;
   if(end>=strtabOff+strsz) throw new Reject("unterminated dynamic string");
   return new String(b,(int)start,(int)(end-start),StandardCharsets.UTF_8);
  }
  List<String> needed() throws Reject{ List<String> out=new ArrayList<>();
   for(Dyn d:dyns)if(d.tag==DT_NEEDED)out.add(dynString(d.val)); return out; }
  String soname() throws Reject{ for(Dyn d:dyns)if(d.tag==DT_SONAME)return dynString(d.val); return null; }
  byte[] appendNeeded(String name) throws Reject{
   Phdr seg=null;
   for(Phdr p:phdrs){ if(p.type!=PT_LOAD)continue;
    if(p.filesz>p.memsz) throw new Reject("PT_LOAD filesz exceeds memsz");
    if(p.pOffset+p.filesz>b.length) throw new Reject("PT_LOAD file range out of bounds");
    if(p.align>0x10000||(p.align&(p.align-1))!=0) throw new Reject("bad PT_LOAD alignment");
    if(seg==null||p.vaddr+p.memsz>seg.vaddr+seg.memsz) seg=p; }
   if(seg==null) throw new Reject("no PT_LOAD segment");
   boolean writable=(seg.flags&2)!=0;
   for(Dyn d:dyns) if(d.tag==DT_DEBUG&&d.val!=0&&!writable)
    throw new Reject("DT_DEBUG in a read-only tail segment would fault");
   byte[] nameBytes=name.getBytes(StandardCharsets.UTF_8);
   long dynEnt=is64?16:8;
   long newStrsz=strsz+nameBytes.length+1;
   long appendOff=alignUp(b.length,16);
   long minVaddr=seg.vaddr+seg.memsz;
   long appendVaddr=seg.vaddr+(appendOff-seg.pOffset);
   if(appendVaddr<minVaddr){ appendOff+=minVaddr-appendVaddr; appendOff=alignUp(appendOff,16);
    appendVaddr=seg.vaddr+(appendOff-seg.pOffset); }
   if(appendOff-b.length>MAX_GAP) throw new Reject("tail gap too large: "+(appendOff-b.length));
   long newDynOff=alignUp(appendOff+newStrsz,8);
   long newDynVaddr=seg.vaddr+(newDynOff-seg.pOffset);
   long endOff=newDynOff+(dyns.size()+1)*dynEnt;
   long endVaddr=seg.vaddr+(endOff-seg.pOffset);
   if(!is64&&endVaddr>0xffffffffL) throw new Reject("appended region overflows 32-bit address space");
   for(Phdr p:phdrs){ if(p.type!=PT_LOAD||p==seg)continue;
    if(appendVaddr<p.vaddr+p.memsz&&p.vaddr<endVaddr) throw new Reject("appended region overlaps another PT_LOAD"); }
   ByteArrayOutputStream out=new ByteArrayOutputStream((int)endOff);
   out.write(b,0,b.length); pad(out,appendOff);
   out.write(b,(int)strtabOff,(int)strsz);
   out.write(nameBytes,0,nameBytes.length); out.write(0); pad(out,newDynOff);
   writeDyn(out,DT_NEEDED,strsz);
   for(Dyn d:dyns){ long val=d.val;
    if(d.tag==DT_STRTAB)val=appendVaddr; else if(d.tag==DT_STRSZ)val=newStrsz;
    writeDyn(out,d.tag,val); }
   byte[] r=out.toByteArray();
   if(r.length!=endOff) throw new Reject("internal size mismatch");
   long dynBytes=(dyns.size()+1)*dynEnt;
   writePhdr(r,dynamic,newDynOff,newDynVaddr,dynBytes,dynBytes);
   long newFilesz=endOff-seg.pOffset;
   writePhdrSizes(r,seg,newFilesz,Math.max(seg.memsz,newFilesz));
   updateSections(r,appendOff,appendVaddr,newStrsz,newDynOff,newDynVaddr,dynBytes);
   return r;
  }
  private void updateSections(byte[] r,long strOff,long strVaddr,long newStrsz,
      long dynOff,long dynVaddr,long dynBytes) throws Reject{
   if(shoff==0||shnum==0) return;
   if(shentsize<(is64?64:40)) throw new Reject("bad e_shentsize "+shentsize);
   if(shoff+(long)shnum*shentsize>b.length) throw new Reject("section headers out of bounds");
   for(int i=0;i<shnum;i++){ long o=shoff+(long)i*shentsize;
    int type=(int)u32(r,o+4); long addr=is64?u64(r,o+16):u32(r,o+12);
    if(type==SHT_DYNAMIC) putAddrSize(r,o,dynVaddr,dynOff,dynBytes);
    else if(type==SHT_STRTAB&&addr==strtabVaddr) putAddrSize(r,o,strVaddr,strOff,newStrsz); }
  }
  private void putAddrSize(byte[] r,long o,long addr,long off,long size){
   if(is64){p64(r,o+16,addr);p64(r,o+24,off);p64(r,o+32,size);}
   else{p32(r,o+12,addr);p32(r,o+16,off);p32(r,o+20,size);} }
  private void writePhdr(byte[] r,Phdr p,long off,long vaddr,long filesz,long memsz){
   if(is64){p64(r,p.offset+8,off);p64(r,p.offset+16,vaddr);p64(r,p.offset+24,vaddr);
    p64(r,p.offset+32,filesz);p64(r,p.offset+40,memsz);p64(r,p.offset+48,8);}
   else{p32(r,p.offset+4,off);p32(r,p.offset+8,vaddr);p32(r,p.offset+12,vaddr);
    p32(r,p.offset+16,filesz);p32(r,p.offset+20,memsz);p32(r,p.offset+28,4);} }
  private void writePhdrSizes(byte[] r,Phdr p,long filesz,long memsz){
   if(is64){p64(r,p.offset+32,filesz);p64(r,p.offset+40,memsz);}
   else{p32(r,p.offset+16,filesz);p32(r,p.offset+20,memsz);} }
  private void writeDyn(ByteArrayOutputStream out,long tag,long val){
   if(is64){w64(out,tag);w64(out,val);}else{w32(out,tag);w32(out,val);} }
 }
 private static long alignUp(long v,long a){return (v+a-1)&~(a-1);}
 private static void pad(ByteArrayOutputStream out,long to){while(out.size()<to)out.write(0);}
 private static int u16(byte[] b,long o){return (b[(int)o]&0xff)|((b[(int)o+1]&0xff)<<8);}
 private static long u32(byte[] b,long o){long v=0;for(int i=3;i>=0;i--)v=(v<<8)|(b[(int)o+i]&0xffL);return v;}
 private static long u64(byte[] b,long o){long v=0;for(int i=7;i>=0;i--)v=(v<<8)|(b[(int)o+i]&0xffL);return v;}
 private static void p32(byte[] b,long o,long v){for(int i=0;i<4;i++)b[(int)o+i]=(byte)(v>>>(8*i));}
 private static void p64(byte[] b,long o,long v){for(int i=0;i<8;i++)b[(int)o+i]=(byte)(v>>>(8*i));}
 private static void w32(ByteArrayOutputStream out,long v){for(int i=0;i<4;i++)out.write((int)(v>>>(8*i))&0xff);}
 private static void w64(ByteArrayOutputStream out,long v){for(int i=0;i<8;i++)out.write((int)(v>>>(8*i))&0xff);}
}
