package io.qpair.packer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
/** Writes a bundletool-style .apks (APK set archive) around a protected
 * base.apk: base.apk plus a toc.pb describing one universal variant whose
 * single apk set (module "base") contains base.apk. Split installers such
 * as SAI read toc.pb when present and fall back to entry names; a correct
 * toc keeps the archive valid for bundletool-aware tooling too. */
final class ApksWriter {
 private ApksWriter(){}
 static void write(Path protectedApk, Path apksOut) throws IOException {
  byte[] base=Files.readAllBytes(protectedApk);
  if(base.length<4||base[0]!=0x50||base[1]!=0x4b) throw new IOException("protected output is not an APK/ZIP: "+protectedApk);
  Path parent=apksOut.toAbsolutePath().getParent();
  if(parent!=null) Files.createDirectories(parent);
  try(ZipOutputStream z=new ZipOutputStream(Files.newOutputStream(apksOut))){
   ZipEntry toc=new ZipEntry("toc.pb"); toc.setMethod(ZipEntry.DEFLATED);
   z.putNextEntry(toc); z.write(tocPb()); z.closeEntry();
   ZipEntry e=new ZipEntry("base.apk"); e.setMethod(ZipEntry.STORED);
   e.setSize(base.length); e.setCompressedSize(base.length);
   java.util.zip.CRC32 crc=new java.util.zip.CRC32(); crc.update(base); e.setCrc(crc.getValue());
   z.putNextEntry(e); z.write(base); z.closeEntry();
  }
  verify(apksOut);
 }
 /** Structural check: toc.pb + base.apk present, base.apk is a signed-looking APK zip. */
 static List<String> verify(Path apks) throws IOException {
  List<String> names=new ArrayList<>();
  try(ZipFile z=new ZipFile(apks.toFile())){
   var en=z.entries(); while(en.hasMoreElements()) names.add(en.nextElement().getName());
   if(!names.contains("toc.pb")) throw new IOException("apks missing toc.pb: "+apks);
   if(!names.contains("base.apk")) throw new IOException("apks missing base.apk: "+apks);
   byte[] toc=z.getInputStream(z.getEntry("toc.pb")).readAllBytes();
   if(toc.length==0||!new String(toc,StandardCharsets.UTF_8).contains("base.apk"))
    throw new IOException("apks toc.pb does not reference base.apk: "+apks);
   byte[] head=z.getInputStream(z.getEntry("base.apk")).readNBytes(4);
   if(head.length<4||head[0]!=0x50||head[1]!=0x4b) throw new IOException("apks base.apk is not a ZIP/APK");
  }
  return names;
 }
 // bundletool Toc proto (field numbers from bundletool toc.proto):
 // Toc{repeated Variant variants=1} Variant{int32 variant_number=1;
 //   repeated ApkSet apk_sets=3} ApkSet{ModuleMetadata module_metadata=1;
 //   repeated ApkDescription apk_descriptions=2}
 // ModuleMetadata{string name=1} ApkDescription{string path=1}
 static byte[] tocPb(){
  byte[] moduleMeta=field(1,"base".getBytes(StandardCharsets.UTF_8));
  byte[] apkDesc=field(1,"base.apk".getBytes(StandardCharsets.UTF_8));
  ByteArrayOutputStream apkSet=new ByteArrayOutputStream();
  writeAll(apkSet,field(1,moduleMeta)); writeAll(apkSet,field(2,apkDesc));
  ByteArrayOutputStream variant=new ByteArrayOutputStream();
  writeAll(variant,varintField(1,0)); writeAll(variant,field(3,apkSet.toByteArray()));
  return field(1,variant.toByteArray());
 }
 private static void writeAll(ByteArrayOutputStream out,byte[] b){ out.write(b,0,b.length); }
 private static byte[] field(int num,byte[] payload){
  ByteArrayOutputStream out=new ByteArrayOutputStream();
  writeVarint(out,(num<<3)|2); writeVarint(out,payload.length); writeAll(out,payload);
  return out.toByteArray(); }
 private static byte[] varintField(int num,long v){
  ByteArrayOutputStream out=new ByteArrayOutputStream();
  writeVarint(out,num<<3); writeVarint(out,v); return out.toByteArray(); }
 private static void writeVarint(ByteArrayOutputStream out,long v){
  while(true){ int b=(int)(v&0x7f); v>>>=7;
   if(v==0){ out.write(b); return; } out.write(b|0x80); } }
}
