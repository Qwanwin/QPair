//
// Created by Qwanwin
//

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


final class ApksWriter {
 private ApksWriter(){}
 private static long fixedTime(){
  return java.time.LocalDateTime.of(1981,1,1,0,0)
   .atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli();
 }
 static void write(Path protectedApk, Path apksOut) throws IOException {
  java.util.Map<String,byte[]> apks=new java.util.LinkedHashMap<>();
  apks.put("base.apk",Files.readAllBytes(protectedApk));
  write(apks,apksOut);
 }

 static void write(java.util.Map<String,byte[]> apks, Path apksOut) throws IOException {
  byte[] base=apks.get("base.apk");
  if(base==null||base.length<4||base[0]!=0x50||base[1]!=0x4b)
   throw new IOException("protected output is not an APK/ZIP");
  Path parent=apksOut.toAbsolutePath().getParent();
  if(parent!=null) Files.createDirectories(parent);
  try(ZipOutputStream z=new ZipOutputStream(Files.newOutputStream(apksOut))){
   ZipEntry toc=new ZipEntry("toc.pb"); toc.setMethod(ZipEntry.DEFLATED); toc.setTime(fixedTime());
   z.putNextEntry(toc); z.write(tocPb(new ArrayList<>(apks.keySet()))); z.closeEntry();
   for(java.util.Map.Entry<String,byte[]> apk:apks.entrySet()){
    byte[] data=apk.getValue();
    ZipEntry e=new ZipEntry(apk.getKey()); e.setMethod(ZipEntry.STORED); e.setTime(fixedTime());
    e.setSize(data.length); e.setCompressedSize(data.length);
    java.util.zip.CRC32 crc=new java.util.zip.CRC32(); crc.update(data); e.setCrc(crc.getValue());
    z.putNextEntry(e); z.write(data); z.closeEntry();
   }
  }
  verify(apksOut);
 }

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


 static byte[] tocPb(){ return tocPb(List.of("base.apk")); }
 static byte[] tocPb(List<String> apkPaths){
  byte[] moduleMeta=field(1,"base".getBytes(StandardCharsets.UTF_8));
  ByteArrayOutputStream apkSet=new ByteArrayOutputStream();
  writeAll(apkSet,field(1,moduleMeta));
  for(String path:apkPaths){
   writeAll(apkSet,field(2,field(1,path.getBytes(StandardCharsets.UTF_8))));
  }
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
