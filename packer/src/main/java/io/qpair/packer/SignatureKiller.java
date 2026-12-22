package io.qpair.packer;
import java.io.*;import java.nio.charset.StandardCharsets;import java.nio.file.*;import java.util.*;
import org.jf.dexlib2.*;import org.jf.dexlib2.iface.*;import org.jf.dexlib2.immutable.*;
/** Signature-killer (MT KillerApplication) handling: recover the real
 * Application the killer stored, restore it as the QPair original, and
 * drop killer classes when nothing else references them. If the real
 * Application cannot be determined safely, packing is refused with a
 * clear message instead of producing a silently broken APK. */
final class SignatureKiller {
 private SignatureKiller() {}
 static boolean isKiller(String app) {
  if (app == null) return false;
  String a = app.toLowerCase(Locale.ROOT);
  return a.contains("killerapplication") || a.contains("bin.mt.signature")
   || a.contains("signaturekiller") || a.contains("mt.signature")
   || a.contains("fakesignature") || a.contains("signature.spoof")
   || a.contains("killer.application");
 }
 static boolean isKillerType(String type) {
  String a = type.toLowerCase(Locale.ROOT);
  return a.contains("killerapplication") || a.contains("bin/mt/signature")
   || a.contains("signaturekiller") || a.contains("mt/signature");
 }
 static String recover(String killerApp, String pkg, List<AndroidPacker.PackSupport.Entry> entries) throws IOException {
  Map<String,String> supers = new HashMap<>();
  for (AndroidPacker.PackSupport.Entry e : entries) if (e.name.matches("classes[0-9]*\\.dex")) {
   try { File tmp = File.createTempFile("qpair-kill", ".dex"); tmp.deleteOnExit();
    Files.write(tmp.toPath(), e.data);
    DexFile dex = DexFileFactory.loadDexFile(tmp, Opcodes.getDefault());
    for (ClassDef c : dex.getClasses()) supers.put(c.getType(), c.getSuperclass());
   } catch (Exception ex) { throw new IOException("signature-killer: cannot parse " + e.name + ": " + ex.getMessage()); }
  }
  Set<String> apps = new TreeSet<>();
  for (String type : supers.keySet()) if (!isKillerType(type) && !type.startsWith("Lio/qpair/core/") && isApplication(type, supers)) apps.add(type);
  Set<String> stored = new TreeSet<>(); boolean storedBase = false;
  for (AndroidPacker.PackSupport.Entry e : entries) {
   if (!(e.name.equals("AndroidManifest.xml") || e.name.matches("classes[0-9]*\\.dex") || e.name.startsWith("assets/"))) continue;
   for (String s : extractStrings(e.data)) {
    String cand = normalize(s, pkg); if (cand == null) continue;
    if (cand.equals("android.app.Application")) storedBase = true;
    String type = "L" + cand.replace(".", "/") + ";";
    if (apps.contains(type)) stored.add(cand); for (String at : apps) { String dotted = at.substring(1, at.length() - 1).replace("/", "."); if (s.contains(dotted)) stored.add(dotted); }
   }
  }
  if (stored.size() == 1) { String r = stored.iterator().next();
   System.out.println("[qpair] signature-killer: " + killerApp + " stored original Application " + r + "; restoring it"); return r; }
  if (stored.size() > 1) throw new IOException("signature-killer: " + killerApp + " stores multiple possible original Applications " + stored + "; refusing to guess, remove the signature killer first");
  if (apps.size() == 1) { String type = apps.iterator().next(); String r = type.substring(1, type.length() - 1).replace("/", ".");
   System.out.println("[qpair] signature-killer: " + killerApp + " detected; only Application subclass is " + r + "; restoring it"); return r; }
  if (apps.isEmpty() && storedBase) { System.out.println("[qpair] signature-killer: " + killerApp + " stored android.app.Application; restoring it"); return "android.app.Application"; }
  throw new IOException("signature-killer: " + killerApp + " detected but the original Application it stored was not found in manifest metadata, KillerApplication fields, or assets (Application subclasses found: " + apps.size() + "); refusing to protect a signature-spoofed APK that would break silently. Remove the signature killer or restore the original Application first.");
 }
 private static boolean isApplication(String type, Map<String,String> supers) {
  Set<String> seen = new HashSet<>(); String cur = type;
  while (cur != null && seen.add(cur)) { if (cur.equals("Landroid/app/Application;")) return !type.equals(cur); cur = supers.get(cur); }
  return false;
 }
 private static String normalize(String s, String pkg) {
  if (s == null) return null; s = s.trim();
  if (s.startsWith("L") && s.endsWith(";") && s.length() > 2) s = s.substring(1, s.length() - 1).replace("/", ".");
  else if (s.startsWith(".") && pkg != null) s = pkg + s;
  else if (!s.contains(".") && pkg != null && s.length() > 0 && Character.isUpperCase(s.charAt(0))) s = pkg + "." + s;
  if (isKiller(s) || s.startsWith("io.qpair.core.")) return null;
  String[] parts = s.split("\\."); if (parts.length < 2) return null;
  for (String p : parts) { if (p.isEmpty()) return null;
   for (int i = 0; i < p.length(); i++) { char c = p.charAt(i);
    if (!(Character.isLetterOrDigit(c) || c == 95 || c == 36)) return null; } }
  return s;
 }
 private static List<String> extractStrings(byte[] data) {
  List<String> out = new ArrayList<>(); StringBuilder cur = new StringBuilder();
  for (byte b : data) { int c = b & 0xff;
   if (c >= 32 && c < 127) cur.append((char) c);
   else { if (cur.length() >= 4) out.add(cur.toString()); cur.setLength(0); } }
  if (cur.length() >= 4) out.add(cur.toString());
  cur.setLength(0);
  for (int i = 0; i + 1 < data.length; i += 2) { int c = data[i] & 0xff;
   if (data[i + 1] == 0 && c >= 32 && c < 127) cur.append((char) c);
   else { if (cur.length() >= 4) out.add(cur.toString()); cur.setLength(0); } }
  if (cur.length() >= 4) out.add(cur.toString());
  return out;
 }
 static Map<String,byte[]> stripKillerClasses(List<AndroidPacker.PackSupport.Entry> entries) throws IOException { Map<String,byte[]> replaced = new HashMap<>();
  for (AndroidPacker.PackSupport.Entry e : entries) if (e.name.matches("classes[0-9]*\\.dex")) {
   File tmp = File.createTempFile("qpair-kill", ".dex"); tmp.deleteOnExit(); Files.write(tmp.toPath(), e.data);
   DexFile dex = DexFileFactory.loadDexFile(tmp, Opcodes.getDefault());
   Set<String> killer = new HashSet<>();
   for (ClassDef c : dex.getClasses()) if (isKillerType(c.getType())) killer.add(c.getType());
   if (killer.isEmpty()) continue;
   boolean referenced = false;
   for (ClassDef c : dex.getClasses()) { if (killer.contains(c.getType())) continue;
    if (killer.contains(c.getSuperclass())) referenced = true;
    for (String i : c.getInterfaces()) if (killer.contains(i)) referenced = true;
    for (Field f : c.getFields()) if (killer.contains(f.getType())) referenced = true;
    for (Method m : c.getMethods()) { if (killer.contains(m.getReturnType())) referenced = true;
     for (MethodParameter p : m.getParameters()) if (killer.contains(p.getType())) referenced = true; } }
   if (referenced) { System.out.println("[qpair] signature-killer: killer classes in " + e.name + " are referenced by app code; keeping them but they are no longer the Application"); continue; }
   List<ClassDef> keep = new ArrayList<>();
   for (ClassDef c : dex.getClasses()) if (!killer.contains(c.getType())) keep.add(ImmutableClassDef.of(c));
   File out = File.createTempFile("qpair-kill-out", ".dex"); out.deleteOnExit();
   DexFileFactory.writeDexFile(out.getAbsolutePath(), new ImmutableDexFile(dex.getOpcodes(), keep));
   replaced.put(e.name, Files.readAllBytes(out.toPath()));
   System.out.println("[qpair] signature-killer: removed " + killer.size() + " killer class(es) from " + e.name + " " + killer);
  } return replaced;
 }
}
