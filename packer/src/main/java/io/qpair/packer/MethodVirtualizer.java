//
// Created by Qwanwin
//

package io.qpair.packer;
import org.jf.dexlib2.*;
import org.jf.dexlib2.iface.*;
import org.jf.dexlib2.iface.instruction.*;
import org.jf.dexlib2.iface.reference.*;
import org.jf.dexlib2.immutable.*;
import org.jf.dexlib2.immutable.instruction.*;
import org.jf.dexlib2.immutable.reference.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;


final class MethodVirtualizer {
 record Result(byte[] dex, byte[] program, List<String> virtualized, List<String> skipped) {}


 private static final List<String> EXCLUDED_PREFIXES = loadExcludedPrefixes();
 private static List<String> loadExcludedPrefixes() {
  List<String> out = new ArrayList<>();
  try (InputStream in = MethodVirtualizer.class.getResourceAsStream(
      "/io/qpair/packer/exclude-classes.rules")) {
   if (in != null) readPrefixes(new BufferedReader(
       new InputStreamReader(in, StandardCharsets.UTF_8)), out);
  } catch (Exception ignored) {}
  for (Path extra : new Path[]{Path.of("exclude-classes.rules"),
      jarDir().resolve("exclude-classes.rules")}) {
   try {
    if (Files.isRegularFile(extra)) {
     try (BufferedReader r = Files.newBufferedReader(extra)) {
      readPrefixes(r, out);
     }
    }
   } catch (Exception ignored) {}
  }
  return out;
 }
 private static Path jarDir() {
  try {
   Path loc = Path.of(MethodVirtualizer.class.getProtectionDomain()
       .getCodeSource().getLocation().toURI());
   Path dir = Files.isDirectory(loc) ? loc : loc.getParent();
   return dir != null ? dir : Path.of(".");
  } catch (Exception e) { return Path.of("."); }
 }
 private static void readPrefixes(BufferedReader r, List<String> out)
     throws IOException {
  String line;
  while ((line = r.readLine()) != null) {
   line = line.trim();
   if (line.isEmpty() || line.startsWith("#")) continue;
   if (line.endsWith(".*")) line = line.substring(0, line.length() - 2);
   if (line.startsWith("L") && line.endsWith("/")) out.add(line);
  }
 }
 private static boolean excludedClass(String type) {
  for (String prefix : EXCLUDED_PREFIXES) {
   if (type.startsWith(prefix)) return true;
  }


  String simple = type.substring(type.lastIndexOf('/') + 1, type.length() - 1);
  return simple.equals("R") || simple.startsWith("R$")
      || simple.equals("BuildConfig")
      || simple.endsWith("_Impl") || simple.endsWith("_Factory")
      || simple.endsWith("_MembersInjector")
      || simple.startsWith("Hilt_") || simple.startsWith("Dagger")
      || simple.contains("_HiltModules")
      || simple.endsWith("Databinding") || simple.endsWith("BindingImpl");
 }
 private MethodVirtualizer() {}
 static Result virtualize(byte[] dexBytes, boolean enabled, List<String> warnings) {
  if (!enabled) return new Result(dexBytes, new byte[0], List.of(), List.of());
  try {
   File tmp = File.createTempFile("qpair-vm", ".dex"); tmp.deleteOnExit();
   Files.write(tmp.toPath(), dexBytes);
   DexFile dex = DexFileFactory.loadDexFile(tmp, Opcodes.getDefault());
   List<ClassDef> outClasses = new ArrayList<>();
   ByteArrayOutputStream prog = new ByteArrayOutputStream();
   prog.write("QVM1".getBytes(StandardCharsets.UTF_8));
   List<byte[]> methods = new ArrayList<>();
   List<String> done = new ArrayList<>(), skipped = new ArrayList<>();
   int excluded = 0;
   int nextId = 1;
   for (ClassDef cls : dex.getClasses()) {
    List<Method> outMethods = new ArrayList<>();
    boolean changed = false;
    for (Method m : cls.getMethods()) {
     String sig = cls.getType() + "->" + m.getName() + m.getReturnType();
     String why = unsupportedReason(cls, m);
     if (why != null) { outMethods.add(m); if (isCandidate(m)) { if (why.equals("excluded class")) excluded++; else skipped.add(sig + ": " + why); } continue; }
     try {
      byte[] mp = translate(m, nextId);
      Method stub = stubMethod(m, nextId);
      methods.add(mp); done.add(sig + " id=" + nextId); nextId++;
      outMethods.add(stub); changed = true;
     } catch (Exception e) { outMethods.add(m); skipped.add(sig + ": " + e.getMessage()); }
    }
    outClasses.add(changed ? new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(), cls.getInterfaces(), cls.getSourceFile(), cls.getAnnotations(), cls.getFields(), outMethods) : cls);
   }
   if (excluded > 0) System.out.println("[qpair] method-vm excluded " + excluded + " candidate methods in risk-list classes");
   if (done.isEmpty()) { warnings.add("method-vm: no eligible methods, dex unchanged"); return new Result(dexBytes, new byte[0], done, skipped); }
   writeVarint(prog, methods.size());
   for (byte[] mp : methods) prog.write(mp);
   File out = File.createTempFile("qpair-vm-out", ".dex"); out.deleteOnExit();
   DexFileFactory.writeDexFile(out.getAbsolutePath(), new ImmutableDexFile(dex.getOpcodes(), outClasses));
   byte[] newDex = Files.readAllBytes(out.toPath());
   for (String s : done) System.out.println("[qpair] method-vm virtualized " + s);
   for (String s : skipped) System.out.println("[qpair] method-vm skip " + s);
   return new Result(newDex, prog.toByteArray(), done, skipped);
  } catch (Exception e) {
   warnings.add("method-vm disabled for this dex: " + e);
   System.out.println("[qpair] method-vm fallback, dex unchanged: " + e);
   return new Result(dexBytes, new byte[0], List.of(), List.of(String.valueOf(e)));
  }
 }
 private static boolean isCandidate(Method m) { return (m.getAccessFlags() & 8) != 0 && m.getImplementation() != null; }
 private static boolean okType   (String t) { return t.equals("I")||t.equals("J")||t.equals("Z")||t.equals("Ljava/lang/String;")||t.equals("Ljava/lang/Object;"); }
 private static String unsupportedReason(ClassDef cls, Method m) {
  if ((m.getAccessFlags() & 8) == 0) return "not static";
  if (m.getImplementation() == null) return "no implementation"; if (10 + m.getParameters().stream().mapToInt(p -> p.getType().equals("J") || p.getType().equals("D") ? 2 : 1).sum() > 16) return "stub params exceed 4-bit invoke registers";
  if (cls.getType().startsWith("Lio/qpair/core/")) return "runtime class";
  if (excludedClass(cls.getType())) return "excluded class";
  if (m.getName().startsWith("<")) return "constructor/clinit";
  if (!m.getReturnType().equals("V") && !okType(m.getReturnType())) return "return type " + m.getReturnType();
  for (MethodParameter p : m.getParameters()) if (!okType(p.getType())) return "param type " + p.getType();
  if (!m.getImplementation().getTryBlocks().isEmpty()) return "try blocks";
  for (Instruction ins : m.getImplementation().getInstructions()) if (!supported(ins.getOpcode())) return "opcode " + ins.getOpcode();
  return null;
 }
 private static boolean supported(Opcode op) {
  switch (op) {
   case NOP: case MOVE: case MOVE_WIDE: case MOVE_OBJECT: case MOVE_FROM16: case MOVE_WIDE_FROM16: case MOVE_OBJECT_FROM16:
   case CONST_4: case CONST_16: case CONST: case CONST_HIGH16: case CONST_WIDE_16: case CONST_WIDE_32: case CONST_WIDE: case CONST_STRING: case CONST_STRING_JUMBO:
   case RETURN_VOID: case RETURN: case RETURN_WIDE: case RETURN_OBJECT:
   case ADD_INT: case SUB_INT: case MUL_INT: case DIV_INT: case REM_INT: case AND_INT: case OR_INT: case XOR_INT: case SHL_INT: case SHR_INT: case USHR_INT:
   case ADD_INT_2ADDR: case SUB_INT_2ADDR: case MUL_INT_2ADDR: case DIV_INT_2ADDR: case REM_INT_2ADDR: case AND_INT_2ADDR: case OR_INT_2ADDR: case XOR_INT_2ADDR: case SHL_INT_2ADDR: case SHR_INT_2ADDR: case USHR_INT_2ADDR:
   case ADD_LONG: case SUB_LONG: case MUL_LONG: case DIV_LONG: case REM_LONG: case AND_LONG: case OR_LONG: case XOR_LONG:
   case ADD_LONG_2ADDR: case SUB_LONG_2ADDR: case MUL_LONG_2ADDR: case DIV_LONG_2ADDR: case REM_LONG_2ADDR: case AND_LONG_2ADDR: case OR_LONG_2ADDR: case XOR_LONG_2ADDR:
   case NEG_INT: case NOT_INT: case NEG_LONG: case NOT_LONG: case INT_TO_LONG: case LONG_TO_INT: case CMP_LONG:
   case ADD_INT_LIT16: case RSUB_INT: case MUL_INT_LIT16: case DIV_INT_LIT16: case REM_INT_LIT16: case AND_INT_LIT16: case OR_INT_LIT16: case XOR_INT_LIT16:
   case ADD_INT_LIT8: case RSUB_INT_LIT8: case MUL_INT_LIT8: case DIV_INT_LIT8: case REM_INT_LIT8: case AND_INT_LIT8: case OR_INT_LIT8: case XOR_INT_LIT8: case SHL_INT_LIT8: case SHR_INT_LIT8: case USHR_INT_LIT8:
   case GOTO: case GOTO_16: case GOTO_32:
   case IF_EQ: case IF_NE: case IF_LT: case IF_GE: case IF_GT: case IF_LE:
   case IF_EQZ: case IF_NEZ: case IF_LTZ: case IF_GEZ: case IF_GTZ: case IF_LEZ:
    return true;
   default: return false;
  }
 }
 private static byte[] translate(Method m, int id) throws IOException {
  ByteArrayOutputStream out = new ByteArrayOutputStream();
  writeVarint(out, id);
  writeVarint(out, m.getImplementation().getRegisterCount());
  List<? extends MethodParameter> params = m.getParameters();
  writeVarint(out, params.size());
  for (MethodParameter p : params) writeString(out, p.getType());
  writeString(out, m.getReturnType());
  List<Instruction> insns = new ArrayList<>();
  m.getImplementation().getInstructions().forEach(insns::add);
  writeVarint(out, insns.size());
  int addr = 0; Map<Integer,Integer> addrToIndex = new HashMap<>();
  for (int i = 0; i < insns.size(); i++) { addrToIndex.put(addr, i); addr += insns.get(i).getCodeUnits(); }
  addr = 0;
  for (Instruction ins : insns) {
   writeString(out, ins.getOpcode().name());
   if (ins instanceof ThreeRegisterInstruction) { ThreeRegisterInstruction t=(ThreeRegisterInstruction)ins; writeVarint(out,t.getRegisterA()); writeVarint(out,t.getRegisterB()); writeVarint(out,t.getRegisterC()); }
   else if (ins instanceof TwoRegisterInstruction) { TwoRegisterInstruction t=(TwoRegisterInstruction)ins; writeVarint(out,t.getRegisterA()); writeVarint(out,t.getRegisterB());
    if (ins instanceof NarrowLiteralInstruction) writeSVarint(out, ((NarrowLiteralInstruction)ins).getNarrowLiteral());
    if (ins instanceof OffsetInstruction) writeVarint(out, targetIndex(addrToIndex, addr, (OffsetInstruction)ins)); }
   else if (ins instanceof OneRegisterInstruction) { OneRegisterInstruction t=(OneRegisterInstruction)ins; writeVarint(out,t.getRegisterA());
    if (ins instanceof NarrowLiteralInstruction) writeSVarint(out, ((NarrowLiteralInstruction)ins).getNarrowLiteral());
    else if (ins instanceof WideLiteralInstruction) writeSVarint(out, ((WideLiteralInstruction)ins).getWideLiteral());
    else if (ins instanceof ReferenceInstruction) writeString(out, ((StringReference)((ReferenceInstruction)ins).getReference()).getString());
    else if (ins instanceof OffsetInstruction) writeVarint(out, targetIndex(addrToIndex, addr, (OffsetInstruction)ins)); }
   else if (ins instanceof OffsetInstruction) writeVarint(out, targetIndex(addrToIndex, addr, (OffsetInstruction)ins));
   addr += ins.getCodeUnits();
  }
  return out.toByteArray();
 }
 private static int targetIndex(Map<Integer,Integer> map, int addr, OffsetInstruction ins) {
  Integer idx = map.get(addr + ins.getCodeOffset());
  if (idx == null) throw new IllegalArgumentException("branch target not an instruction boundary");
  return idx;
 }
 private static MethodReference ref(String cls, String name, List<String> params, String ret) {
  return new ImmutableMethodReference(cls, name, params, ret); }
 private static Method stubMethod(Method m, int id) {
  List<? extends MethodParameter> params = m.getParameters();
  int paramWords = 0; for (MethodParameter p : params) paramWords += p.getType().equals("J") || p.getType().equals("D") ? 2 : 1;
  int regs = paramWords + 10;
  int paramBase = regs - paramWords;
  List<Instruction> code = new ArrayList<>();
  code.add(new ImmutableInstruction21s(Opcode.CONST_16, 0, id));
  code.add(new ImmutableInstruction21s(Opcode.CONST_16, 1, params.size()));
  code.add(new ImmutableInstruction22c(Opcode.NEW_ARRAY, 2, 1, new ImmutableTypeReference("[Ljava/lang/Object;")));
  int reg = paramBase;
  for (int i = 0; i < params.size(); i++) {
   String t = params.get(i).getType();
   code.add(new ImmutableInstruction21s(Opcode.CONST_16, 3, i));
   if (t.equals("I") || t.equals("Z") || t.equals("J")) {
    String box = t.equals("I") ? "Ljava/lang/Integer;" : t.equals("J") ? "Ljava/lang/Long;" : "Ljava/lang/Boolean;";
    code.add(new ImmutableInstruction35c(Opcode.INVOKE_STATIC, t.equals("J")||t.equals("D")?2:1, reg, t.equals("J")||t.equals("D")?reg+1:0, 0, 0, 0,   ref(box, "valueOf", List.of(t), box)));
    code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4));
   } else code.add(new ImmutableInstruction12x(Opcode.MOVE_OBJECT, 4, reg));
   code.add(new ImmutableInstruction23x(Opcode.APUT_OBJECT, 4, 2, 3));
   reg += t.equals("J") || t.equals("D") ? 2 : 1;
  }
  code.add(new ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 2, 0, 0, 0,
   ref("Lio/qpair/core/QpairRunner;", "invoke", List.of("I", "[Ljava/lang/Object;"), "Ljava/lang/Object;")));
  String ret = m.getReturnType();
  if (ret.equals("V")) code.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
  else {
   code.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
   if (ret.equals("I") || ret.equals("Z") || ret.equals("J")) {
    String box = ret.equals("I") ? "Ljava/lang/Integer;" : ret.equals("J") ? "Ljava/lang/Long;" : "Ljava/lang/Boolean;";
    String unbox = ret.equals("I") ? "intValue" : ret.equals("J") ? "longValue" : "booleanValue";
    code.add(new ImmutableInstruction21c(Opcode.CHECK_CAST, 0, new ImmutableTypeReference(box)));
    code.add(new ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, ref(box, unbox, List.of(), ret)));
    code.add(new ImmutableInstruction11x(ret.equals("J") ? Opcode.MOVE_RESULT_WIDE : Opcode.MOVE_RESULT, 0));
    code.add(new ImmutableInstruction11x(ret.equals("J") ? Opcode.RETURN_WIDE : Opcode.RETURN, 0));
   } else {
    if (!ret.equals("Ljava/lang/Object;")) code.add(new ImmutableInstruction21c(Opcode.CHECK_CAST, 0, new ImmutableTypeReference(ret)));
    code.add(new ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0));
   }
  }
  MethodImplementation impl = new ImmutableMethodImplementation(regs, code, List.of(), List.of());
  return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(), m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), impl);
 }
 private static void writeVarint(ByteArrayOutputStream out, long v) { while (true) { int b=(int)(v&0x7f); v>>>=7; if (v==0) { out.write(b); return; } out.write(b|0x80); } }
 private static void writeSVarint(ByteArrayOutputStream out, long v) { writeVarint(out, (v<<1) ^ (v>>63)); }
 private static void writeString(ByteArrayOutputStream out, String s) throws IOException { byte[] b=s.getBytes(StandardCharsets.UTF_8); writeVarint(out,b.length); out.write(b); }
}
