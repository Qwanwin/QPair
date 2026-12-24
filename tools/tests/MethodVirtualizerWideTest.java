//
// Created by Qwanwin
//

package io.qpair.packer;

import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodImplementation;
import org.jf.dexlib2.immutable.ImmutableMethodParameter;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction11x;
import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;


public final class MethodVirtualizerWideTest {
    private static ImmutableMethod method(String name, List<String> params, String ret, int regs) {
        List<ImmutableMethodParameter> ps = new ArrayList<>();
        for (String p : params) ps.add(new ImmutableMethodParameter(p, null, null));
        return new ImmutableMethod("Ls2/k;", name, ps, ret, 0x9, null, null,
                new ImmutableMethodImplementation(regs,
                        List.of(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0)), null, null));
    }
    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }
    public static void main(String[] args) throws Exception {
        ImmutableClassDef cls = new ImmutableClassDef("Ls2/k;", 0x1, "Ljava/lang/Object;",
                null, null, null, null,
                Set.of(method("F", List.of("J"), "J", 2),
                       method("G", List.of("J", "I"), "J", 3),
                       method("I", List.of("J", "J"), "J", 4),
                       method("H", List.of("D"), "D", 2)));
        File in = File.createTempFile("wide-in", ".dex");
        DexFileFactory.writeDexFile(in.getPath(),
                new ImmutableDexFile(Opcodes.getDefault(), List.of(cls)));
        List<String> warnings = new ArrayList<>();
        MethodVirtualizer.Result r = MethodVirtualizer.virtualize(
                Files.readAllBytes(in.toPath()), true, warnings);
        check(r.virtualized().size() == 3, "expected 3 virtualized, got " + r.virtualized() + " skipped=" + r.skipped());
        check(r.skipped().stream().anyMatch(s -> s.contains("H") && s.contains("type D")),
                "double method H must be skipped as unsupported, skipped=" + r.skipped());
        File out = File.createTempFile("wide-out", ".dex");
        Files.write(out.toPath(), r.dex());
        Set<String> boxing = new TreeSet<>();
        for (ClassDef c : DexFileFactory.loadDexFile(out, Opcodes.getDefault()).getClasses())
            for (Method m : c.getMethods()) {
                if (m.getImplementation() == null) continue;
                for (Instruction ins : m.getImplementation().getInstructions()) {
                    if (!(ins instanceof FiveRegisterInstruction f)) continue;
                    if (!(ins instanceof ReferenceInstruction ri) || !(ri.getReference() instanceof MethodReference ref)) continue;
                    int words = ins.getOpcode() == Opcode.INVOKE_VIRTUAL ? 1 : 0;
                    for (CharSequence t : ref.getParameterTypes())
                        words += t.toString().equals("J") || t.toString().equals("D") ? 2 : 1;
                    check(f.getRegisterCount() == words,
                            m.getName() + " invoke " + ref.getDefiningClass() + "->" + ref.getName()
                            + ref.getParameterTypes() + " declares " + f.getRegisterCount()
                            + " argument registers, signature has " + words);
                    if (ref.getName().equals("valueOf"))
                        boxing.add(m.getName() + ":" + ref.getDefiningClass() + " count=" + f.getRegisterCount()
                                + " regs=" + f.getRegisterC() + "," + f.getRegisterD());
                }
            }
        Set<String> expected = Set.of(
                "F:Ljava/lang/Long; count=2 regs=10,11",
                "G:Ljava/lang/Long; count=2 regs=10,11",
                "G:Ljava/lang/Integer; count=1 regs=12,0",
                "I:Ljava/lang/Long; count=2 regs=10,11",
                "I:Ljava/lang/Long; count=2 regs=12,13");
        check(boxing.equals(expected), "boxing invokes mismatch: got " + boxing + " exp " + expected);
        System.out.println("MethodVirtualizerWideTest OK: " + boxing);
    }
}
