//
// Created by Qwanwin
//

package io.qpair.packer;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;


final class BinaryXml {
  static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";
  static final String STUB_APPLICATION = "io.qpair.core.Qpair";
  static final String STARTUP_ACTIVITY = "io.qpair.core.QpairActivity";
  static final String LICENSE_ACTIVITY = "io.qpair.core.QpairGateActivity2";
  static final String PROVIDER_PROXY = "io.qpair.core.QpairProvider";
    static final String KEY_IMPORT_ACTIVITY = "io.qpair.core.QpairGateActivity";
    static final String KEY_IMPORT_SERVICE = "io.qpair.core.QpairService";
    static final String APP_COMPONENT_FACTORY = "io.qpair.core.QpairFactory";

  private static final int TYPE_STRING_POOL = 0x0001;
  private static final int TYPE_RESOURCE_MAP = 0x0180;
  private static final int TYPE_NS_START = 0x0100;
  private static final int TYPE_NS_END = 0x0101;
  private static final int TYPE_START_ELEMENT = 0x0102;
  private static final int TYPE_END_ELEMENT = 0x0103;
  private static final int TYPE_CDATA = 0x0104;
  private static final int DATA_STRING = 0x03;
  private static final int DATA_BOOLEAN = 0x12;
  private static final int DATA_INT = 0x10;


  private static final Map<String, Integer> ATTR_IDS = Map.ofEntries(
      Map.entry("name", 0x01010003),
      Map.entry("exported", 0x01010010),
      Map.entry("authorities", 0x01010018),
      Map.entry("targetActivity", 0x01010202),
      Map.entry("appComponentFactory", 0x0101057a),
      Map.entry("initOrder", 0x0101001a),
      Map.entry("process", 0x01010011),
      Map.entry("versionCode", 0x0101021b),
      Map.entry("versionName", 0x0101021c),
      Map.entry("minSdkVersion", 0x0101020c),
      Map.entry("targetSdkVersion", 0x01010270),
      Map.entry("hasCode", 0x0101000c),
      Map.entry("extractNativeLibs", 0x010104ea));

  static final class Result {
    byte[] bytes;
    String packageName = "";
    String splitName = "";
    String originalApplication = "";
    String originalLauncher = "";
        String originalAppComponentFactory = "";
    int minSdk = 0;
    int targetSdk = 0;
    int versionCode = 0;
    String versionName = "";
    boolean debuggable;
    final List<String> providers = new ArrayList<>();
  }

  private static final class Attr {
    String ns;
    String name;
    String raw;
    int dataType;
    int data;
    String dataString;

    Attr(String ns, String name) { this.ns = ns; this.name = name; }

    static Attr string(String ns, String name, String value) {
      Attr a = new Attr(ns, name);
      a.raw = value;
      a.dataType = DATA_STRING;
      a.dataString = value;
      return a;
    }

    static Attr integer(String ns, String name, int value) {
            Attr a = new Attr(ns, name);
            a.dataType = DATA_INT;
            a.data = value;
            a.raw = null;
            return a;
        }
        static Attr bool(String ns, String name, boolean value) {
      Attr a = new Attr(ns, name);
      a.dataType = DATA_BOOLEAN;
      a.data = value ? 0xffffffff : 0;
      return a;
    }

    String stringValue() {
      return dataType == DATA_STRING ? dataString : raw;
    }
  }

  private static final class Node {
    int type;
    int line;
    int comment = -1;
    String ns;
    String name;
    String uri;
    String cdata;
    int cdataType;
    int cdataData;
    final List<Attr> attrs = new ArrayList<>();

    Attr attr(String ns, String name) {
      for (Attr a : attrs) {
        if (a.name.equals(name) && (ns == null ? a.ns == null : ns.equals(a.ns))) return a;
      }
      return null;
    }

    String androidAttr(String name) {
      Attr a = attr(ANDROID_NS, name);
      return a == null ? null : a.stringValue();
    }
  }

  private final List<String> strings = new ArrayList<>();
  private final List<Integer> resourceIds = new ArrayList<>();
  private final List<Node> nodes = new ArrayList<>();

  private BinaryXml() {}


  static Result inspect(byte[] axml) throws Exception {
    BinaryXml xml = parse(axml);
    Result r = new Result();
    xml.fillInfo(r);
    return r;
  }


  static byte[] splitManifest(byte[] baseAxml, String splitName) throws Exception {
    Result base = inspect(baseAxml);
    BinaryXml xml = new BinaryXml();
    Node nsStart = new Node();
    nsStart.type = TYPE_NS_START; nsStart.name = "android"; nsStart.uri = ANDROID_NS;
    Node nsEnd = new Node();
    nsEnd.type = TYPE_NS_END; nsEnd.name = "android"; nsEnd.uri = ANDROID_NS;
    List<Attr> manifestAttrs = new ArrayList<>();
    manifestAttrs.add(Attr.string(null, "package", base.packageName));
    manifestAttrs.add(Attr.string(null, "split", splitName));
    if (base.versionCode != 0) {
      manifestAttrs.add(Attr.integer(ANDROID_NS, "versionCode", base.versionCode));
    }
    if (!base.versionName.isEmpty()) {
      manifestAttrs.add(Attr.string(ANDROID_NS, "versionName", base.versionName));
    }
    xml.nodes.add(nsStart);
    xml.nodes.add(startElement("manifest", manifestAttrs.toArray(new Attr[0])));
    List<Attr> sdkAttrs = new ArrayList<>();
    if (base.minSdk != 0) sdkAttrs.add(Attr.integer(ANDROID_NS, "minSdkVersion", base.minSdk));
    if (base.targetSdk != 0) {
      sdkAttrs.add(Attr.integer(ANDROID_NS, "targetSdkVersion", base.targetSdk));
    }
    if (!sdkAttrs.isEmpty()) {
      xml.nodes.add(startElement("uses-sdk", sdkAttrs.toArray(new Attr[0])));
      xml.nodes.add(endElement("uses-sdk"));
    }
    xml.nodes.add(startElement("application",
        Attr.bool(ANDROID_NS, "hasCode", false),
        Attr.bool(ANDROID_NS, "extractNativeLibs", true)));
    xml.nodes.add(endElement("application"));
    xml.nodes.add(endElement("manifest"));
    xml.nodes.add(nsEnd);
    return xml.serialize();
  }


  static Result rewrite(byte[] axml) throws Exception {
    BinaryXml xml = parse(axml);
    Result r = new Result();
    xml.fillInfo(r);
    xml.applyRewrites(r);
    r.bytes = xml.serialize();
    return r;
  }


  private static BinaryXml parse(byte[] axml) throws Exception {
    if (axml.length < 8) throw new IllegalArgumentException("manifest too small");
    ByteBuffer buf = ByteBuffer.wrap(axml).order(ByteOrder.LITTLE_ENDIAN);
    int magicType = buf.getShort(0) & 0xffff;
    if (magicType != 0x0003) {
      throw new IllegalArgumentException(
          "AndroidManifest.xml is not binary XML (type " + magicType + ")");
    }
    BinaryXml xml = new BinaryXml();
    List<String> pool = List.of();
    int offset = 8;
    while (offset + 8 <= axml.length) {
      int type = buf.getShort(offset) & 0xffff;
      int headerSize = buf.getShort(offset + 2) & 0xffff;
      int size = buf.getInt(offset + 4);
      if (size < 8 || offset + size > axml.length) {
        throw new IllegalArgumentException("corrupt manifest chunk at " + offset);
      }
      switch (type) {
        case TYPE_STRING_POOL:
          pool = xml.parseStringPool(buf, offset, headerSize);
          xml.strings.addAll(pool);
          break;
        case TYPE_RESOURCE_MAP:
          for (int i = offset + headerSize; i + 4 <= offset + size; i += 4) {
            xml.resourceIds.add(buf.getInt(i));
          }
          break;
        case TYPE_NS_START:
        case TYPE_NS_END: {
          Node n = new Node();
          n.type = type;
          n.line = buf.getInt(offset + 8);
          n.comment = buf.getInt(offset + 12);
          n.name = stringAt(pool, buf.getInt(offset + 16));
          n.uri = stringAt(pool, buf.getInt(offset + 20));
          xml.nodes.add(n);
          break;
        }
        case TYPE_START_ELEMENT: {
          Node n = new Node();
          n.type = type;
          n.line = buf.getInt(offset + 8);
          n.comment = buf.getInt(offset + 12);
          n.ns = stringAt(pool, buf.getInt(offset + 16));
          n.name = stringAt(pool, buf.getInt(offset + 20));
          int attrStart = buf.getShort(offset + 24) & 0xffff;
          int attrSize = buf.getShort(offset + 26) & 0xffff;
          int attrCount = buf.getShort(offset + 28) & 0xffff;
          int attrsOffset = offset + 16 + attrStart;
          for (int i = 0; i < attrCount; i++) {
            int aOff = attrsOffset + i * attrSize;
            Attr a = new Attr(stringAt(pool, buf.getInt(aOff)),
                stringAt(pool, buf.getInt(aOff + 4)));
            a.raw = stringAt(pool, buf.getInt(aOff + 8));
            a.dataType = buf.get(aOff + 15) & 0xff;
            a.data = buf.getInt(aOff + 16);
            if (a.dataType == DATA_STRING) a.dataString = stringAt(pool, a.data);
            n.attrs.add(a);
          }
          xml.nodes.add(n);
          break;
        }
        case TYPE_END_ELEMENT: {
          Node n = new Node();
          n.type = type;
          n.line = buf.getInt(offset + 8);
          n.comment = buf.getInt(offset + 12);
          n.ns = stringAt(pool, buf.getInt(offset + 16));
          n.name = stringAt(pool, buf.getInt(offset + 20));
          xml.nodes.add(n);
          break;
        }
        case TYPE_CDATA: {
          Node n = new Node();
          n.type = type;
          n.line = buf.getInt(offset + 8);
          n.comment = buf.getInt(offset + 12);
          n.cdata = stringAt(pool, buf.getInt(offset + 16));
          n.cdataType = buf.get(offset + 23) & 0xff;
          n.cdataData = buf.getInt(offset + 24);
          xml.nodes.add(n);
          break;
        }
        default:
          throw new IllegalArgumentException(
              "unsupported manifest chunk type 0x" + Integer.toHexString(type));
      }
      offset += size;
    }
    return xml;
  }

  private List<String> parseStringPool(ByteBuffer buf, int offset, int headerSize)
      throws Exception {
    int stringCount = buf.getInt(offset + 8);
    int styleCount = buf.getInt(offset + 12);
    int flags = buf.getInt(offset + 16);
    int stringsStart = buf.getInt(offset + 20);
    if (styleCount > 0) {
      throw new IllegalArgumentException("styled manifest string pool not supported");
    }
    boolean utf8 = (flags & 0x100) != 0;
    List<String> out = new ArrayList<>(stringCount);
    for (int i = 0; i < stringCount; i++) {
      int rel = buf.getInt(offset + headerSize + i * 4);
      int pos = offset + stringsStart + rel;
      out.add(utf8 ? readUtf8String(buf, pos) : readUtf16String(buf, pos));
    }
    return out;
  }

  private static String readUtf8String(ByteBuffer buf, int pos) {
    int[] p = {pos};
    readUtf8Length(buf, p);
    int byteLen = readUtf8Length(buf, p);
    byte[] bytes = new byte[byteLen];
    for (int i = 0; i < byteLen; i++) bytes[i] = buf.get(p[0] + i);
    return new String(bytes, StandardCharsets.UTF_8);
  }

  private static int readUtf8Length(ByteBuffer buf, int[] p) {
    int first = buf.get(p[0]++) & 0xff;
    if ((first & 0x80) == 0) return first;
    int second = buf.get(p[0]++) & 0xff;
    return ((first & 0x7f) << 8) | second;
  }

  private static String readUtf16String(ByteBuffer buf, int pos) {
    int len = buf.getShort(pos) & 0xffff;
    pos += 2;
    if ((len & 0x8000) != 0) {
      len = ((len & 0x7fff) << 16) | (buf.getShort(pos) & 0xffff);
      pos += 2;
    }
    StringBuilder sb = new StringBuilder(len);
    for (int i = 0; i < len; i++) sb.append(buf.getChar(pos + i * 2));
    return sb.toString();
  }

  private static String stringAt(List<String> pool, int index) {
    if (index < 0 || index >= pool.size()) return null;
    return pool.get(index);
  }


  private void fillInfo(Result r) {
    for (Node n : nodes) {
      if (n.type != TYPE_START_ELEMENT) continue;
      switch (n.name) {
        case "manifest": {
          Attr pkg = n.attr(null, "package");
          if (pkg != null && pkg.stringValue() != null) r.packageName = pkg.stringValue();
          Attr split = n.attr(null, "split");
          if (split != null && split.stringValue() != null) r.splitName = split.stringValue();
          Attr vc = n.attr(ANDROID_NS, "versionCode");
          if (vc != null) r.versionCode = vc.dataType == DATA_INT ? vc.data
              : parseIntOrZero(vc.stringValue());
          Attr vn = n.attr(ANDROID_NS, "versionName");
          if (vn != null && vn.stringValue() != null) r.versionName = vn.stringValue();
          break;
        }
        case "uses-sdk": {
          Attr min = n.attr(ANDROID_NS, "minSdkVersion");
          if (min != null) {
            r.minSdk = min.dataType == DATA_INT ? min.data
                : parseIntOrZero(min.stringValue());
          }
          Attr target = n.attr(ANDROID_NS, "targetSdkVersion");
          if (target != null) {
            r.targetSdk = target.dataType == DATA_INT ? target.data
                : parseIntOrZero(target.stringValue());
          }
          break;
        }
        case "application": {
          String app = n.androidAttr("name");
          r.originalApplication = app == null ? "" : expandClass(r.packageName, app);
                String factory = n.androidAttr("appComponentFactory");
                r.originalAppComponentFactory = factory == null ? "" : expandClass(r.packageName, factory);
          Attr debuggable = n.attr(ANDROID_NS, "debuggable");
          r.debuggable = debuggable != null && debuggable.data != 0;
          break;
        }
        default:
          break;
      }
    }
  }

  private static int parseIntOrZero(String s) {
    try {
      return s == null ? 0 : Integer.parseInt(s.trim());
    } catch (NumberFormatException e) {
      return 0;
    }
  }

  static String expandClass(String packageName, String name) {
    if (name == null || name.isEmpty()) return "";
    if (name.startsWith(".")) return packageName + name;
    if (!name.contains(".")) return packageName + "." + name;
    return name;
  }

  private void applyRewrites(Result r) {
    Node application = null;
    int applicationIndex = -1;
    int manifestIndex = -1;
    boolean hasInternet = false;
    List<Node> duplicateInternetPermissions = new ArrayList<>();
    boolean hasQpairGateActivity2 = false;
    for (int i = 0; i < nodes.size(); i++) {
      Node n = nodes.get(i);
      if (n.type != TYPE_START_ELEMENT) continue;
      switch (n.name) {
        case "manifest":
          manifestIndex = i;
          break;
        case "application":
          application = n;
          applicationIndex = i;
          break;
        case "uses-permission":
        case "uses-permission-sdk-23":
          if ("android.permission.INTERNET".equals(n.androidAttr("name"))) {
            if (hasInternet) {
              int end = findEndElement(i, n.name);
              duplicateInternetPermissions.addAll(nodes.subList(i, end + 1));
            } else {
              hasInternet = true;
            }
          }
          break;
        case "activity":
          if (LICENSE_ACTIVITY.equals(expandClass(r.packageName, n.androidAttr("name")))) {
            hasQpairGateActivity2 = true;
          }
          break;
        default:
          break;
      }
    }
    if (application == null) {
      throw new IllegalArgumentException("manifest has no <application> element");
    }
    nodes.removeAll(duplicateInternetPermissions);
    manifestIndex = -1;
    applicationIndex = -1;
    for (int i = 0; i < nodes.size(); i++) {
      Node n = nodes.get(i);
      if (n.type != TYPE_START_ELEMENT) continue;
      if ("manifest".equals(n.name)) manifestIndex = i;
      if (n == application) applicationIndex = i;
    }
    if (STUB_APPLICATION.equals(r.originalApplication) || hasQpairGateActivity2) {
      throw new IllegalArgumentException("APK is already QPair-packed");
    }


    setAndroidStringAttr(application, "name", STUB_APPLICATION);
        setAndroidStringAttr(application, "appComponentFactory", APP_COMPONENT_FACTORY);


    int providerIndex = 0;
    for (Node n : nodes) {
      if (n.type == TYPE_START_ELEMENT && "provider".equals(n.name)) {
        String original = expandClass(r.packageName, n.androidAttr("name"));
        String authority = n.androidAttr("authorities");
        if (!original.isEmpty() && authority != null) {

          for (String one : authority.split(";")) {
            r.providers.add(one.trim() + "|" + original);
          }
          setAndroidStringAttr(n, "name", providerIndex < 64
              ? PROVIDER_PROXY + "$P" + providerIndex : PROVIDER_PROXY);
          providerIndex++;
        }
      }
    }


    boolean startupInserted = rewriteLauncher(r);


    int insertAt = findEndElement(applicationIndex, "application");
    List<Node> inserted = new ArrayList<>();
        inserted.add(startElement("activity",
        Attr.string(ANDROID_NS, "name", LICENSE_ACTIVITY),
        Attr.bool(ANDROID_NS, "exported", false)));
        inserted.add(endElement("activity"));
    if (startupInserted || launcherFilterNodes != null) {
      inserted.add(startElement("activity",
          Attr.string(ANDROID_NS, "name", STARTUP_ACTIVITY),
          Attr.bool(ANDROID_NS, "exported", true))); if (launcherFilterNodes != null) inserted.addAll(launcherFilterNodes);
        inserted.add(endElement("activity"));
    }
            inserted.add(startElement("activity", Attr.string(ANDROID_NS, "name", KEY_IMPORT_ACTIVITY), Attr.bool(ANDROID_NS, "exported", false)));
        inserted.add(endElement("activity"));
        inserted.add(startElement("service", Attr.string(ANDROID_NS, "name", KEY_IMPORT_SERVICE), Attr.bool(ANDROID_NS, "exported", false)));
        inserted.add(endElement("service"));
        inserted.add(startElement("provider", Attr.string(ANDROID_NS, "name", PROVIDER_PROXY), Attr.bool(ANDROID_NS, "exported", false), Attr.string(ANDROID_NS, "authorities", r.packageName + ".io.qpair.core.QpairProvider"), Attr.integer(ANDROID_NS, "initOrder", Integer.MAX_VALUE)));
        inserted.add(endElement("provider"));
        nodes.addAll(insertAt, inserted);


    if (!hasInternet && manifestIndex >= 0) {
      List<Node> permission = new ArrayList<>();
      permission.add(startElement("uses-permission",
          Attr.string(ANDROID_NS, "name", "android.permission.INTERNET")));
      permission.add(endElement("uses-permission"));
      nodes.addAll(manifestIndex + 1, permission);
    }

    ensureAndroidNamespace();
  }


  private List<Node> launcherFilterNodes; private boolean rewriteLauncher(Result r) {
    for (int i = 0; i < nodes.size(); i++) {
      Node n = nodes.get(i);
      if (n.type != TYPE_START_ELEMENT) continue;
      boolean isActivity = "activity".equals(n.name);
      boolean isAlias = "activity-alias".equals(n.name);
      if (!isActivity && !isAlias) continue;
      if (!isLauncher(i, n.name)) continue;
      if (isActivity) {
        r.originalLauncher = expandClass(r.packageName, n.androidAttr("name"));
        int depth = 0; for (int j = i; j < nodes.size(); j++) { Node c = nodes.get(j); if (c.type == TYPE_START_ELEMENT) { depth++; if (depth == 2 && "intent-filter".equals(c.name) && isLauncher(j, c.name)) { int end = findEndElement(j, "intent-filter"); launcherFilterNodes = new ArrayList<>(nodes.subList(j, end + 1)); nodes.subList(j, end + 1).clear(); break; } } else if (c.type == TYPE_END_ELEMENT) { depth--; if (depth == 0) break; } }
        return false;
      }

      String target = n.androidAttr("targetActivity");
      r.originalLauncher = expandClass(r.packageName, target);
      setAndroidStringAttr(n, "targetActivity", STARTUP_ACTIVITY);
      return true;
    }
    return false;
  }

  private boolean isLauncher(int startIndex, String elementName) {
    boolean main = false;
    boolean launcher = false;
    int depth = 0;
    for (int i = startIndex; i < nodes.size(); i++) {
      Node n = nodes.get(i);
      if (n.type == TYPE_START_ELEMENT) {
        depth++;
        if ("action".equals(n.name)
            && "android.intent.action.MAIN".equals(n.androidAttr("name"))) main = true;
        if ("category".equals(n.name)
            && "android.intent.category.LAUNCHER".equals(n.androidAttr("name"))) {
          launcher = true;
        }
      } else if (n.type == TYPE_END_ELEMENT) {
        depth--;
        if (depth == 0) break;
      }
    }
    return main && launcher;
  }

  private int findEndElement(int startIndex, String elementName) {
    int depth = 0;
    for (int i = startIndex; i < nodes.size(); i++) {
      Node n = nodes.get(i);
      if (n.type == TYPE_START_ELEMENT) depth++;
      if (n.type == TYPE_END_ELEMENT) {
        depth--;
        if (depth == 0 && elementName.equals(n.name)) return i;
      }
    }
    return nodes.size();
  }

  private void setAndroidStringAttr(Node element, String name, String value) {
    Attr existing = element.attr(ANDROID_NS, name);
    if (existing == null) {
      element.attrs.add(Attr.string(ANDROID_NS, name, value));
    } else {
      existing.raw = value;
      existing.dataType = DATA_STRING;
      existing.dataString = value;
    }
  }

  private static Node startElement(String name, Attr... attrs) {
    Node n = new Node();
    n.type = TYPE_START_ELEMENT;
    n.name = name;
    for (Attr a : attrs) n.attrs.add(a);
    return n;
  }

  private static Node endElement(String name) {
    Node n = new Node();
    n.type = TYPE_END_ELEMENT;
    n.name = name;
    return n;
  }

  private void ensureAndroidNamespace() {
    for (Node n : nodes) {
      if (n.type == TYPE_NS_START && ANDROID_NS.equals(n.uri)) return;
    }
    Node start = new Node();
    start.type = TYPE_NS_START;
    start.name = "android";
    start.uri = ANDROID_NS;
    Node end = new Node();
    end.type = TYPE_NS_END;
    end.name = "android";
    end.uri = ANDROID_NS;
    nodes.add(0, start);
    nodes.add(end);
  }


  private byte[] serialize() throws Exception {


    Map<String, Integer> index = new HashMap<>();
    List<String> pool = new ArrayList<>(strings);
    List<Integer> ids = new ArrayList<>();
    for (int i = 0; i < pool.size(); i++) {
      index.putIfAbsent(pool.get(i), i);
      ids.add(i < resourceIds.size() ? resourceIds.get(i) : 0);
    }
    java.util.function.Function<String, Integer> intern = s -> {
      if (s == null) return -1;
      Integer existing = index.get(s);
      if (existing != null) return existing;
      int id = pool.size();
      pool.add(s);
      ids.add(ATTR_IDS.getOrDefault(s, 0));
      index.put(s, id);
      return id;
    };

    for (Node n : nodes) {
      intern.apply(n.ns);
      intern.apply(n.name);
      intern.apply(n.uri);
      intern.apply(n.cdata);
      for (Attr a : n.attrs) {
        intern.apply(a.ns);
        intern.apply(a.name);
        intern.apply(a.raw);
        if (a.dataType == DATA_STRING) intern.apply(a.dataString);
      }
    }

    ByteArrayOutputStream out = new ByteArrayOutputStream();

    writeShort(out, 0x0003);
    writeShort(out, 8);
    writeInt(out, 0);
    writeStringPool(out, pool);
    boolean anyIds = ids.stream().anyMatch(id -> id != 0);
    if (anyIds) {
      writeShort(out, TYPE_RESOURCE_MAP);
      writeShort(out, 8);
      writeInt(out, 8 + ids.size() * 4);
      for (int id : ids) writeInt(out, id);
    }
    for (Node n : nodes) {
      switch (n.type) {
        case TYPE_NS_START:
        case TYPE_NS_END:
          writeShort(out, n.type);
          writeShort(out, 16);
          writeInt(out, 24);
          writeInt(out, n.line);
          writeInt(out, n.comment);
          writeInt(out, intern.apply(n.name));
          writeInt(out, intern.apply(n.uri));
          break;
        case TYPE_START_ELEMENT: {
          int size = 36 + n.attrs.size() * 20;
          writeShort(out, n.type);
          writeShort(out, 16);
          writeInt(out, size);
          writeInt(out, n.line);
          writeInt(out, n.comment);
          writeInt(out, intern.apply(n.ns));
          writeInt(out, intern.apply(n.name));
          writeShort(out, 20);
          writeShort(out, 20);
          writeShort(out, n.attrs.size());
          writeShort(out, 0);
          writeShort(out, 0);
          writeShort(out, 0);
          for (Attr a : n.attrs) {
            writeInt(out, intern.apply(a.ns));
            writeInt(out, intern.apply(a.name));
            writeInt(out, intern.apply(a.raw));
            writeShort(out, 8);
            out.write(0);
            out.write(a.dataType);
            writeInt(out, a.dataType == DATA_STRING ? intern.apply(a.dataString) : a.data);
          }
          break;
        }
        case TYPE_END_ELEMENT:
          writeShort(out, n.type);
          writeShort(out, 16);
          writeInt(out, 24);
          writeInt(out, n.line);
          writeInt(out, n.comment);
          writeInt(out, intern.apply(n.ns));
          writeInt(out, intern.apply(n.name));
          break;
        case TYPE_CDATA:
          writeShort(out, n.type);
          writeShort(out, 16);
          writeInt(out, 28);
          writeInt(out, n.line);
          writeInt(out, n.comment);
          writeInt(out, intern.apply(n.cdata));
          writeShort(out, 8);
          out.write(0);
          out.write(n.cdataType);
          writeInt(out, n.cdataData);
          break;
        default:
          throw new IllegalStateException("cannot serialize chunk " + n.type);
      }
    }
    byte[] bytes = out.toByteArray();
    ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(4, bytes.length);
    return bytes;
  }

  private void writeStringPool(ByteArrayOutputStream out, List<String> pool)
      throws Exception {
    ByteArrayOutputStream data = new ByteArrayOutputStream();
    List<Integer> offsets = new ArrayList<>();
    for (String s : pool) {
      offsets.add(data.size());
      int len = s.length();
      if (len >= 0x8000) {
        writeShort(data, 0x8000 | (len >> 16));
        writeShort(data, len & 0xffff);
      } else {
        writeShort(data, len);
      }
      for (int i = 0; i < len; i++) writeShort(data, s.charAt(i));
      writeShort(data, 0);
    }
    while (data.size() % 4 != 0) data.write(0);
    int headerSize = 28;
    int stringsStart = headerSize + pool.size() * 4;
    writeShort(out, TYPE_STRING_POOL);
    writeShort(out, headerSize);
    writeInt(out, stringsStart + data.size());
    writeInt(out, pool.size());
    writeInt(out, 0);
    writeInt(out, 0);
    writeInt(out, stringsStart);
    writeInt(out, 0);
    for (int offset : offsets) writeInt(out, offset);
    out.write(data.toByteArray());
  }

  private static void writeShort(ByteArrayOutputStream out, int value) {
    out.write(value & 0xff);
    out.write((value >> 8) & 0xff);
  }

  private static void writeInt(ByteArrayOutputStream out, int value) {
    out.write(value & 0xff);
    out.write((value >> 8) & 0xff);
    out.write((value >> 16) & 0xff);
    out.write((value >> 24) & 0xff);
  }
}
