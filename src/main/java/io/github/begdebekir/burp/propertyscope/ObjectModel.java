package io.github.begdebekir.burp.propertyscope;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The object-model learner: pure, offline logic that turns a JSON response body into the list of property paths it
 * returns (types and samples), and that normalises resource paths into endpoint templates so that
 * {@code /api/users/42} and {@code /api/users/99} are learned as one template {@code /api/users/{id}}.
 *
 * <p>Everything here works on JSON strings only (no Montoya factory), so it is fully covered by the unit test.</p>
 */
public final class ObjectModel {

    private ObjectModel() {}

    /** A single property the API returns: its dotted path (arrays shown as {@code []}), leaf name, JSON type and a
     *  short sample value. */
    public static final class Prop {
        final String path;
        final String leaf;
        final String type;   // string | number | boolean | object | array | null
        final String sample;

        Prop(String path, String leaf, String type, String sample) {
            this.path = path;
            this.leaf = leaf;
            this.type = type;
            this.sample = sample;
        }

        public String path() { return path; }
        public String leaf() { return leaf; }
        public String type() { return type; }
        public String sample() { return sample; }
        public boolean scalar() { return type.equals("string") || type.equals("number") || type.equals("boolean"); }
        public boolean inList() { return path.contains("[]"); }
    }

    // ------------------------------------------------------------------ property discovery

    /** The leaf properties a JSON body returns, de-duplicated by path (first type/sample wins). Container nodes
     *  (objects/arrays) are walked into, not reported themselves, so the result is the set of value-bearing paths. */
    public static List<Prop> properties(String jsonBody) {
        Map<String, Prop> out = new LinkedHashMap<>();
        Object root = MiniJson.tryParse(jsonBody);
        if (root != null) collect(root, "", out);
        return new ArrayList<>(out.values());
    }

    private static void collect(Object node, String path, Map<String, Prop> out) {
        Map<String, Object> obj = MiniJson.asObject(node);
        if (obj != null) {
            for (Map.Entry<String, Object> e : obj.entrySet()) {
                String child = path.isEmpty() ? e.getKey() : path + "." + e.getKey();
                add(child, e.getKey(), e.getValue(), out);
            }
            return;
        }
        List<Object> arr = MiniJson.asList(node);
        if (arr != null) {
            String child = path + "[]";
            for (Object v : arr) add(child, leafOf(child), v, out);
        }
    }

    private static void add(String path, String leaf, Object v, Map<String, Prop> out) {
        if (v instanceof Map || v instanceof List) {
            collect(v, path, out);
        } else {
            out.putIfAbsent(path, new Prop(path, leaf, typeOf(v), sample(v)));
        }
    }

    private static String leafOf(String path) {
        int dot = path.lastIndexOf('.');
        String s = dot < 0 ? path : path.substring(dot + 1);
        return s.endsWith("[]") ? s.substring(0, s.length() - 2) : s;
    }

    static String typeOf(Object v) {
        if (v == null) return "null";
        if (v instanceof Boolean) return "boolean";
        if (v instanceof Number) return "number";
        if (v instanceof String) return "string";
        if (v instanceof Map) return "object";
        if (v instanceof List) return "array";
        return "string";
    }

    static String sample(Object v) {
        if (v == null) return "null";
        String s = v instanceof String str ? str : MiniJson.compact(v);
        return s.length() > 60 ? s.substring(0, 60) + "…" : s;
    }

    // ------------------------------------------------------------------ path normalisation

    private static final Pattern UUID = Pattern.compile("[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}");
    private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]{12,}");
    private static final Pattern NUM = Pattern.compile("\\d+");
    private static final Pattern TOKEN = Pattern.compile("(?=[A-Za-z0-9_-]*\\d)[A-Za-z0-9_-]{16,}");

    /** Replace id-like path segments (numbers, UUIDs, long hashes, long mixed tokens) with {@code {id}} so that every
     *  instance of a resource collapses to one endpoint template. The query string is dropped. */
    public static String normalizePath(String path) {
        if (path == null || path.isEmpty()) return "/";
        int q = path.indexOf('?');
        if (q >= 0) path = path.substring(0, q);
        String[] parts = path.split("/", -1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            String seg = parts[i];
            if (i > 0) sb.append('/');
            sb.append(isId(seg) ? "{id}" : seg);
        }
        String out = sb.toString();
        return out.isEmpty() ? "/" : out;
    }

    static boolean isId(String seg) {
        if (seg.isEmpty()) return false;
        if (NUM.matcher(seg).matches()) return true;
        if (UUID.matcher(seg).matches()) return true;
        if (HEX.matcher(seg).matches()) return true;
        return TOKEN.matcher(seg).matches();
    }

    /** Endpoint template string shown in the results and the matrix, e.g. {@code GET /api/users/{id}}. */
    public static String template(String method, String path) {
        return method.toUpperCase(Locale.ROOT) + " " + normalizePath(path);
    }
}
