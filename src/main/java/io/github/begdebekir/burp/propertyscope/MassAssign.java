package io.github.begdebekir.burp.propertyscope;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The mass-assignment logic at the JSON-string level: pick candidate properties (present in the read model, absent
 * from the write body, and interesting), build a type-appropriate changed value for each, write the value into a body
 * at a dotted path, read a value back out of a response, and decide whether an injected value was persisted.
 *
 * <p>All of this is pure (no Montoya factory), so the verdict logic is exercised by the unit test without building any
 * HttpRequest, exactly as WriteProof's ReadBack keeps {@code markJson}/{@code jsonFields} testable.</p>
 */
public final class MassAssign {

    private MassAssign() {}

    /** A candidate property to try writing, with its read-model type and current value. */
    public static final class Candidate {
        final String path;
        final String leaf;
        final String type;
        final Object original;   // value from the read model (for a boolean flip and for restore)
        Object injected;         // filled in by the engine

        Candidate(String path, String leaf, String type, Object original) {
            this.path = path;
            this.leaf = leaf;
            this.type = type;
            this.original = original;
        }

        public String path() { return path; }
        public String leaf() { return leaf; }
        public String type() { return type; }
        public Object original() { return original; }
        public Object injected() { return injected; }
    }

    /**
     * Candidate properties = present in the read model, absent from the write body, scalar, not inside a list, and
     * "interesting" (a privilege/ownership/financial field, or a name the user listed). Benign fields the client
     * already sends are never touched, which keeps false positives down.
     */
    public static List<Candidate> candidates(String readModelBody, String writeBody, Set<String> custom) {
        Set<String> writeLeaves = new java.util.HashSet<>();
        for (ObjectModel.Prop p : ObjectModel.properties(writeBody)) writeLeaves.add(p.leaf().toLowerCase(Locale.ROOT));
        Object readRoot = MiniJson.tryParse(readModelBody);

        List<Candidate> out = new ArrayList<>();
        for (ObjectModel.Prop p : ObjectModel.properties(readModelBody)) {
            if (!p.scalar() || p.inList()) continue;
            String leaf = p.leaf().toLowerCase(Locale.ROOT);
            if (writeLeaves.contains(leaf)) continue;
            boolean interesting = Sensitivity.privileged(p.leaf()) || custom.contains(leaf)
                    || custom.contains(Sensitivity.norm(p.leaf()));
            if (!interesting) continue;
            Object original = getPath(readRoot, p.path());
            out.add(new Candidate(p.path(), p.leaf(), p.type(), original));
        }
        return out;
    }

    /** A type-appropriate changed value distinct from the original: flip a boolean, a distinctive number, or a marker
     *  string (the engine passes a fresh marker so every run is unique). */
    public static Object injection(String type, Object original, String marker) {
        switch (type) {
            case "boolean":
                if (original instanceof Boolean b) return !b;
                return Boolean.TRUE;
            case "number":
                long distinctive = 909909909L;
                if (original instanceof Number n && n.longValue() == distinctive) distinctive = 808808808L;
                return distinctive;
            default:
                return marker;
        }
    }

    /** Set {@code value} at {@code dottedPath} in a JSON object body, creating intermediate objects as needed.
     *  Returns the body unchanged if it is not a JSON object. */
    public static String setPath(String body, String dottedPath, Object value) {
        Object root = MiniJson.tryParse(body);
        Map<String, Object> obj = MiniJson.asObject(root);
        if (obj == null) return body;
        String[] parts = dottedPath.split("\\.");
        Map<String, Object> node = obj;
        for (int i = 0; i < parts.length - 1; i++) {
            Object child = node.get(parts[i]);
            Map<String, Object> childObj = MiniJson.asObject(child);
            if (childObj == null) {
                childObj = new LinkedHashMap<>();
                node.put(parts[i], childObj);
            }
            node = childObj;
        }
        node.put(parts[parts.length - 1], value);
        return MiniJson.compact(root);
    }

    /** Read the value at {@code dottedPath} out of a parsed JSON tree, or null if absent / not an object path. */
    public static Object getPath(Object root, String dottedPath) {
        Object node = root;
        for (String part : dottedPath.split("\\.")) {
            Map<String, Object> obj = MiniJson.asObject(node);
            if (obj == null || !obj.containsKey(part)) return null;
            node = obj.get(part);
        }
        return node;
    }

    /** Whether a value read back equals the injected value (numeric comparison is value-based, not Long-vs-Double). */
    public static boolean matches(Object readValue, Object injected) {
        if (injected instanceof Boolean) return injected.equals(readValue);
        if (injected instanceof Number inj) return readValue instanceof Number rv && rv.longValue() == inj.longValue();
        if (injected instanceof String) return injected.equals(readValue);
        return false;
    }

    /** Whether the injected value for {@code path} is present in a response body (used for the "echoed only" case). */
    public static boolean present(String responseBody, String path, Object injected) {
        Object root = MiniJson.tryParse(responseBody);
        if (root != null && matches(getPath(root, path), injected)) return true;
        // Fall back to a substring check for a marker string, in case the echo is reshaped.
        return injected instanceof String s && responseBody != null && responseBody.contains(s);
    }
}
