package io.github.begdebekir.burp.propertyscope;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The front-end usage index: pure, offline extraction of the property names a piece of client code references, so that
 * a property the API returns but no observed client code ever reads can be identified. Works on JavaScript and HTML
 * template source as plain text; names are returned lower-cased for case-insensitive matching.
 *
 * <p>Recognised forms: member access ({@code obj.name}, {@code obj?.name}), bracket access ({@code obj["name"]}),
 * object destructuring ({@code const {id, name} = user}) and template bindings ({@code {{ name }}},
 * {@code ${user.name}}).</p>
 */
public final class UsageIndex {

    private UsageIndex() {}

    private static final Pattern MEMBER = Pattern.compile("\\.\\s*([A-Za-z_$][\\w$]*)");
    private static final Pattern BRACKET = Pattern.compile("\\[\\s*[\"']([A-Za-z_$][\\w$]*)[\"']\\s*\\]");
    private static final Pattern DESTRUCTURE = Pattern.compile("\\{([^{}]*)\\}\\s*=[^=]");
    private static final Pattern MUSTACHE = Pattern.compile("\\{\\{\\s*([\\w.$]+)");
    private static final Pattern IDENT = Pattern.compile("[A-Za-z_$][\\w$]*");

    /** Property names referenced by the given client source, lower-cased. */
    public static Set<String> referencedNames(String source) {
        Set<String> out = new LinkedHashSet<>();
        if (source == null || source.isEmpty()) return out;

        Matcher m = MEMBER.matcher(source);
        while (m.find()) out.add(m.group(1).toLowerCase(Locale.ROOT));

        m = BRACKET.matcher(source);
        while (m.find()) out.add(m.group(1).toLowerCase(Locale.ROOT));

        m = DESTRUCTURE.matcher(source);
        while (m.find()) {
            for (String piece : m.group(1).split(",")) {
                String key = piece.contains(":") ? piece.substring(0, piece.indexOf(':')) : piece;
                Matcher id = IDENT.matcher(key);
                if (id.find()) out.add(id.group().toLowerCase(Locale.ROOT));
            }
        }

        m = MUSTACHE.matcher(source);
        while (m.find()) {
            String ref = m.group(1);
            int dot = ref.lastIndexOf('.');
            String leaf = dot < 0 ? ref : ref.substring(dot + 1);
            if (!leaf.isEmpty()) out.add(leaf.toLowerCase(Locale.ROOT));
        }
        return out;
    }
}
