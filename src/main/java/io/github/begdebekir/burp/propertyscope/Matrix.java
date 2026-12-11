package io.github.begdebekir.burp.propertyscope;

import java.util.ArrayList;
import java.util.List;

/**
 * The property matrix: endpoint template &times; property &rarr; returned / used-by-client / writable, exportable as
 * Markdown, CSV or HTML. Built from a snapshot of the learned model and the mass-assignment results; all cell text is
 * escaped before it reaches HTML (it originates from HTTP traffic).
 */
public final class Matrix {

    /** One (endpoint, property) cell of the matrix. */
    public static final class Entry {
        final String template;
        final String property;
        final String type;
        final boolean usedByClient;
        final String writable;   // confirmed | echoed only | not writable | untested

        public Entry(String template, String property, String type, boolean usedByClient, String writable) {
            this.template = template;
            this.property = property;
            this.type = type;
            this.usedByClient = usedByClient;
            this.writable = writable;
        }
    }

    private final List<Entry> entries;

    public Matrix(List<Entry> entries) {
        this.entries = new ArrayList<>(entries);
    }

    public int size() { return entries.size(); }

    private static final String[] COLS = {"Endpoint", "Property", "Type", "Returned", "Used by client", "Writable"};

    public String markdown() {
        StringBuilder sb = new StringBuilder("# PropertyScope property matrix\n\n");
        sb.append("| ").append(String.join(" | ", COLS)).append(" |\n");
        sb.append("|---|---|---|---|---|---|\n");
        for (Entry e : entries) {
            sb.append("| ").append(md(e.template)).append(" | ").append(md(e.property)).append(" | ").append(md(e.type))
                    .append(" | yes | ").append(e.usedByClient ? "yes" : "**no**").append(" | ").append(md(e.writable)).append(" |\n");
        }
        return sb.toString();
    }

    public String csv() {
        StringBuilder sb = new StringBuilder(String.join(",", COLS)).append('\n');
        for (Entry e : entries) {
            sb.append(csv(e.template)).append(',').append(csv(e.property)).append(',').append(csv(e.type))
                    .append(",yes,").append(e.usedByClient ? "yes" : "no").append(',').append(csv(e.writable)).append('\n');
        }
        return sb.toString();
    }

    public String html() {
        StringBuilder sb = new StringBuilder("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<title>PropertyScope property matrix</title><style>"
                + "body{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;margin:24px}"
                + "table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:5px 8px;text-align:left}"
                + "th{background:#f3f3f3}td.no{background:#ffe8cc;font-weight:bold}td.confirmed{background:#ffd9d9;font-weight:bold}"
                + "</style></head><body><h1>PropertyScope property matrix</h1><table><tr>");
        for (String c : COLS) sb.append("<th>").append(esc(c)).append("</th>");
        sb.append("</tr>");
        for (Entry e : entries) {
            sb.append("<tr><td>").append(esc(e.template)).append("</td><td>").append(esc(e.property)).append("</td><td>")
                    .append(esc(e.type)).append("</td><td>yes</td>")
                    .append(e.usedByClient ? "<td>yes</td>" : "<td class=\"no\">no</td>")
                    .append("confirmed".equals(e.writable) ? "<td class=\"confirmed\">" : "<td>").append(esc(e.writable)).append("</td></tr>");
        }
        return sb.append("</table></body></html>").toString();
    }

    private static String md(String s) { return s == null ? "" : s.replace("|", "\\|").replace("\n", " "); }

    private static String csv(String s) {
        if (s == null) return "";
        return (s.contains(",") || s.contains("\"") || s.contains("\n")) ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    private static String esc(String s) {
        return String.valueOf(s == null ? "" : s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
