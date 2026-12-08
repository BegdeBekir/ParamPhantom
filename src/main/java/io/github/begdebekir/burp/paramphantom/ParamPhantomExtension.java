package io.github.begdebekir.burp.paramphantom;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.ContentType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** ParamPhantom — hidden parameter discovery and JSON mass-assignment testing. */
public class ParamPhantomExtension implements BurpExtension {
    static final String NAME = "ParamPhantom";
    static final String BG = "Applications often accept parameters that are not visible in the UI: debug switches, legacy options or model fields. "
            + "Hidden parameters widen the attack surface; writable model fields (mass assignment) can let users change their own role, price or owner.";

    enum Location { QUERY, BODY, JSON, HEADER }

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private JSpinner chunk;
    private JSpinner budget;
    private JLabel status;
    private volatile List<String> customWords;
    private volatile List<String> customHeaders;
    private final AtomicInteger n = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "paramphantom", 2);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.logging().logToOutput(NAME + " loaded — right-click a request → ParamPhantom.");
    }

    private JComponent buildUi() {
        chunk = new JSpinner(new SpinnerNumberModel(40, 1, 500, 5));
        budget = new JSpinner(new SpinnerNumberModel(400, 10, 20000, 50));
        status = new JLabel("Built-in wordlist: " + Guesser.WORDLIST.size() + " names");
        JButton load = Ui.button("Load custom wordlist…", e -> {
            List<String> w = Ui.loadWordlist(Ui.frame(api));
            if (w != null) {
                customWords = w;
                status.setText("Custom wordlist: " + w.size() + " names (+ built-in)");
            }
        });
        JButton loadH = Ui.button("Load header wordlist…", e -> {
            List<String> w = Ui.loadWordlist(Ui.frame(api));
            if (w != null) {
                customHeaders = w;
                status.setText("Custom header wordlist: " + w.size() + " names (+ " + Guesser.HEADER_WORDLIST.size() + " built-in)");
            }
        });
        table = new ResultsTable(api, new String[]{"#", "URL", "Location", "Parameter", "Evidence"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setColumnWidths(40, 420, 90, 180, 360);
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ParamPhantom — hidden parameters & mass assignment",
                "Right-click a request → <b>ParamPhantom</b>. Parameters are guessed in batches with unique values; reflections identify a "
                        + "parameter at once, behaviour changes are bisected down to the responsible parameter. JSON bodies can also be tested for mass assignment."), BorderLayout.NORTH);
        top.add(Ui.row(new JLabel("Params per request:"), chunk, new JLabel("Max requests per run:"), budget, load, loadH, status), BorderLayout.SOUTH);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    static HttpRequest build(HttpRequest req, Location loc, Map<String, ?> params) {
        switch (loc) {
            case QUERY: {
                Map<String, String> s = new LinkedHashMap<>();
                params.forEach((k, v) -> s.put(k, String.valueOf(v)));
                String q = Guesser.addToQuery(req.query(), s);
                return req.withPath(req.pathWithoutQuery() + "?" + q);
            }
            case BODY: {
                Map<String, String> s = new LinkedHashMap<>();
                params.forEach((k, v) -> s.put(k, String.valueOf(v)));
                return req.withBody(Guesser.addToQuery(req.bodyToString(), s));
            }
            case HEADER: {
                HttpRequest r = req;
                for (Map.Entry<String, ?> e : params.entrySet()) r = Net.setHeader(r, e.getKey(), String.valueOf(e.getValue()));
                return r;
            }
            default: {
                String b = Guesser.addToJson(req.bodyToString(), params);
                return b == null ? req : req.withBody(b);
            }
        }
    }

    static List<Location> locations(HttpRequest req) {
        List<Location> l = new ArrayList<>();
        l.add(Location.QUERY);
        if (req.contentType() == ContentType.URL_ENCODED) l.add(Location.BODY);
        if (req.contentType() == ContentType.JSON && MiniJson.asObject(MiniJson.tryParse(req.bodyToString())) != null) l.add(Location.JSON);
        l.add(Location.HEADER);
        return l;
    }

    private Guesser.Obs obs(HttpRequestResponse rr) {
        return rr == null ? null : new Guesser.Obs(Net.status(rr), Net.length(rr), Net.body(rr));
    }

    void guess(HttpRequestResponse original, Location loc) {
        HttpRequest req = original.request();
        Guesser.Obs a = obs(Net.send(api, req));
        Guesser.Obs b = obs(Net.send(api, req));
        if (a == null || b == null) return;
        Guesser.Baseline base = new Guesser.Baseline(a, b);
        if (!base.stable()) api.logging().logToOutput("ParamPhantom: " + req.url() + " is not stable between identical requests; only reflections are reliable.");

        Set<String> existing = new HashSet<>();
        Set<String> words = new LinkedHashSet<>();
        if (loc == Location.HEADER) {
            req.headers().forEach(h -> existing.add(h.name().toLowerCase(java.util.Locale.ROOT)));
            for (String w : Guesser.HEADER_WORDLIST) if (!existing.contains(w.toLowerCase(java.util.Locale.ROOT))) words.add(w);
            if (customHeaders != null) for (String w : customHeaders) if (!existing.contains(w.toLowerCase(java.util.Locale.ROOT))) words.add(w);
        } else {
            for (ParsedHttpParameter p : req.parameters()) existing.add(p.name());
            words.addAll(Guesser.WORDLIST);
            if (customWords != null) words.addAll(customWords);
            words.removeAll(existing);
        }
        List<String> names = new ArrayList<>(words);

        String prefix = "pp" + Text.rand(4);
        Map<String, HttpRequestResponse> lastByKey = new LinkedHashMap<>();
        int size = loc == Location.QUERY ? Math.min((Integer) chunk.getValue(), 60)
                : loc == Location.HEADER ? Math.min((Integer) chunk.getValue(), 20) : (Integer) chunk.getValue();
        Ui.later(() -> status.setText("Guessing " + names.size() + " names in " + loc + " of " + Text.truncate(req.url(), 80) + "…"));
        List<Guesser.Hit> hits = Guesser.discover(names, prefix, size, base, params -> {
            HttpRequestResponse rr = Net.send(api, build(req, loc, params));
            if (rr != null && params.size() == 1) lastByKey.put(params.keySet().iterator().next(), rr);
            if (rr != null) lastByKey.put("__last", rr);
            return obs(rr);
        }, (Integer) budget.getValue());

        for (Guesser.Hit h : hits) {
            HttpRequestResponse ev = lastByKey.get(h.name());
            if (ev == null) ev = Net.send(api, build(req, loc, Map.of(h.name(), prefix + "0000z")));
            table.add(new Object[]{n.incrementAndGet(), Text.truncate(req.url(), 160), loc.name(), h.name(), h.reason()}, ResultsTable.YELLOW, "Request", ev);
            report(original, ev, (loc == Location.HEADER ? "Hidden header discovered: " : "Hidden parameter discovered: ") + h.name(),
                    "Adding the " + (loc == Location.HEADER ? "request header" : loc.name().toLowerCase() + " parameter") + " " + Issues.code(h.name()) + " changes the response (" + Text.html(h.reason()) + ").",
                    AuditIssueSeverity.INFORMATION, AuditIssueConfidence.FIRM);
        }
        Ui.later(() -> status.setText("Done: " + hits.size() + " hidden parameter(s) in " + Text.truncate(req.url(), 80)));
    }

    void massAssignment(HttpRequestResponse original) {
        HttpRequest req = original.request();
        if (MiniJson.asObject(MiniJson.tryParse(req.bodyToString())) == null) {
            api.logging().logToOutput("ParamPhantom: mass assignment needs a JSON object body.");
            return;
        }
        Guesser.Obs a = obs(Net.send(api, req));
        Guesser.Obs b = obs(Net.send(api, req));
        if (a == null || b == null) return;
        Guesser.Baseline base = new Guesser.Baseline(a, b);
        int found = 0;
        for (Map.Entry<String, Object> f : Guesser.MASS_ASSIGNMENT.entrySet()) {
            if (req.bodyToString().contains("\"" + f.getKey() + "\"")) continue;
            Map<String, Object> one = new LinkedHashMap<>();
            one.put(f.getKey(), f.getValue());
            HttpRequestResponse rr = Net.send(api, build(req, Location.JSON, one));
            Guesser.Obs o = obs(rr);
            if (o == null) continue;
            String why = base.differs(o);
            boolean adopted = Guesser.adopted(a.body(), o.body(), f.getKey(), f.getValue());
            boolean echoed = adopted || (o.body().contains("\"" + f.getKey() + "\"") && !a.body().contains("\"" + f.getKey() + "\""));
            if (why == null && !echoed) continue;
            found++;
            String reason = adopted ? "response now shows " + f.getKey() + " = " + MiniJson.compact(f.getValue()) + (why == null ? "" : "; " + why)
                    : echoed ? "field echoed back in response" + (why == null ? "" : "; " + why) : why;
            table.add(new Object[]{n.incrementAndGet(), Text.truncate(req.url(), 160), "MASS-ASSIGN", f.getKey() + " = " + MiniJson.compact(f.getValue()), reason},
                    echoed ? ResultsTable.RED : ResultsTable.ORANGE, "Request", Issues.mark(rr, "\"" + f.getKey() + "\"", "\"" + f.getKey() + "\""));
            report(original, rr, "Possible mass assignment: " + f.getKey(),
                    "Adding " + Issues.code("\"" + f.getKey() + "\": " + MiniJson.compact(f.getValue())) + " to the JSON body was accepted (" + Text.html(reason)
                            + "). Check whether the value was persisted (e.g. fetch the object again).",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.TENTATIVE);
        }
        int total = found;
        Ui.later(() -> status.setText("Mass assignment: " + total + " field(s) changed the response for " + Text.truncate(req.url(), 80)));
    }

    /**
     * Server-side parameter pollution: the front-end copies a parameter into a request to an internal API without URL-encoding it.
     * A '#' then cuts off the rest of the internal query, and '&name=value' adds a parameter the internal API sees.
     */
    void pollution(HttpRequestResponse original) {
        HttpRequest req = original.request();
        Guesser.Obs a = obs(Net.send(api, req));
        Guesser.Obs b = obs(Net.send(api, req));
        if (a == null || b == null) return;
        Guesser.Baseline base = new Guesser.Baseline(a, b);
        int found = 0, tested = 0;
        for (ParsedHttpParameter p : req.parameters()) {
            if (p.type() != burp.api.montoya.http.message.params.HttpParameterType.URL
                    && p.type() != burp.api.montoya.http.message.params.HttpParameterType.BODY) continue;
            String v = java.net.URLDecoder.decode(p.value().replace("+", "%20"), java.nio.charset.StandardCharsets.UTF_8);
            if (v.isEmpty()) continue;
            tested++;
            String junk = "zq" + Text.rand(5), injected = "zp" + Text.rand(5);
            HttpRequestResponse garbageRr = Net.send(api, Net.withParamValue(req, p, v + junk));
            HttpRequestResponse truncRr = Net.send(api, Net.withParamValue(req, p, v + "#" + junk));
            HttpRequestResponse injectRr = Net.send(api, Net.withParamValue(req, p, v + "&" + injected + "=1"));
            Guesser.Obs g = obs(garbageRr), t = obs(truncRr), in = obs(injectRr);
            if (g == null || t == null || in == null) continue;
            List<String> proofs = new ArrayList<>();
            HttpRequestResponse ev = null;
            // The internal API saw our parameter name (typically "unsupported parameter: zp…") although the front-end never shows our values.
            if (in.body().contains(injected) && !g.body().contains(junk) && !a.body().contains(injected)) {
                proofs.add("an injected '&" + injected + "=1' is named in the response: the value is copied unencoded into a query string");
                ev = Issues.mark(injectRr, injected, injected);
            }
            // '#' ends the internal URL: "v#junk" behaves unlike "vjunk" (junk ignored), while "vjunk" itself is not a valid value.
            boolean garbageChanges = base.differs(g) != null;
            boolean truncDiffersFromGarbage = new Guesser.Baseline(g, g).differs(t) != null;
            if (garbageChanges && truncDiffersFromGarbage && !t.body().contains(junk)) {
                proofs.add("'" + v + "#…' is treated like '" + v + "' cut short, unlike '" + v + junk + "': '#' truncates a server-side URL");
                if (ev == null) ev = truncRr;
            }
            if (proofs.isEmpty()) continue;
            found++;
            String name = p.name() + " (" + p.type() + ")";
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Original", original);
            msgs.put("Junk suffix", garbageRr);
            msgs.put("# truncation", truncRr);
            msgs.put("& injection", injectRr);
            table.add(new Object[]{n.incrementAndGet(), Text.truncate(req.url(), 160), "SSPP", name, String.join("; ", proofs)}, ResultsTable.RED, msgs);
            try {
                api.siteMap().add(Issues.issue("Server-side parameter pollution: " + p.name(),
                        "The parameter " + Issues.code(p.name()) + " is placed into a request to another (internal) API without URL-encoding:"
                                + Issues.ul(proofs.stream().map(Text::html).toList())
                                + "An attacker can add parameters to that internal request (for example <code>&amp;role=admin</code> or "
                                + "<code>&amp;field=password_reset_token</code>) or cut off parameters the front-end appends (filters, tenant or ownership checks).",
                        "URL-encode every value before it is placed into a URL for a back-end request, or build the request with a proper URL builder.",
                        BG, original, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, ev == null ? injectRr : ev, garbageRr, truncRr));
            } catch (Exception ignored) {
                // Community edition
            }
        }
        int f = found, t = tested;
        Ui.later(() -> status.setText("Parameter pollution: " + f + " of " + t + " parameter(s) reach an internal request unencoded"));
    }

    private void report(HttpRequestResponse base, HttpRequestResponse ev, String name, String detail, AuditIssueSeverity sev, AuditIssueConfidence conf) {
        try {
            api.siteMap().add(Issues.issue(name, detail,
                    "Reject unknown parameters, remove debug options from production and bind request data to explicit allow-listed fields (DTOs).",
                    BG, base, sev, conf, ev));
        } catch (Exception ignored) {
            // Community edition
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            HttpRequest first = sel.get(0).request();
            List<Component> items = new ArrayList<>();
            for (Location loc : locations(first)) {
                JMenuItem it = new JMenuItem("ParamPhantom: guess hidden " + switch (loc) {
                    case QUERY -> "URL parameters";
                    case BODY -> "body parameters";
                    case JSON -> "JSON keys";
                    case HEADER -> "request headers (" + Guesser.HEADER_WORDLIST.size() + ")";
                });
                it.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> guess(rr, loc))));
                items.add(it);
            }
            if (first.parameters().stream().anyMatch(p -> p.type() == burp.api.montoya.http.message.params.HttpParameterType.URL
                    || p.type() == burp.api.montoya.http.message.params.HttpParameterType.BODY)) {
                JMenuItem sp = new JMenuItem("ParamPhantom: test server-side parameter pollution (# and & in values)");
                sp.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> pollution(rr))));
                items.add(sp);
            }
            if (locations(first).contains(Location.JSON)) {
                JMenuItem ma = new JMenuItem("ParamPhantom: test JSON mass assignment (" + Guesser.MASS_ASSIGNMENT.size() + " fields)");
                ma.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> massAssignment(rr))));
                items.add(ma);
            }
            return items;
        }
    }
}
