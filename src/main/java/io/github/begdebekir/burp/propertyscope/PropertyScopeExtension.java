package io.github.begdebekir.burp.propertyscope;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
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
import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * PropertyScope — object-property-level authorization testing (OWASP API3:2023), learned from the application's own
 * JSON objects.
 *
 * <p>Passively, it builds endpoint templates from in-scope JSON responses (which properties each returns, with types
 * and samples) and an index of the property names the application's own JavaScript / HTML templates reference. A
 * property the API returns that no observed client code uses, and whose name is sensitive, is reported as
 * <b>excessive data exposure</b> — but only once some client code has actually been observed, so an incomplete
 * capture does not produce false positives.</p>
 *
 * <p>On an explicit context-menu action on a write request, it performs <b>verified mass assignment</b>: it pairs the
 * write with the read model of the same endpoint, injects type-appropriate changed values for privilege / ownership /
 * financial properties the client never sends, isolates each by bisection, and <b>reads the object back with the same
 * session</b>. Only a value that actually persisted is a finding; a value echoed in the write response but not stored
 * is reported as "echoed only" and is not a finding. Original values are restored afterwards.</p>
 */
public class PropertyScopeExtension implements BurpExtension {
    static final String NAME = "PropertyScope";

    static final String BG_EXPOSURE = "APIs that serialise a whole internal object into the response often return more "
            + "than the client needs. Properties the UI never uses — password hashes, tokens, internal flags, other "
            + "users' personal data — are still visible to anyone who reads the raw HTTP response. This is OWASP "
            + "API3:2023 (Broken Object Property Level Authorization / excessive data exposure).";
    static final String BG_MASS = "When a server binds a request body straight onto its model, a client can set "
            + "properties it was never offered in the UI — role, isAdmin, ownerId, balance — and change its own "
            + "privileges, ownership or balance. This is the writable side of OWASP API3:2023 (mass assignment).";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();

    // Learned model and usage index (shared across proxy / worker threads).
    private final Map<String, Endpoint> endpoints = new ConcurrentHashMap<>();
    private final Set<String> usage = ConcurrentHashMap.newKeySet();
    private final Set<String> reportedExposure = ConcurrentHashMap.newKeySet();
    private final Set<String> deferredNote = ConcurrentHashMap.newKeySet();
    private final Map<String, String> writableStatus = new ConcurrentHashMap<>(); // template|path -> writable verdict
    private final AtomicBoolean clientCodeObserved = new AtomicBoolean(false);

    // UI
    private JCheckBox learnFromProxy;
    private JCheckBox scopeOnly;
    private JCheckBox reportIssues;
    private JCheckBox restoreAfter;
    private JTextField readBackOverride;
    private JTextField customProps;
    private JSpinner delayMs;
    private JLabel stats;

    static final class Endpoint {
        final String template;
        final String method;
        volatile String url;
        final Map<String, ObjectModel.Prop> props = Collections.synchronizedMap(new LinkedHashMap<>());
        volatile HttpRequestResponse evidence;

        Endpoint(String template, String method, String url) {
            this.template = template;
            this.method = method;
            this.url = url;
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "propertyscope", 4);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.http().registerHttpHandler(new Learner());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            if (table != null) table.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — learns object models and client property usage from proxy traffic; "
                + "right-click a POST/PUT/PATCH request with a JSON body and choose \"PropertyScope: test mass assignment\".");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        learnFromProxy = new JCheckBox("Learn object models & client usage from proxy traffic", Ui.prefBool(api, "ps.learn", true));
        scopeOnly = new JCheckBox("In-scope traffic only", Ui.prefBool(api, "ps.scope", true));
        reportIssues = new JCheckBox("Report confirmed findings as Burp issues", Ui.prefBool(api, "ps.issues", true));
        restoreAfter = new JCheckBox("Restore original values after a mass-assignment test", Ui.prefBool(api, "ps.restore", true));
        readBackOverride = new JTextField(Ui.pref(api, "ps.readback", ""), 36);
        readBackOverride.setToolTipText("Optional: the URL or absolute path PropertyScope should GET to read the object back. "
                + "Leave blank to derive it from the write (same path for PUT/PATCH, the Location header for POST).");
        customProps = new JTextField(Ui.pref(api, "ps.custom", ""), 36);
        customProps.setToolTipText("Optional extra property names to treat as mass-assignment candidates, comma-separated.");
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ps.delay", "0"), 0), 0, 10000, 50));
        stats = new JLabel("Endpoints learned: 0 | Client property names: 0");

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton matrix = Ui.button("Export property matrix…", e -> exportMatrix());

        JPanel left = Ui.stack(
                Ui.row(learnFromProxy),
                Ui.row(scopeOnly, reportIssues),
                Ui.row(restoreAfter),
                Ui.field("Read-back URL / path (optional): ", readBackOverride),
                Ui.field("Extra candidate properties: ", customProps),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.row(save, matrix, stats));

        table = new ResultsTable(api,
                new String[]{"#", "Kind", "Endpoint", "Property", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("PropertyScope — object-property-level authorization");
        table.setColumnWidths(45, 110, 380, 160, 300);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("PropertyScope — object-property-level authorization (OWASP API3:2023)",
                "Learns each endpoint's object model and which properties the client actually uses. Flags <b>sensitive "
                        + "properties the API returns but the client never uses</b>, and — on an explicit action — "
                        + "<b>mass-assignable properties</b>, proven by reading the object back with the same session."), BorderLayout.NORTH);
        top.add(left, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    private void saveSettings() {
        Ui.savePrefBool(api, "ps.learn", learnFromProxy.isSelected());
        Ui.savePrefBool(api, "ps.scope", scopeOnly.isSelected());
        Ui.savePrefBool(api, "ps.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "ps.restore", restoreAfter.isSelected());
        Ui.savePref(api, "ps.readback", readBackOverride.getText());
        Ui.savePref(api, "ps.custom", customProps.getText());
        Ui.savePref(api, "ps.delay", String.valueOf(delayMs.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    private Set<String> customSet() {
        Set<String> out = ConcurrentHashMap.newKeySet();
        for (String s : customProps.getText().split("\\s*,\\s*")) if (!s.isBlank()) {
            out.add(s.trim().toLowerCase(Locale.ROOT));
            out.add(Sensitivity.norm(s.trim()));
        }
        return out;
    }

    private void updateStats() {
        Ui.later(() -> stats.setText("Endpoints learned: " + endpoints.size() + " | Client property names: " + usage.size()));
    }

    // ------------------------------------------------------------------ passive learning

    private final class Learner implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            try {
                if (learnFromProxy != null && learnFromProxy.isSelected()
                        && resp.toolSource().isFromTool(ToolType.PROXY)
                        && resp.body().length() > 0
                        && (scopeOnly == null || !scopeOnly.isSelected() || resp.initiatingRequest().isInScope())) {
                    MimeType mime = resp.mimeType();
                    HttpRequest req = resp.initiatingRequest();
                    HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, resp);
                    if (mime == MimeType.JSON && req.method().equalsIgnoreCase("GET")) {
                        Workers.run(api, pool, () -> learnModel(rr));
                    } else if (mime == MimeType.SCRIPT || mime == MimeType.HTML) {
                        Workers.run(api, pool, () -> learnUsage(rr));
                    }
                }
            } catch (Throwable t) {
                api.logging().logToError("PropertyScope learner failed: " + t, t);
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    private void learnModel(HttpRequestResponse rr) {
        String body = Net.body(rr);
        List<ObjectModel.Prop> props = ObjectModel.properties(body);
        if (props.isEmpty()) return;
        HttpRequest req = rr.request();
        String template = ObjectModel.template("GET", req.pathWithoutQuery());
        Endpoint ep = endpoints.computeIfAbsent(template, t -> new Endpoint(t, "GET", req.url()));
        ep.url = req.url();
        synchronized (ep.props) {
            for (ObjectModel.Prop p : props) ep.props.putIfAbsent(p.path(), p);
        }
        try { ep.evidence = rr.copyToTempFile(); } catch (Throwable ignored) { ep.evidence = rr; }
        updateStats();
        if (clientCodeObserved.get()) {
            evaluateExposure(ep);
        } else if (deferredNote.add(template) && hasSensitive(ep)) {
            log("not reporting data-exposure for " + template + " yet — no client JavaScript observed (avoids false positives).");
        }
    }

    private void learnUsage(HttpRequestResponse rr) {
        Set<String> names = UsageIndex.referencedNames(Net.body(rr));
        usage.addAll(names);
        clientCodeObserved.set(true);
        updateStats();
        // Newly observed client code can resolve properties that were deferred: re-evaluate every endpoint.
        for (Endpoint ep : endpoints.values()) evaluateExposure(ep);
    }

    private boolean hasSensitive(Endpoint ep) {
        synchronized (ep.props) {
            for (ObjectModel.Prop p : ep.props.values()) if (Sensitivity.sensitiveExposure(p.leaf(), p.inList())) return true;
        }
        return false;
    }

    private void evaluateExposure(Endpoint ep) {
        if (!clientCodeObserved.get()) return;
        List<ObjectModel.Prop> snapshot;
        synchronized (ep.props) { snapshot = new ArrayList<>(ep.props.values()); }
        for (ObjectModel.Prop p : snapshot) {
            if (usage.contains(p.leaf().toLowerCase(Locale.ROOT))) continue;      // used by the client
            if (!Sensitivity.sensitiveExposure(p.leaf(), p.inList())) continue;    // not sensitive
            String key = ep.template + "|" + p.path();
            if (!reportedExposure.add(key)) continue;                             // already reported
            addRow("EXPOSURE", ep.url, p.path(), "returned but not used by the client", ResultsTable.ORANGE,
                    evidenceMap("Response (" + ep.template + ")", ep.evidence));
            reportExposure(ep, p);
        }
    }

    private void reportExposure(Endpoint ep, ObjectModel.Prop p) {
        if (!reportIssues.isSelected() || ep.evidence == null) return;
        String detail = "The response to <b>" + Text.html(ep.template) + "</b> returns the property "
                + Issues.code(p.path()) + " (type " + Text.html(p.type()) + ", e.g. " + Issues.code(p.sample())
                + "), but no observed client JavaScript or HTML template ever reads a property of that name. The "
                + "property name is sensitive" + (p.inList() ? " (personal data inside a list response)" : "")
                + ", so it is being exposed to anyone who reads the raw response even though the application itself "
                + "does not use it.<br><br>PropertyScope reports this only after observing client code, so an "
                + "incomplete capture does not cause a false positive.";
        try {
            api.siteMap().add(Issues.issue(
                    "Excessive data exposure: sensitive property not used by the client (PropertyScope)",
                    detail,
                    "Return only the properties the client needs, using a response DTO / serializer allow-list. Never "
                            + "serialise credentials, tokens, internal flags or other users' personal data into a client "
                            + "response, even when the UI hides them.",
                    BG_EXPOSURE, ep.evidence, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                    Issues.markResponse(ep.evidence, "\"" + leafToken(p) + "\"")));
        } catch (Exception ignored) {
            // Community edition: issues unavailable; the table still shows the result.
        }
    }

    private static String leafToken(ObjectModel.Prop p) {
        String path = p.path();
        int dot = path.lastIndexOf('.');
        String s = dot < 0 ? path : path.substring(dot + 1);
        return s.endsWith("[]") ? s.substring(0, s.length() - 2) : s;
    }

    // ------------------------------------------------------------------ mass assignment

    private void pause() {
        int d = (Integer) delayMs.getValue();
        if (d > 0) Workers.sleep(d);
    }

    /** One probe of a candidate set: write all injected, read the object back as the owner, classify each candidate. */
    private final class Probe {
        final Set<MassAssign.Candidate> persisted = new java.util.LinkedHashSet<>();
        final Set<MassAssign.Candidate> echoed = new java.util.LinkedHashSet<>();
        HttpRequestResponse write;
        HttpRequestResponse read;
    }

    private Probe probe(HttpRequest owner, HttpRequest readBack, List<MassAssign.Candidate> set) {
        Probe pr = new Probe();
        String body = owner.bodyToString();
        for (MassAssign.Candidate c : set) body = MassAssign.setPath(body, c.path(), c.injected());
        pr.write = Net.send(api, owner.withBody(body));
        pause();
        pr.read = Net.send(api, readBack);
        pause();
        String readBody = Net.body(pr.read);
        String writeBody = Net.body(pr.write);
        Object readRoot = MiniJson.tryParse(readBody);
        for (MassAssign.Candidate c : set) {
            boolean p = readRoot != null && MassAssign.matches(MassAssign.getPath(readRoot, c.path()), c.injected());
            if (p) pr.persisted.add(c);
            else if (MassAssign.present(writeBody, c.path(), c.injected())) pr.echoed.add(c);
        }
        return pr;
    }

    /** Recursively isolate which candidates persist (bisection), recording each resolved candidate's verdict. */
    private void isolate(HttpRequest owner, HttpRequest readBack, List<MassAssign.Candidate> set,
                         Map<MassAssign.Candidate, String> verdicts, Map<MassAssign.Candidate, HttpRequestResponse[]> ev) {
        if (set.isEmpty()) return;
        Probe pr = probe(owner, readBack, set);
        List<MassAssign.Candidate> unresolved = new ArrayList<>();
        for (MassAssign.Candidate c : set) {
            if (pr.persisted.contains(c)) { verdicts.put(c, "confirmed"); ev.put(c, new HttpRequestResponse[]{pr.write, pr.read}); }
            else if (pr.echoed.contains(c)) { verdicts.put(c, "echoed"); ev.put(c, new HttpRequestResponse[]{pr.write, pr.read}); }
            else unresolved.add(c);
        }
        if (unresolved.isEmpty()) return;
        if (unresolved.size() == set.size()) {
            if (set.size() == 1) return;                       // a single candidate that does not persist: not writable
            int mid = set.size() / 2;
            isolate(owner, readBack, new ArrayList<>(set.subList(0, mid)), verdicts, ev);
            isolate(owner, readBack, new ArrayList<>(set.subList(mid, set.size())), verdicts, ev);
        } else {
            isolate(owner, readBack, unresolved, verdicts, ev);   // strictly smaller: some were resolved
        }
    }

    void testMassAssignment(HttpRequestResponse base) {
        try {
            HttpRequest owner = base.request();
            HttpRequest readBack = buildReadBack(owner, readBackOverride.getText(), null);
            if (readBack == null) {
                addRow("MASS-ASSIGN", owner.url(), "—", "UNVERIFIABLE · no read-back could be derived",
                        null, evidenceMap("Write request", base));
                return;
            }
            HttpRequestResponse control = Net.send(api, readBack);
            pause();
            if (!Net.ok(control) || Net.status(control) < 200 || Net.status(control) >= 300) {
                addRow("MASS-ASSIGN", owner.url(), "—",
                        "UNVERIFIABLE · object not readable back (status " + Net.status(control) + ")",
                        null, evidenceMap("Read-back", control));
                return;
            }
            List<MassAssign.Candidate> cands = MassAssign.candidates(Net.body(control), owner.bodyToString(), customSet());
            if (cands.isEmpty()) {
                addRow("MASS-ASSIGN", owner.url(), "—",
                        "no candidate properties (nothing in the read model that the client omits)", null,
                        evidenceMap("Read model", control));
                return;
            }
            String base64 = Text.rand(6).toLowerCase(Locale.ROOT);
            int idx = 0;
            for (MassAssign.Candidate c : cands) c.injected = MassAssign.injection(c.type(), c.original(), "ps" + base64 + (idx++));

            Map<MassAssign.Candidate, String> verdicts = new LinkedHashMap<>();
            Map<MassAssign.Candidate, HttpRequestResponse[]> ev = new LinkedHashMap<>();
            isolate(owner, readBack, cands, verdicts, ev);

            List<MassAssign.Candidate> confirmed = new ArrayList<>();
            List<String> notWritable = new ArrayList<>();
            for (MassAssign.Candidate c : cands) {
                String v = verdicts.get(c);
                if ("confirmed".equals(v)) {
                    confirmed.add(c);
                    boolean high = Sensitivity.privileged(c.leaf());
                    writableStatus.put(templateOf(owner) + "|" + c.path(), "confirmed");
                    addRow("MASS-ASSIGN", owner.url(), c.leaf(),
                            "CONFIRMED (persisted) · writable " + Sensitivity.category(c.leaf()) + " property",
                            high ? ResultsTable.RED : ResultsTable.ORANGE, massEvidence(base, control, ev.get(c)));
                    reportMassAssignment(base, c, high, ev.get(c));
                } else if ("echoed".equals(v)) {
                    writableStatus.put(templateOf(owner) + "|" + c.path(), "echoed only");
                    addRow("MASS-ASSIGN", owner.url(), c.leaf(),
                            "echoed only (not persisted) — not a finding", null, massEvidence(base, control, ev.get(c)));
                } else {
                    writableStatus.put(templateOf(owner) + "|" + c.path(), "not writable");
                    notWritable.add(c.leaf());
                }
            }
            if (!notWritable.isEmpty()) {
                addRow("MASS-ASSIGN", owner.url(), Text.truncate(String.join(", ", notWritable), 60),
                        "not writable (enforced) · " + notWritable.size() + " candidate(s)", null,
                        evidenceMap("Read model", control));
            }
            restore(owner, readBack, confirmed);
        } catch (Throwable t) {
            log("error testing " + base.request().url() + ": " + t);
            api.logging().logToError(sw(t));
        }
    }

    private void restore(HttpRequest owner, HttpRequest readBack, List<MassAssign.Candidate> confirmed) {
        if (!restoreAfter.isSelected() || confirmed.isEmpty()) return;
        try {
            String body = owner.bodyToString();
            boolean any = false;
            for (MassAssign.Candidate c : confirmed) {
                if (c.original() == null) continue;
                body = MassAssign.setPath(body, c.path(), c.original());
                any = true;
            }
            if (!any) return;
            Net.send(api, owner.withBody(body));
            pause();
            HttpRequestResponse after = Net.send(api, readBack);
            pause();
            Object root = MiniJson.tryParse(Net.body(after));
            int restored = 0;
            for (MassAssign.Candidate c : confirmed) {
                if (c.original() != null && root != null && MassAssign.matches(MassAssign.getPath(root, c.path()), c.original())) restored++;
            }
            log("restored " + restored + "/" + confirmed.size() + " original value(s) after the mass-assignment test on " + owner.url());
        } catch (RuntimeException e) {
            log("could not fully restore original values on " + owner.url() + " (best effort): " + e);
        }
    }

    private void reportMassAssignment(HttpRequestResponse base, MassAssign.Candidate c, boolean high, HttpRequestResponse[] e) {
        if (!reportIssues.isSelected()) return;
        String detail = "The write <b>" + Text.html(base.request().method() + " " + base.request().url()) + "</b> accepted the "
                + "property " + Issues.code(c.path()) + ", which the client never sends but the endpoint's own read model "
                + "returns. PropertyScope injected a changed value and then <b>read the object back with the same session</b>: "
                + "the injected value had persisted, which proves the property is mass-assignable.<br><br>It is a "
                + Text.html(Sensitivity.category(c.leaf())) + " property, so an attacker can change their own "
                + Text.html(Sensitivity.category(c.leaf())) + " state. The evidence requests (the write and the owner read-back) "
                + "are attached.";
        try {
            api.siteMap().add(Issues.issue(
                    "Mass assignment: property writable although the client never sends it (PropertyScope)",
                    detail,
                    "Bind request bodies to an explicit allow-list of fields (a DTO), never the model directly. Reject "
                            + "unknown properties, and enforce authorization server-side on privilege, ownership and "
                            + "financial fields before applying a change.",
                    BG_MASS, base, high ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                    base, e == null ? null : e[0], e == null ? null : e[1]));
        } catch (Exception ignored) {
            // Community edition
        }
    }

    // ------------------------------------------------------------------ read-back request

    /** Build the GET that reads the written object back, keeping the owner's own headers (same session). */
    static HttpRequest buildReadBack(HttpRequest write, String override, String location) {
        String path;
        if (override != null && !override.isBlank()) {
            String o = override.trim();
            path = o.startsWith("http") ? pathFromUrl(o) : o;
        } else if (location != null && !location.isBlank()) {
            path = location.startsWith("http") ? pathFromUrl(location) : location.trim();
        } else {
            path = write.pathWithoutQuery();
        }
        if (path == null || path.isEmpty()) return null;
        HttpRequest r = write.withMethod("GET").withPath(path).withBody("");
        r = Net.removeHeaderAll(r, "Content-Type");
        r = Net.removeHeaderAll(r, "Content-Length");
        return r;
    }

    static String pathFromUrl(String url) {
        int s = url.indexOf("://");
        if (s < 0) return url;
        int slash = url.indexOf('/', s + 3);
        return slash < 0 ? "/" : url.substring(slash);
    }

    private String templateOf(HttpRequest req) {
        return ObjectModel.template("GET", req.pathWithoutQuery());
    }

    // ------------------------------------------------------------------ matrix / rows / helpers

    Matrix matrix() {
        List<Matrix.Entry> entries = new ArrayList<>();
        for (Endpoint ep : endpoints.values()) {
            List<ObjectModel.Prop> snapshot;
            synchronized (ep.props) { snapshot = new ArrayList<>(ep.props.values()); }
            for (ObjectModel.Prop p : snapshot) {
                boolean used = usage.contains(p.leaf().toLowerCase(Locale.ROOT));
                String w = writableStatus.getOrDefault(ep.template + "|" + p.path(), "untested");
                entries.add(new Matrix.Entry(ep.template, p.path(), p.type(), used, w));
            }
        }
        return new Matrix(entries);
    }

    private void exportMatrix() {
        Matrix m = matrix();
        if (m.size() == 0) {
            JOptionPane.showMessageDialog(Ui.frame(api), "No object models learned yet. Browse the application through Burp first.");
            return;
        }
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("propertyscope-matrix.html"));
        if (fc.showSaveDialog(Ui.frame(api)) != JFileChooser.APPROVE_OPTION) return;
        File f = fc.getSelectedFile();
        String name = f.getName().toLowerCase(Locale.ROOT);
        String content = name.endsWith(".md") ? m.markdown() : name.endsWith(".csv") ? m.csv() : m.html();
        try {
            java.nio.file.Files.writeString(f.toPath(), content, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(Ui.frame(api), "Export failed: " + ex.getMessage());
        }
    }

    private LinkedHashMap<String, HttpRequestResponse> evidenceMap(String label, HttpRequestResponse rr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(label, rr);
        return m;
    }

    private LinkedHashMap<String, HttpRequestResponse> massEvidence(HttpRequestResponse base, HttpRequestResponse control, HttpRequestResponse[] e) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Owner write (original)", base);
        m.put("Control read model", control);
        if (e != null && e[0] != null) m.put("Injected write", e[0]);
        if (e != null && e[1] != null) m.put("Owner read-back", e[1]);
        return m;
    }

    private void addRow(String kind, String endpoint, String property, String verdict, Color color,
                        LinkedHashMap<String, HttpRequestResponse> msgs) {
        table.add(new Object[]{counter.incrementAndGet(), kind, Text.truncate(endpoint, 200), property, verdict}, color, msgs);
    }

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String sw(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    static boolean isWrite(HttpRequest req) {
        switch (req.method().toUpperCase(Locale.ROOT)) {
            case "POST": case "PUT": case "PATCH": return true;
            default: return false;
        }
    }

    static boolean isJsonObjectBody(HttpRequest req) {
        String ct = req.headerValue("Content-Type");
        String b = req.bodyToString().trim();
        boolean json = (ct != null && ct.toLowerCase(Locale.ROOT).contains("json")) || b.startsWith("{");
        return json && MiniJson.asObject(MiniJson.tryParse(req.bodyToString())) != null;
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequestResponse> writes = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr != null && isWrite(rr.request()) && isJsonObjectBody(rr.request())) writes.add(rr);
            if (writes.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("PropertyScope: test mass assignment (" + writes.size() + ", read-back verified)");
            item.addActionListener(e -> {
                for (HttpRequestResponse rr : writes) {
                    Workers.run(api, pool, () -> {
                        HttpRequestResponse b = Net.ok(rr) ? rr : Net.send(api, rr.request());
                        if (b != null) testMassAssignment(b);
                    });
                }
            });
            return List.of(item);
        }
    }
}
