package io.github.begdebekir.burp.paramphantom;

import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.common.Similarity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Pure hidden-parameter discovery engine: batching, response diffing and bisection. */
public final class Guesser {
    private Guesser() {}

    /** What we know about one response. */
    public record Obs(int status, int length, String body) {}

    /** Why a parameter was flagged. */
    public record Hit(String name, String reason) {}

    /** Stable reference behaviour measured from two identical baseline requests. */
    public static final class Baseline {
        final Obs a;
        final Obs b;
        final int noise;
        final boolean stable;

        public Baseline(Obs a, Obs b) {
            this.a = a;
            this.b = b;
            this.noise = Math.abs(a.length() - b.length());
            this.stable = a.status() == b.status() && Similarity.score(a.body(), b.body()) > 0.97;
        }

        public boolean stable() {
            return stable;
        }

        /** Null if the observation looks like the baseline, else a short reason. */
        public String differs(Obs o) {
            if (o == null) return null;
            if (o.status() != a.status()) return "status " + a.status() + " → " + o.status();
            int tolerance = Math.max(noise * 2 + 8, a.length() / 50);
            int d = Math.abs(o.length() - a.length());
            if (d > tolerance) {
                double sim = Similarity.score(a.body(), o.body());
                double ref = Similarity.score(a.body(), b.body());
                if (sim < ref - 0.02) return "length " + a.length() + " → " + o.length();
            }
            return null;
        }
    }

    /**
     * Tests names in chunks; each name gets value prefix+index so reflections identify the
     * parameter directly. Behaviour changes are bisected down to single parameters.
     *
     * @param send map of param→value to observation (null on failure)
     */
    public static List<Hit> discover(List<String> names, String canaryPrefix, int chunk, Baseline base,
                                     Function<Map<String, String>, Obs> send, int maxRequests) {
        List<Hit> hits = new ArrayList<>();
        int[] budget = {maxRequests};
        Map<String, String> all = new LinkedHashMap<>();
        for (int i = 0; i < names.size(); i++) all.put(names.get(i), canaryPrefix + String.format("%04d", i) + "z");
        for (int i = 0; i < names.size() && budget[0] > 0; i += chunk) {
            List<String> group = names.subList(i, Math.min(names.size(), i + chunk));
            search(new ArrayList<>(group), all, base, send, hits, budget, true);
        }
        return hits;
    }

    private static void search(List<String> group, Map<String, String> all, Baseline base, Function<Map<String, String>, Obs> send,
                               List<Hit> hits, int[] budget, boolean checkReflection) {
        if (group.isEmpty() || budget[0] <= 0) return;
        Map<String, String> values = new LinkedHashMap<>();
        for (String g : group) values.put(g, all.get(g));
        budget[0]--;
        Obs o = send.apply(values);
        if (o == null) return;
        List<String> reflected = new ArrayList<>();
        if (checkReflection) {
            for (Map.Entry<String, String> e : values.entrySet()) {
                if (o.body().contains(e.getValue()) && !base.a.body().contains(e.getValue())) {
                    reflected.add(e.getKey());
                    hits.add(new Hit(e.getKey(), "value reflected in response"));
                }
            }
        }
        String why = base.differs(o);
        if (why == null) return;
        if (group.size() == 1) {
            if (!reflected.contains(group.get(0))) hits.add(new Hit(group.get(0), why));
            return;
        }
        List<String> rest = new ArrayList<>(group);
        rest.removeAll(reflected);
        // The change may be caused purely by reflected params: verify the rest alone.
        int mid = rest.size() / 2;
        search(rest.subList(0, mid), all, base, send, hits, budget, false);
        search(rest.subList(mid, rest.size()), all, base, send, hits, budget, false);
    }

    // ------------------------------------------------------- request shaping

    /** Adds params to a raw query string ("a=1&b=2"), returns new query. */
    public static String addToQuery(String query, Map<String, String> params) {
        StringBuilder sb = new StringBuilder(query == null ? "" : query);
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (sb.length() > 0) sb.append('&');
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }

    /** Adds keys to a JSON object body; returns null if the body is not a JSON object. */
    public static String addToJson(String body, Map<String, ?> params) {
        Map<String, Object> m = MiniJson.asObject(MiniJson.tryParse(body));
        if (m == null) return null;
        for (Map.Entry<String, ?> e : params.entrySet()) m.putIfAbsent(e.getKey(), e.getValue());
        return MiniJson.compact(m);
    }

    /** Mass-assignment fields with privileged values. */
    public static final Map<String, Object> MASS_ASSIGNMENT = new LinkedHashMap<>();

    static {
        MASS_ASSIGNMENT.put("isAdmin", true);
        MASS_ASSIGNMENT.put("is_admin", true);
        MASS_ASSIGNMENT.put("admin", true);
        MASS_ASSIGNMENT.put("role", "admin");
        MASS_ASSIGNMENT.put("roles", List.of("admin"));
        MASS_ASSIGNMENT.put("isStaff", true);
        MASS_ASSIGNMENT.put("is_staff", true);
        MASS_ASSIGNMENT.put("is_superuser", true);
        MASS_ASSIGNMENT.put("permissions", List.of("*"));
        MASS_ASSIGNMENT.put("group", "administrators");
        MASS_ASSIGNMENT.put("verified", true);
        MASS_ASSIGNMENT.put("email_verified", true);
        MASS_ASSIGNMENT.put("isVerified", true);
        MASS_ASSIGNMENT.put("active", true);
        MASS_ASSIGNMENT.put("approved", true);
        MASS_ASSIGNMENT.put("balance", 999999);
        MASS_ASSIGNMENT.put("credits", 999999);
        MASS_ASSIGNMENT.put("price", 0);
        MASS_ASSIGNMENT.put("discount", 100);
        MASS_ASSIGNMENT.put("user_id", 1);
        MASS_ASSIGNMENT.put("userId", 1);
        MASS_ASSIGNMENT.put("owner_id", 1);
        MASS_ASSIGNMENT.put("account_id", 1);
        MASS_ASSIGNMENT.put("tenant_id", 1);
        MASS_ASSIGNMENT.put("plan", "enterprise");
        MASS_ASSIGNMENT.put("subscription", "premium");
        MASS_ASSIGNMENT.put("status", "approved");
        MASS_ASSIGNMENT.put("debug", true);
    }

    /** Request headers that applications, frameworks and proxies commonly honour without documenting them. */
    public static final List<String> HEADER_WORDLIST = List.of(
            "X-Debug", "X-Debug-Mode", "Debug", "X-Debug-Token", "X-Forwarded-Host", "X-Forwarded-For", "X-Forwarded-Proto",
            "X-Forwarded-Scheme", "X-Forwarded-Port", "X-Forwarded-Server", "X-Forwarded-Prefix", "X-Original-URL", "X-Rewrite-URL",
            "X-Original-Host", "X-Host", "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "X-Real-IP", "X-Client-IP",
            "True-Client-IP", "CF-Connecting-IP", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "X-Cluster-Client-IP", "Client-IP",
            "X-Api-Version", "Api-Version", "X-Version", "Accept-Version", "X-Api-Key", "X-Auth-Token", "X-Access-Token", "X-User-Id",
            "X-User", "X-Username", "X-Role", "X-Roles", "X-Admin", "X-Internal", "X-Internal-Request", "X-Tenant", "X-Tenant-Id",
            "X-Account-Id", "X-Org-Id", "X-Request-Id", "X-Correlation-Id", "X-Trace", "X-Trace-Id", "X-Env", "X-Environment",
            "X-Feature", "X-Features", "X-Feature-Flag", "X-Beta", "X-Preview", "X-Test", "X-Testing", "X-Dev", "X-Staging",
            "X-Wap-Profile", "X-Device", "X-Platform", "X-Client", "X-Client-Version", "X-App-Version", "X-Locale", "X-Language",
            "X-Country", "X-Region", "X-Timezone", "X-Bypass-Cache", "X-Cache-Bypass", "X-Purge", "X-Backend", "X-Upstream",
            "X-Server", "X-Real-Host", "X-Original-Method", "X-Override-URL", "X-Middleware-Subrequest", "X-Amz-Website-Redirect-Location");

    public static final List<String> WORDLIST = List.of(
            "id", "user", "user_id", "userid", "uid", "username", "name", "email", "account", "account_id", "admin", "is_admin",
            "isAdmin", "role", "roles", "debug", "test", "testing", "dev", "verbose", "trace", "log", "logging", "mode", "env",
            "environment", "config", "cfg", "settings", "preview", "draft", "internal", "hidden", "show", "showall", "all",
            "full", "raw", "format", "type", "output", "view", "template", "theme", "layout", "lang", "language", "locale",
            "callback", "jsonp", "cb", "redirect", "redirect_uri", "redirect_url", "return", "return_url", "returnUrl", "next",
            "url", "uri", "path", "file", "filename", "dir", "folder", "page", "p", "q", "query", "search", "s", "keyword",
            "filter", "sort", "order", "orderby", "sort_by", "limit", "offset", "start", "count", "size", "per_page", "max",
            "fields", "include", "expand", "embed", "select", "columns", "key", "api_key", "apikey", "token", "access_token",
            "auth", "secret", "password", "pass", "pwd", "code", "otp", "pin", "session", "sid", "csrf", "nonce", "state",
            "version", "v", "ver", "api", "action", "cmd", "command", "exec", "do", "func", "function", "method", "op",
            "operation", "task", "job", "step", "module", "controller", "route", "handler", "service", "source", "src",
            "dest", "target", "host", "domain", "site", "ip", "port", "proxy", "feed", "data", "json", "xml", "payload",
            "content", "body", "text", "message", "msg", "comment", "note", "title", "description", "category", "tag", "tags",
            "group", "team", "org", "organization", "company", "tenant", "client", "client_id", "customer", "member",
            "owner", "owner_id", "parent", "parent_id", "ref", "reference", "item", "item_id", "product", "product_id", "sku",
            "order_id", "invoice", "price", "amount", "total", "quantity", "qty", "discount", "coupon", "promo", "currency",
            "country", "region", "city", "zip", "phone", "address", "date", "from", "to", "since", "until", "time",
            "timestamp", "ts", "year", "month", "day", "status", "state_id", "active", "enabled", "disabled", "deleted",
            "archived", "public", "private", "visibility", "permission", "permissions", "scope", "level", "priority", "plan",
            "tier", "premium", "beta", "feature", "features", "flag", "flags", "experiment", "variant", "ab", "cache",
            "nocache", "no_cache", "refresh", "reload", "force", "override", "bypass", "skip", "ignore", "sandbox", "dry_run",
            "dryrun", "simulate", "demo", "sample", "example", "backup", "export", "import", "download", "upload", "attachment",
            "image", "img", "avatar", "photo", "picture", "thumb", "width", "height", "w", "h", "quality", "crop", "resize",
            "share", "embed_url", "webhook", "endpoint", "uuid", "guid", "hash", "signature", "sig", "checksum", "crc",
            "encoding", "charset", "encrypt", "decrypt", "base64", "compress", "gzip", "pretty", "indent", "envelope",
            "wrap", "_method", "__debug", "_debug", "XDEBUG_SESSION_START", "phpinfo", "admin_mode", "god", "su", "sudo",
            "impersonate", "as_user", "act_as", "login_as", "switch_user", "assume", "tenantId", "orgId", "userId",
            "accountId", "customerId", "groupId", "teamId", "roleId", "projectId", "workspace", "workspace_id", "project",
            "project_id", "env_id", "app", "app_id", "appId", "platform", "device", "device_id", "os", "browser", "agent",
            "referrer", "utm_source", "utm_medium", "utm_campaign", "fbclid", "gclid", "origin", "access", "grant_type",
            "response_type", "client_secret", "audience", "aud", "iss", "sub", "exp", "jwt", "id_token", "refresh_token",
            "otp_code", "mfa", "2fa", "remember", "remember_me", "keep", "persist", "lock", "unlock", "reset", "verify",
            "confirm", "approve", "reject", "cancel", "delete", "remove", "create", "update", "edit", "save", "submit");

    /**
     * True when the response JSON now carries the injected value under {@code key} while the baseline
     * response did not (either the key was absent or had a different value), e.g. "role":"user" becomes
     * "role":"admin" after sending {"role":"admin"}.
     */
    public static boolean adopted(String baselineBody, String body, String key, Object injected) {
        Object now = find(MiniJson.tryParse(body), key, 0);
        if (now == null || !MiniJson.compact(now).equals(MiniJson.compact(injected))) return false;
        Object before = find(MiniJson.tryParse(baselineBody), key, 0);
        return before == null || !MiniJson.compact(before).equals(MiniJson.compact(injected));
    }

    private static Object find(Object node, String key, int depth) {
        if (node == null || depth > 8) return null;
        Map<String, Object> obj = MiniJson.asObject(node);
        if (obj != null) {
            if (obj.containsKey(key) && obj.get(key) != null) return obj.get(key);
            for (Object v : obj.values()) {
                Object r = find(v, key, depth + 1);
                if (r != null) return r;
            }
            return null;
        }
        List<Object> list = MiniJson.asList(node);
        if (list != null) for (Object v : list) {
            Object r = find(v, key, depth + 1);
            if (r != null) return r;
        }
        return null;
    }
}
