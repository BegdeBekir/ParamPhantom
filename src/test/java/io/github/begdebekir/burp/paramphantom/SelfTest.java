package io.github.begdebekir.burp.paramphantom;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

public class SelfTest {
    static final String PAGE = "<html><body><h1>Products</h1>" + "<p>Item list goes here with some text.</p>".repeat(20) + "</body></html>";

    public static void main(String[] args) {
        AtomicInteger requests = new AtomicInteger();
        // Simulated server: 'debug' adds a big block, 'callback' reflects its value, 'admin' changes status.
        Function<Map<String, String>, Guesser.Obs> server = params -> {
            requests.incrementAndGet();
            String body = PAGE;
            int status = 200;
            if (params.containsKey("debug")) body = body + "<pre>" + "DEBUG INFO stack trace ".repeat(40) + "</pre>";
            if (params.containsKey("callback")) body = params.get("callback") + "(" + body + ")";
            if (params.containsKey("admin")) status = 403;
            return new Guesser.Obs(status, body.length(), body);
        };
        Guesser.Obs a = new Guesser.Obs(200, PAGE.length(), PAGE);
        Guesser.Baseline base = new Guesser.Baseline(a, a);
        T.check("baseline stable", base.stable());

        List<Guesser.Hit> hits = Guesser.discover(Guesser.WORDLIST, "ppab", 40, base, server, 1000);
        List<String> names = hits.stream().map(Guesser.Hit::name).toList();
        System.out.println("  hits: " + hits + " using " + requests.get() + " requests for " + Guesser.WORDLIST.size() + " names");
        T.check("finds 'debug' via length change", names.contains("debug"));
        T.check("finds 'callback' via reflection", hits.stream().anyMatch(h -> h.name().equals("callback") && h.reason().contains("reflected")));
        T.check("finds 'admin' via status change", hits.stream().anyMatch(h -> h.name().equals("admin") && h.reason().contains("403")));
        T.eq("no false positives", 3, (int) names.stream().distinct().count());
        T.check("far fewer requests than names", requests.get() < Guesser.WORDLIST.size() / 4);

        T.eq("query append", "a=1&x=y", Guesser.addToQuery("a=1", Map.of("x", "y")));
        T.eq("query append to empty", "x=y", Guesser.addToQuery("", Map.of("x", "y")));
        T.eq("json append", "{\"a\":1,\"role\":\"admin\"}", Guesser.addToJson("{\"a\":1}", Map.of("role", "admin")));
        T.check("json append keeps existing key", Guesser.addToJson("{\"role\":\"user\"}", Map.of("role", "admin")).contains("user"));
        T.check("non-JSON body returns null", Guesser.addToJson("a=1", Map.of("x", 1)) == null);

        Guesser.Obs noisy1 = new Guesser.Obs(200, 1000, "x".repeat(1000));
        Guesser.Obs noisy2 = new Guesser.Obs(200, 1040, "x".repeat(1040));
        Guesser.Baseline nb = new Guesser.Baseline(noisy1, noisy2);
        T.check("noise tolerated", nb.differs(new Guesser.Obs(200, 1060, "x".repeat(1060))) == null);
        String before = "{\"name\":\"bob\",\"role\":\"user\",\"isAdmin\":false}";
        T.check("adopted: role user->admin", Guesser.adopted(before, before.replace("\"user\"", "\"admin\""), "role", "admin"));
        T.check("adopted: isAdmin false->true", Guesser.adopted(before, before.replace("false", "true"), "isAdmin", true));
        T.check("not adopted: value unchanged", !Guesser.adopted(before, before, "role", "admin"));
        T.check("not adopted: already admin before", !Guesser.adopted(before.replace("false", "true"), before.replace("false", "true"), "isAdmin", true));
        T.check("adopted: nested key", Guesser.adopted("{\"user\":{}}", "{\"user\":{\"role\":\"admin\"}}", "role", "admin"));
        T.check("not adopted: non-JSON", !Guesser.adopted("x", "<role>admin</role>", "role", "admin"));
        T.check("header wordlist has 80+ names", Guesser.HEADER_WORDLIST.size() >= 80);
        T.eq("header wordlist has no duplicates", Guesser.HEADER_WORDLIST.size(), (int) Guesser.HEADER_WORDLIST.stream().map(String::toLowerCase).distinct().count());
        T.done();
    }
}
