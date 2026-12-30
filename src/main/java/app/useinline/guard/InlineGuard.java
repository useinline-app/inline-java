package app.useinline.guard;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Sends visitors without a pass to your waiting room, and lets the ones who have waited through.
 * A pass is checked right here with your room's secret, so visitors who were let in cost no extra call.
 *
 * <pre>{@code
 * InlineGuard guard = InlineGuard.forRoom("YOUR_ID")
 *     .secret(System.getenv("INLINE_SECRET"))
 *     .match("/checkout/*")
 *     .build();
 * }</pre>
 *
 * <p>With Spring Boot, Tomcat, Jetty or another servlet server, give it to an {@link InlineFilter}. Anywhere else, call
 * {@link #check check} before you answer a request. Make one guard and keep it: it remembers the room's state for a few
 * seconds, and any number of threads can use it.
 *
 * <p>Keep the secret on your server. More: <a href="https://useinline.app/docs/snippets">useinline.app/docs/snippets</a>
 */
public final class InlineGuard {
    private static final System.Logger LOG = System.getLogger("app.useinline.guard");
    /** How long the room's state is reused, and how long others may still use it while one request asks again. */
    private static final long FRESH = Duration.ofSeconds(5).toNanos();
    private static final long STALE = Duration.ofSeconds(15).toNanos();
    /** With a Shield, how long the room's state is reused for people who were let in. */
    private static final long CALM = Duration.ofMinutes(1).toNanos();
    /** and the page for who opens too many */
    private static final long KEEP = Duration.ofMinutes(5).toNanos();
    /** With a Shield: how many times the pages of one visitor a network can open, and how much data a page can ask for. */
    private static final int NETWORK = 10;
    private static final int DATA = 20;
    /** Milliseconds to wait for it. */
    private static final int PATIENCE = 1500;
    /** Milliseconds timings are added up before the room hears them. */
    private static final long TELL_AFTER = 5000;

    private final String room;
    private final SecretKeySpec secret;
    private final List<Pattern> match;
    private final List<Pattern> except;
    private final boolean holdWhenDown;
    private final String origin;
    private final String queue;
    private final String cookie;
    private final boolean shield;
    private final String addressHeader;
    private final Map<String, Bot> bots = new ConcurrentHashMap<>();
    private Map<String, Integer> seen = new HashMap<>();
    private long minute;
    private int stopped;
    private final ReentrantLock asking = new ReentrantLock();
    private volatile Known known;
    private volatile LimitPage limitPage;
    private final ReentrantLock counting = new ReentrantLock();
    private Map<Long, Integer> times;
    private int failed;
    private volatile long quietUntil = System.nanoTime();

    private InlineGuard(Builder b) {
        if (b.room == null || !b.room.matches("[a-z0-9]{12}")) throw new IllegalArgumentException("Inline: room is missing or wrong");
        if (b.secret == null || b.secret.isEmpty()) throw new IllegalArgumentException("Inline: secret is missing");
        room = b.room;
        secret = new SecretKeySpec(b.secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        match = patterns(b.match);
        except = patterns(b.except);
        holdWhenDown = b.holdWhenDown;
        origin = b.origin == null ? null : withoutSlash(b.origin);
        queue = withoutSlash(b.queue);
        cookie = "inl_" + room;
        shield = b.shield;
        addressHeader = b.addressHeader;
    }

    /**
     * Starts a guard for one waiting room.
     *
     * @param id the waiting room's ID, from its Developers tab
     * @return a builder, which also needs the room's {@link Builder#secret secret}
     */
    public static Builder forRoom(String id) {
        return new Builder(id);
    }

    /**
     * Whether a path is one of those to protect.
     *
     * @param path the path as the visitor sent it, not decoded
     * @return true if visitors need a pass for it
     */
    public boolean protects(String path) {
        Set<String> spellings = spellings(path);
        return spellings.stream().anyMatch(p -> covers(match, p)) && !spellings.stream().allMatch(p -> covers(except, p));
    }

    /**
     * What to send instead of the page, or nothing to go on. It asks Inline for the room's state at most every few seconds,
     * and can then take up to three seconds, so don't call it on an event loop.
     *
     * @param path the path as the visitor sent it, not decoded, such as {@code /checkout/pay}
     * @param query what comes after the question mark, not decoded, or null
     * @param header looks up a request header by its name, and gives null when it isn't there
     * @return the answer to send, or empty to show the page
     */
    public Optional<Answer> check(String path, String query, UnaryOperator<String> header) {
        return check("GET", path, query, header, null);
    }

    /**
     * The same for a Shield, which also has to know what kind of request it is and whose.
     *
     * @param method the request's method, such as {@code GET}
     * @param path the path as the visitor sent it, not decoded, such as {@code /shoes}
     * @param query what comes after the question mark, or null
     * @param header looks up a request header by its name, and gives null when it isn't there
     * @param remote the IP address that the request came from, or null
     * @return the answer to send, or nothing when the visitor may go on
     */
    public Optional<Answer> check(String method, String path, String query, UnaryOperator<String> header, String remote) {
        if (path == null || path.isEmpty()) path = "/";
        if (!protects(path)) return Optional.empty();
        double now = System.currentTimeMillis() / 1000.0;
        // An app sends its pass in a header, or 'none' when it doesn't have one yet.
        String app = header.apply("X-Inline-Pass");
        String held = read(app, now) != null ? app : cookie(header.apply("Cookie"));
        if (read(held, now) == null) held = null;

        String handed = null;
        List<String> kept = new ArrayList<>();
        for (String field : query == null || query.isEmpty() ? new String[0] : query.split("&", -1)) {
            if (!field.startsWith("inline_pass=")) kept.add(field);
            else if (handed == null) handed = field.substring("inline_pass=".length());
        }
        // Two slashes at the start would be the name of another site.
        String address = path.replaceFirst("^[/\\\\]{2,}", "/") + (kept.isEmpty() ? "" : "?" + String.join("&", kept));
        if (handed != null) {
            // Back from the waiting room. The pass moves to a cookie, and out of the address so it isn't shared by accident.
            String token = decodeField(handed);
            Map<String, Object> pass = read(token, now);
            boolean fresh = pass != null && number(pass, "h") > now;
            // Link previews and other programs may not keep a cookie, and would go round and round. Every browser sends this header.
            if (shield && fresh && held == null && header.apply("Sec-Fetch-Mode") == null) {
                held = token;
            } else if (fresh || held != null) {
                Map<String, String> headers = headers("Location", address);
                if (fresh) headers.put("Set-Cookie", cookie + "=" + token + "; Path=/; Max-Age=" + (long) (number(pass, "exp") - now) + "; HttpOnly; Secure; SameSite=Lax");
                return Optional.of(new Answer(303, headers, ""));
            }
        }
        if (shield) {
            String kind = kind(method, path, header);
            if (kind.equals("sent") || kind.equals("file") || !mustWait(held != null ? CALM : FRESH) || isKnownBot(header, remote)) return Optional.empty();
            if (held != null || kind.equals("data")) return isTooMany(kind, held, header) ? Optional.of(slowDown(kind.equals("page"))) : Optional.empty();
        } else if (held != null || !mustWait(FRESH)) {
            return Optional.empty();
        }

        String site = origin != null ? origin : "https://" + Objects.requireNonNullElse(header.apply("Host"), "");
        // Everyone comes by a Shield, so who doesn't have to wait goes straight back and sees no waiting room.
        String line = queue + "/r/" + room + (shield ? "/go" : "") + "?return=" + URLEncoder.encode(site + address, StandardCharsets.UTF_8).replace("+", "%20");
        String mode = header.apply("Sec-Fetch-Mode");
        // A script or an app can't show the waiting room, so it is told where it is.
        if (app != null || (mode != null && !mode.isEmpty() && !mode.equals("navigate")) || wantsData(header.apply("Accept"))) {
            // The address is url-encoded, so nothing in it can end the text early.
            String body = "{\"error\":{\"code\":\"queue\",\"message\":\"Wait in line first\",\"url\":\"" + line + "\"}}";
            return Optional.of(new Answer(429, headers("Content-Type", "application/json"), body));
        }
        return Optional.of(new Answer(303, headers("Location", line), ""));
    }

    /**
     * Counts how your site answered a request that {@link #check check} let through. Your waiting room hears it every few
     * seconds, so people are let in at a pace your site can take. That comes with Inline Plus. {@link InlineFilter} does this for you.
     *
     * @param method the request's method, such as {@code GET}
     * @param path the path as the visitor sent it, not decoded
     * @param header looks up a request header by its name, and gives null when it isn't there
     * @param status the status of the answer, and 500 when there was none
     * @param millis how long it took, in milliseconds
     */
    public void answered(String method, String path, UnaryOperator<String> header, int status, long millis) {
        // Redirects and missing pages are quick and say little, and a refusal is about the visitor.
        if (System.nanoTime() - quietUntil < 0 || !(status >= 500 || (status >= 200 && status < 300) || status == 304)) return;
        // Only protected pages count. What a page asks for later differs too much, and our own check is counted already.
        String mode = header.apply("Sec-Fetch-Mode");
        String accept = header.apply("Accept");
        String agent = header.apply("User-Agent");
        if (!"GET".equals(method) || (mode != null && !mode.equals("navigate")) || accept == null || !accept.toLowerCase(Locale.ROOT).contains("text/html")
            || (agent != null && agent.startsWith("Inline-Check/")) || path == null || !protects(path)) return;
        boolean starts;
        counting.lock();
        try {
            starts = times == null;
            if (starts) {
                times = new TreeMap<>();
                failed = 0;
            }
            // Steps on a scale where each is 10% longer than the one before.
            if (status >= 500) failed++;
            else times.merge(Math.round(Math.log(Math.min(60_000, Math.max(1, millis))) / Math.log(1.1)), 1, Integer::sum);
        } finally {
            counting.unlock();
        }
        if (starts) {
            Thread teller = new Thread(this::tell, "inline-timings");
            teller.setDaemon(true);
            teller.start();
        }
    }

    private void tell() {
        try {
            Thread.sleep(TELL_AFTER);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        StringBuilder all = new StringBuilder();
        int bad;
        int refused;
        counting.lock();
        try {
            times.forEach((step, n) -> all.append(all.length() == 0 ? "" : ",").append('"').append(step).append("\":").append(n));
            bad = failed;
            times = null;
            refused = stopped;
            stopped = 0;
        } finally {
            counting.unlock();
        }
        double quiet = 60; // without an answer it is quiet for a minute
        try {
            String json = "{\"s\":\"timings\",\"i\":\"" + room + "\",\"at\":" + System.currentTimeMillis() / 1000 + ",\"times\":{" + all + "},\"failed\":" + bad + (refused == 0 ? "" : ",\"stopped\":" + refused) + "}";
            Base64.Encoder base64 = Base64.getUrlEncoder().withoutPadding();
            String said = base64.encodeToString(json.getBytes(StandardCharsets.UTF_8));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(secret);
            String signed = said + "." + base64.encodeToString(mac.doFinal(said.getBytes(StandardCharsets.UTF_8)));
            HttpURLConnection connection = (HttpURLConnection) URI.create(queue + "/r/" + room + "/timings").toURL().openConnection();
            connection.setConnectTimeout(PATIENCE);
            connection.setReadTimeout(PATIENCE);
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("User-Agent", "inline-guard-java");
            connection.setRequestProperty("Content-Type", "text/plain");
            try (OutputStream out = connection.getOutputStream()) {
                out.write(signed.getBytes(StandardCharsets.UTF_8));
            }
            try (InputStream in = connection.getInputStream()) {
                quiet = number(Json.object(new String(in.readAllBytes(), StandardCharsets.UTF_8)), "quiet");
            }
        } catch (IOException | GeneralSecurityException | RuntimeException e) { // it is only a hint for the pace
            LOG.log(System.Logger.Level.DEBUG, "Inline: can't tell the waiting room " + room + " how fast the site is: " + e);
        }
        quietUntil = System.nanoTime() + (long) (quiet * 1e9);
    }

    private static Map<String, String> headers(String name, String value) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(name, value);
        headers.put("Cache-Control", "no-store");
        return headers;
    }

    /** The pass if it is genuine, for this room and not over, otherwise null. */
    private Map<String, Object> read(String token, double now) {
        if (token == null || token.length() >= 1000) return null;
        String[] parts = token.split("\\.", -1);
        if (parts.length != 2) return null;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(secret);
            Base64.Decoder base64 = Base64.getUrlDecoder();
            if (!MessageDigest.isEqual(mac.doFinal(parts[0].getBytes(StandardCharsets.UTF_8)), base64.decode(parts[1]))) return null;
            Map<String, Object> pass = Json.object(new String(base64.decode(parts[0]), StandardCharsets.UTF_8));
            // While a Shield is off, it hands out short passes of another kind.
            boolean good = "admitted".equals(pass.get("s")) || (shield && "off".equals(pass.get("s")) && number(pass, "o") > now);
            return good && room.equals(pass.get("i")) && number(pass, "exp") > now ? pass : null;
        } catch (IllegalArgumentException e) {
            return null;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Inline: this Java can't check signatures", e);
        }
    }

    private static double number(Map<String, Object> pass, String name) {
        Object value = pass.get(name);
        return value instanceof Double ? (Double) value : 0;
    }

    /** Whether the room makes people wait now. Turned off or unreachable, it doesn't have to. */
    private boolean mustWait(long fresh) {
        Known last = known;
        if (last != null && last.age() < fresh) return last.wait;
        // One request asks. In a rush the others go on with the last answer, unless it is too old.
        if (last != null && last.age() < STALE) {
            if (!asking.tryLock()) return last.wait;
        } else {
            asking.lock();
        }
        try {
            last = known;
            if (last != null && last.age() < FRESH) return last.wait;
            known = ask(last);
            return known.wait;
        } finally {
            asking.unlock();
        }
    }

    private Known ask(Known last) {
        try {
            HttpURLConnection connection = (HttpURLConnection) URI.create(queue + "/r/" + room + "/status").toURL().openConnection();
            connection.setConnectTimeout(PATIENCE);
            connection.setReadTimeout(PATIENCE);
            connection.setUseCaches(false);
            connection.setRequestProperty("User-Agent", "inline-guard-java");
            try (InputStream in = connection.getInputStream()) {
                Map<String, Object> said = Json.object(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                Object status = said.get("status");
                if (!(status instanceof String)) throw new IOException("no status in the answer");
                return new Known(!status.equals("draft") && !status.equals("ended"), (int) number(said, "pagesPerMin"));
            }
        } catch (IOException | RuntimeException e) { // whatever goes wrong here must not take the site down
            LOG.log(System.Logger.Level.ERROR, "Inline: can't reach the waiting room " + room + ": " + e);
            return new Known(holdWhenDown, last == null ? 0 : last.pages);
        }
    }

    /* ---------- Shield ---------- */

    private static final Pattern FILE = Pattern.compile("(?i).*\\.(avif|bmp|gif|ico|jpe?g|png|svg|webp|css|m?js|eot|otf|ttf|woff2?)", Pattern.DOTALL);
    private static final Pattern PAGE = Pattern.compile("(?i)html|\\*/\\*");
    private static final Pattern ENGINE = Pattern.compile("(?i)Google|bingbot|BingPreview|msnbot|adidxbot|Applebot|DuckDuckBot|Yandex|OAI-SearchBot|ChatGPT-User|Claude-(SearchBot|User)|PerplexityBot|Perplexity-User|DuckAssistBot|Pinterest|UptimeRobot");
    private static final Pattern INSIDE = Pattern.compile("(?i)(10\\.|127\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.|100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.|::1$|0:0:0:0:0:0:0:1$|f[cd]).*");

    /** What a request is for. Messages from other services and what pages load never wait at a Shield. */
    private static String kind(String method, String path, UnaryOperator<String> header) {
        if (!("GET".equals(method) || "HEAD".equals(method)) || header.apply("Upgrade") != null) return "sent";
        if (FILE.matcher(path).matches()) return "file";
        String mode = header.apply("Sec-Fetch-Mode");
        if (mode != null) return mode.equals("navigate") ? "page" : "data";
        String accept = header.apply("Accept");
        return accept == null || PAGE.matcher(accept).find() ? "page" : "data";
    }

    /** Anyone can say that they are Google, so Inline looks up whose address it is. */
    private boolean isKnownBot(UnaryOperator<String> header, String remote) {
        String agent = header.apply("User-Agent");
        if (agent == null || !ENGINE.matcher(agent).find()) return false;
        String address = remote;
        if (addressHeader != null) {
            address = header.apply(addressHeader);
        } else if (remote == null || INSIDE.matcher(remote).matches()) {
            // A proxy next to this server adds the address at the end, and visitors can only write what is before it.
            String all = header.apply("X-Forwarded-For");
            address = all == null ? null : all.substring(all.lastIndexOf(',') + 1).trim();
        }
        if (address == null || address.isEmpty()) return false;
        Bot before = bots.get(address);
        if (before != null && System.nanoTime() - before.until < 0) return before.is;
        if (bots.size() > 5000) bots.clear();
        boolean is = false;
        long seconds = 60;
        try {
            HttpURLConnection connection = (HttpURLConnection) URI.create(queue + "/r/" + room + "/bot?address=" + URLEncoder.encode(address, StandardCharsets.UTF_8)).toURL().openConnection();
            connection.setConnectTimeout(PATIENCE);
            connection.setReadTimeout(PATIENCE);
            connection.setRequestProperty("User-Agent", "inline-guard-java");
            try (InputStream in = connection.getInputStream()) {
                is = Boolean.TRUE.equals(Json.object(new String(in.readAllBytes(), StandardCharsets.UTF_8)).get("bot"));
                seconds = 3600;
            }
        } catch (IOException | RuntimeException e) { // they are treated like everyone else until we can tell
            LOG.log(System.Logger.Level.DEBUG, "Inline: can't check a bot: " + e);
        }
        bots.put(address, new Bot(is, System.nanoTime() + seconds * 1_000_000_000L));
        return is;
    }

    /** Counts in this server. Someone without a pass counts for their network. */
    private boolean isTooMany(String kind, String held, UnaryOperator<String> header) {
        int pages = known.pages;
        if (pages == 0) return false;
        boolean isPage = kind.equals("page");
        String address = addressHeader == null ? null : header.apply(addressHeader);
        counting.lock();
        try {
            long at = System.currentTimeMillis() / 60_000;
            if (minute != at || seen.size() > 100_000) {
                minute = at;
                seen = new HashMap<>();
            }
            // Of a pass only the signed part counts, because a signature can be written in several ways.
            boolean over = held != null && seen.merge(kind + ":" + held.substring(0, held.indexOf('.')), 1, Integer::sum) > (isPage ? pages : pages * DATA);
            // Without a pass, what says that it is data can be a scraper after a page.
            if (address != null && !address.isEmpty() && (isPage || held == null)) over |= seen.merge("network:" + network(address), 1, Integer::sum) > pages * NETWORK;
            if (over) stopped++;
            return over;
        } finally {
            counting.unlock();
        }
    }

    /** Many visitors can share a network: all of an IPv4 address, or the half of an IPv6 address that a provider gives out. */
    private static String network(String address) {
        if (!address.matches("[0-9a-fA-F:.]*:[0-9a-fA-F:.]*")) return address;
        try {
            // It is a number, so nothing is looked up. One that holds an IPv4 address becomes that.
            byte[] bytes = InetAddress.getByName(address).getAddress();
            return Base64.getEncoder().encodeToString(bytes.length == 16 ? Arrays.copyOf(bytes, 8) : bytes);
        } catch (IOException e) {
            return address;
        }
    }

    /**
     * What someone who opened too many pages sees. It has the look and the texts of the Shield, and a plain one takes its
     * place when Inline can't be reached.
     */
    private Answer slowDown(boolean isPage) {
        Map<String, String> headers = headers("Retry-After", "60");
        headers.put("Content-Type", isPage ? "text/html; charset=utf-8" : "application/json");
        if (!isPage) return new Answer(429, headers, "{\"error\":{\"code\":\"too_many\",\"message\":\"Too many requests. Try again in a minute\"}}");
        LimitPage page = limitPage;
        if (page == null || System.nanoTime() - page.until > 0) {
            String html = page == null ? SLOW_DOWN : page.html;
            // Others get the one from before meanwhile.
            limitPage = new LimitPage(html, System.nanoTime() + CALM);
            try {
                HttpURLConnection connection = (HttpURLConnection) URI.create(queue + "/r/" + room + "/limit").toURL().openConnection();
                connection.setConnectTimeout(PATIENCE);
                connection.setReadTimeout(PATIENCE);
                connection.setRequestProperty("User-Agent", "inline-guard-java");
                try (InputStream in = connection.getInputStream()) {
                    html = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                    limitPage = new LimitPage(html, System.nanoTime() + KEEP);
                }
            } catch (IOException | RuntimeException e) {
                LOG.log(System.Logger.Level.ERROR, "Inline: can't get the page of the Shield " + room + ": " + e);
            }
            return new Answer(429, headers, html);
        }
        return new Answer(429, headers, page.html);
    }

    private static final String SLOW_DOWN = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>You opened a lot of pages</title><style>:root{color-scheme:light dark}body{font:17px/1.5 system-ui,sans-serif;display:grid;place-content:center;min-height:90vh;margin:0;padding:24px;text-align:center}</style><h1>You opened a lot of pages</h1><p>Wait a minute, and then load this page again.</p></html>";

    private static final class LimitPage {
        final String html;
        final long until;

        LimitPage(String html, long until) {
            this.html = html;
            this.until = until;
        }
    }

    private static final class Bot {
        final boolean is;
        final long until;

        Bot(boolean is, long until) {
            this.is = is;
            this.until = until;
        }
    }

    /** Asks for data and not for a page, the way apps do. Browsers always ask for text/html when they open a page. */
    private static boolean wantsData(String accept) {
        if (accept == null) return false;
        accept = accept.toLowerCase(Locale.ROOT);
        return JSON.matcher(accept).find() && !accept.contains("text/html");
    }

    private static final Pattern JSON = Pattern.compile("\\bjson\\b");

    private String cookie(String header) {
        if (header == null) return null;
        for (String c : header.split(";")) {
            c = c.trim();
            if (c.startsWith(cookie + "=")) return c.substring(cookie.length() + 1);
        }
        return null;
    }

    /**
     * One spelling for every way to write a path, so /Checkout, //checkout and /%63heckout are protected too. Servers
     * disagree about a hidden /../, so there is a second one with it worked out. Java servers also ignore what follows a
     * semicolon, as in /checkout;a=b/pay, so both are there without it too.
     */
    private static Set<String> spellings(String path) {
        String plain = plain(path);
        String bare = plain(path.replaceAll(";[^/]*", ""));
        return Set.copyOf(List.of(plain, worked(plain), bare, worked(bare)));
    }

    private static String plain(String path) {
        return SLASHES.matcher(decode(path)).replaceAll("/").toLowerCase(Locale.ROOT);
    }

    private static final Pattern SLASHES = Pattern.compile("[/\\\\]+");

    private static String worked(String plain) {
        Deque<String> parts = new ArrayDeque<>();
        String[] all = plain.split("/", -1);
        for (int k = 1; k < all.length; k++) {
            if (all[k].equals("..")) parts.pollLast();
            else if (!all[k].equals(".")) parts.addLast(all[k]);
        }
        return "/" + String.join("/", parts);
    }

    /** Unlike URLDecoder, it leaves a plus as it is, and doesn't stop at a percent sign that stands alone. */
    private static String decode(String text) {
        if (text.indexOf('%') < 0) return text;
        byte[] in = text.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[in.length];
        int length = 0;
        for (int k = 0; k < in.length; k++) {
            int high = in[k] == '%' && k + 2 < in.length ? hex(in[k + 1]) : -1;
            int low = high < 0 ? -1 : hex(in[k + 2]);
            if (low < 0) {
                out[length++] = in[k];
            } else {
                out[length++] = (byte) (high * 16 + low);
                k += 2;
            }
        }
        return new String(out, 0, length, StandardCharsets.UTF_8);
    }

    private static int hex(byte digit) {
        return digit < 0 ? -1 : Character.digit((char) digit, 16);
    }

    private static String decodeField(String text) {
        try {
            return URLDecoder.decode(text, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static boolean covers(List<Pattern> patterns, String path) {
        return patterns.stream().anyMatch(p -> p.matcher(path).matches());
    }

    /** '/checkout/*' covers /checkout, /checkout/ and everything below. '/checkout' covers the first two. */
    private static List<Pattern> patterns(List<String> texts) {
        List<Pattern> patterns = new ArrayList<>();
        for (String text : texts) {
            boolean below = text.endsWith("/*");
            StringBuilder body = new StringBuilder();
            for (String part : withoutSlash(plain(below ? text.substring(0, text.length() - 2) : text)).split("\\*", -1)) {
                body.append(body.length() == 0 ? "" : ".*").append(Pattern.quote(part));
            }
            patterns.add(Pattern.compile(body + (below ? "(/.*)?" : "/?"), Pattern.DOTALL));
        }
        return patterns;
    }

    private static String withoutSlash(String text) {
        return text.replaceFirst("/+$", "");
    }

    private static final class Known {
        final boolean wait;
        /** of a Shield: how many pages a visitor can open in a minute */
        final int pages;
        private final long at = System.nanoTime();

        Known(boolean wait, int pages) {
            this.wait = wait;
            this.pages = pages;
        }

        long age() {
            return System.nanoTime() - at;
        }
    }

    /** What to send to a visitor who can't see the page yet. */
    public static final class Answer {
        private final int status;
        private final Map<String, String> headers;
        private final String body;

        Answer(int status, Map<String, String> headers, String body) {
            this.status = status;
            this.headers = Map.copyOf(headers);
            this.body = body;
        }

        /**
         * The status code.
         *
         * @return 303 for a browser that has to go somewhere, 429 for a script or an app that has to wait, and for anyone who opened too many pages of a Shield
         */
        public int status() {
            return status;
        }

        /**
         * The headers to send. There can be a Set-Cookie among them: add it to your own cookies instead of replacing them.
         *
         * @return the values by the name of their header
         */
        public Map<String, String> headers() {
            return headers;
        }

        /**
         * What to send as text.
         *
         * @return JSON or a page with status 429, otherwise nothing
         */
        public String body() {
            return body;
        }
    }

    /** Puts a guard together. Only the room and its secret are needed. */
    public static final class Builder {
        private final String room;
        private String secret;
        private List<String> match = List.of("/*");
        private List<String> except = List.of();
        private boolean holdWhenDown;
        private String origin;
        private boolean shield;
        private String addressHeader;
        private String queue = "https://queue.useinline.app";

        private Builder(String room) {
            this.room = room;
        }

        /**
         * Your waiting room's secret, from its Developers tab. Anyone who has it can skip the line, so keep it on your server.
         *
         * @param secret the secret, such as from an environment variable
         * @return this builder
         */
        public Builder secret(String secret) {
            this.secret = secret;
            return this;
        }

        /**
         * The paths to protect. Everything, if left out.
         *
         * @param paths such as {@code /tickets} for one page, or {@code /checkout/*} for a page and everything below it
         * @return this builder
         */
        public Builder match(String... paths) {
            match = List.of(paths);
            return this;
        }

        /**
         * Paths to leave alone.
         *
         * @param paths such as {@code /health} or {@code /assets/*}
         * @return this builder
         */
        public Builder except(String... paths) {
            except = List.of(paths);
            return this;
        }

        /**
         * Holds new visitors when the waiting room can't be reached. Without it they are let through.
         *
         * @return this builder
         */
        public Builder holdWhenDown() {
            holdWhenDown = true;
            return this;
        }

        /**
         * Your public address. Needed when a proxy in front of your server changes the Host header.
         *
         * @param origin such as {@code https://shop.example.com}
         * @return this builder
         */
        public Builder origin(String origin) {
            this.origin = origin;
            return this;
        }

        /**
         * For a Shield, which covers a whole site. Only pages wait, known bots are let through, and each visitor can
         * open as many pages a minute as you chose in the dashboard.
         *
         * @return this builder
         */
        public Builder shield() {
            shield = true;
            return this;
        }

        /**
         * The header in which your proxy or CDN puts the visitor's IP address. With it, a Shield also limits each network.
         *
         * @param name such as {@code CF-Connecting-IP}
         * @return this builder
         */
        public Builder addressHeader(String name) {
            addressHeader = name;
            return this;
        }

        /**
         * Another address for the waiting room, for trying things out.
         *
         * @param queue the address, without a path
         * @return this builder
         */
        public Builder queue(String queue) {
            this.queue = Objects.requireNonNull(queue);
            return this;
        }

        /**
         * Makes the guard.
         *
         * @return the guard, to keep for as long as your server runs
         * @throws IllegalArgumentException if the room or its secret is missing or wrong
         */
        public InlineGuard build() {
            return new InlineGuard(this);
        }
    }
}
