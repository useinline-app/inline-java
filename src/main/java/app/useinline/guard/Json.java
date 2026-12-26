package app.useinline.guard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Reads the little JSON we get from Inline, so the guard needs no other packages. Numbers are Doubles. */
final class Json {
    private final String text;
    private int at;

    private Json(String text) {
        this.text = text;
    }

    /** @throws IllegalArgumentException if it isn't an object */
    static Map<String, Object> object(String text) {
        Json json = new Json(text);
        Map<String, Object> object = json.object();
        json.space();
        if (json.at != text.length()) throw json.wrong();
        return object;
    }

    private Map<String, Object> object() {
        Map<String, Object> out = new LinkedHashMap<>();
        expect('{');
        if (skip('}')) return out;
        do {
            space();
            String name = string();
            expect(':');
            out.put(name, value());
        } while (skip(','));
        expect('}');
        return out;
    }

    private List<Object> list() {
        List<Object> out = new ArrayList<>();
        expect('[');
        if (skip(']')) return out;
        do out.add(value()); while (skip(','));
        expect(']');
        return out;
    }

    private Object value() {
        space();
        switch (peek()) {
            case '{': return object();
            case '[': return list();
            case '"': return string();
            default:
        }
        int start = at;
        while (at < text.length() && ",]} \t\r\n".indexOf(text.charAt(at)) < 0) at++;
        String word = text.substring(start, at);
        switch (word) {
            case "null": return null;
            case "true": return true;
            case "false": return false;
            default: return Double.valueOf(word);
        }
    }

    private String string() {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (peek() != '"') {
            char c = text.charAt(at++);
            if (c != '\\') {
                out.append(c);
                continue;
            }
            char escaped = peek();
            at++;
            int plain = "bfnrt".indexOf(escaped);
            if (escaped == 'u') {
                if (at + 4 > text.length()) throw wrong();
                out.append((char) Integer.parseInt(text.substring(at, at + 4), 16));
                at += 4;
            } else {
                out.append(plain < 0 ? escaped : "\b\f\n\r\t".charAt(plain));
            }
        }
        at++;
        return out.toString();
    }

    private void space() {
        while (at < text.length() && " \t\r\n".indexOf(text.charAt(at)) >= 0) at++;
    }

    private char peek() {
        if (at >= text.length()) throw wrong();
        return text.charAt(at);
    }

    private boolean skip(char c) {
        space();
        if (at >= text.length() || text.charAt(at) != c) return false;
        at++;
        return true;
    }

    private void expect(char c) {
        if (!skip(c)) throw wrong();
    }

    private IllegalArgumentException wrong() {
        return new IllegalArgumentException("Not the JSON we expected, at " + at);
    }
}
