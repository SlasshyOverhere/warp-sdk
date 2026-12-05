package io.warpsdk;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Json {
    private final String text;
    private int position;

    private Json(String text) {
        this.text = text;
    }

    public static Object parse(String text) {
        if (text == null) {
            throw new WarpException("malformed json: null input");
        }
        Json parser = new Json(text);
        parser.skipWhitespace();
        Object value = parser.value();
        parser.skipWhitespace();
        if (parser.position != text.length()) {
            throw parser.error("trailing data");
        }
        return value;
    }

    public static String escape(String value) {
        StringBuilder out = new StringBuilder(value.length() + 2);
        for (int i = 0; i < value.length(); i++) {
            appendEscaped(out, value.charAt(i));
        }
        return out.toString();
    }

    public static String quote(String value) {
        return '"' + escape(value) + '"';
    }

    public static String stringify(Object value) {
        StringBuilder out = new StringBuilder();
        write(out, value);
        return out.toString();
    }

    private static void write(StringBuilder out, Object value) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof String text) {
            out.append(quote(text));
        } else if (value instanceof Boolean || value instanceof Number) {
            out.append(value);
        } else if (value instanceof Map<?, ?> map) {
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                out.append(quote(String.valueOf(entry.getKey()))).append(':');
                write(out, entry.getValue());
            }
            out.append('}');
        } else if (value instanceof Iterable<?> items) {
            out.append('[');
            boolean first = true;
            for (Object item : items) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                write(out, item);
            }
            out.append(']');
        } else {
            out.append(quote(value.toString()));
        }
    }

    private static void appendEscaped(StringBuilder out, char ch) {
        switch (ch) {
            case '"' -> out.append((char) 92).append('"');
            case (char) 92 -> out.append((char) 92).append((char) 92);
            case '\n' -> out.append((char) 92).append('n');
            case '\r' -> out.append((char) 92).append('r');
            case '\t' -> out.append((char) 92).append('t');
            default -> {
                if (ch < 0x20) {
                    out.append((char) 92).append('u').append(String.format("%04x", (int) ch));
                } else {
                    out.append(ch);
                }
            }
        }
    }

    private Object value() {
        char ch = peek();
        return switch (ch) {
            case '{' -> object();
            case '[' -> array();
            case '"' -> string();
            case 't' -> {
                literal("true");
                yield Boolean.TRUE;
            }
            case 'f' -> {
                literal("false");
                yield Boolean.FALSE;
            }
            case 'n' -> {
                literal("null");
                yield null;
            }
            default -> {
                if (ch == '-' || Character.isDigit(ch)) {
                    yield number();
                }
                throw error("unexpected character");
            }
        };
    }

    private Map<String, Object> object() {
        expect('{');
        Map<String, Object> map = new LinkedHashMap<>();
        skipWhitespace();
        if (peek() == '}') {
            position++;
            return map;
        }
        while (true) {
            skipWhitespace();
            String key = string();
            skipWhitespace();
            expect(':');
            skipWhitespace();
            map.put(key, value());
            skipWhitespace();
            char ch = next();
            if (ch == ',') {
                continue;
            }
            if (ch == '}') {
                return map;
            }
            throw error("expected ',' or '}'");
        }
    }

    private List<Object> array() {
        expect('[');
        List<Object> items = new ArrayList<>();
        skipWhitespace();
        if (peek() == ']') {
            position++;
            return items;
        }
        while (true) {
            skipWhitespace();
            items.add(value());
            skipWhitespace();
            char ch = next();
            if (ch == ',') {
                continue;
            }
            if (ch == ']') {
                return items;
            }
            throw error("expected ',' or ']'");
        }
    }

    private String string() {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (true) {
            char ch = next();
            if (ch == '"') {
                return out.toString();
            }
            if (ch == (char) 92) {
                char escape = next();
                switch (escape) {
                    case '"' -> out.append('"');
                    case (char) 92 -> out.append((char) 92);
                    case '/' -> out.append('/');
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'u' -> out.append(unicodeEscape());
                    default -> throw error("invalid escape");
                }
                continue;
            }
            if (ch < 0x20) {
                throw error("control character in string");
            }
            out.append(ch);
        }
    }

    private char[] unicodeEscape() {
        char high = (char) hex4();
        if (Character.isHighSurrogate(high)) {
            if (next() != (char) 92 || next() != 'u') {
                throw error("bad surrogate pair");
            }
            char low = (char) hex4();
            if (!Character.isLowSurrogate(low)) {
                throw error("bad surrogate pair");
            }
            return Character.toChars(Character.toCodePoint(high, low));
        }
        return new char[] { high };
    }

    private int hex4() {
        int value = 0;
        for (int i = 0; i < 4; i++) {
            int digit = Character.digit(next(), 16);
            if (digit < 0) {
                throw error("bad unicode escape");
            }
            value = value * 16 + digit;
        }
        return value;
    }

    private double number() {
        int start = position;
        if (peek() == '-') {
            position++;
        }
        while (position < text.length() && Character.isDigit(text.charAt(position))) {
            position++;
        }
        if (position < text.length() && text.charAt(position) == '.') {
            position++;
            while (position < text.length() && Character.isDigit(text.charAt(position))) {
                position++;
            }
        }
        if (position < text.length() && (text.charAt(position) == 'e' || text.charAt(position) == 'E')) {
            position++;
            if (position < text.length() && (text.charAt(position) == '+' || text.charAt(position) == '-')) {
                position++;
            }
            while (position < text.length() && Character.isDigit(text.charAt(position))) {
                position++;
            }
        }
        try {
            return Double.parseDouble(text.substring(start, position));
        } catch (NumberFormatException failure) {
            throw error("invalid number");
        }
    }

    private void literal(String literal) {
        if (!text.startsWith(literal, position)) {
            throw error("invalid literal");
        }
        position += literal.length();
    }

    private void skipWhitespace() {
        while (position < text.length()) {
            char ch = text.charAt(position);
            if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') {
                return;
            }
            position++;
        }
    }

    private void expect(char expected) {
        if (next() != expected) {
            throw error("expected '" + expected + "'");
        }
    }

    private char peek() {
        if (position >= text.length()) {
            throw error("unexpected end of input");
        }
        return text.charAt(position);
    }

    private char next() {
        char ch = peek();
        position++;
        return ch;
    }

    private WarpException error(String message) {
        return new WarpException("malformed json: " + message + " at " + position);
    }
}
