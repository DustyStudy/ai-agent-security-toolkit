package io.github.dustystudy.agentsec.pdp;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Minimal JSON for the SDK: a strict parser (objects are {@code Map<String,Object>}, arrays
 * {@code List<Object>}, numbers {@code Double}), a writer, and the canonical form credentials
 * are bound to. No dependencies.
 */
public final class Json {
  private static final int MAX_DEPTH = 64;
  private final String s;
  private final boolean exact;
  private int i;

  private Json(String s, boolean exact) {
    this.s = s;
    this.exact = exact;
  }

  /** Parses one JSON value; throws IllegalArgumentException on anything else, duplicate keys included. */
  public static Object parse(String text) {
    return parse(text, false);
  }

  private static Object parse(String text, boolean exact) {
    Json p = new Json(text, exact);
    p.ws();
    Object v = p.value(0);
    p.ws();
    if (p.i != text.length()) throw p.err("trailing data");
    return v;
  }

  /**
   * Parses one JSON value from raw UTF-8 bytes. Invalid UTF-8 is refused, not read as U+FFFD
   * as {@code new String(raw, UTF_8)} would: a credential for "\ufffd" would then verify
   * bytes the tool reads differently. Every number must be exactly the double it reads as.
   */
  public static Object parse(byte[] raw) {
    return parse(raw, true);
  }

  /** {@code exact} false: numbers need not be exactly the double they read as. */
  static Object parse(byte[] raw, boolean exact) {
    String text;
    try {
      text =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(ByteBuffer.wrap(raw))
              .toString();
    } catch (CharacterCodingException e) {
      throw new IllegalArgumentException("JSON: not valid UTF-8");
    }
    return parse(text, exact);
  }

  private IllegalArgumentException err(String why) {
    return new IllegalArgumentException("JSON: " + why + " at " + i);
  }

  private void ws() {
    while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++;
  }

  private Object value(int depth) {
    if (depth > MAX_DEPTH) throw err("nested too deeply");
    if (i >= s.length()) throw err("unexpected end");
    char c = s.charAt(i);
    switch (c) {
      case '{': {
        i++;
        Map<String, Object> m = new LinkedHashMap<>();
        ws();
        if (peek('}')) return m;
        while (true) {
          ws();
          if (!peek('"')) throw err("expected key");
          i--;
          String k = string();
          ws();
          expect(':');
          ws();
          if (m.containsKey(k)) throw err("duplicate key");
          m.put(k, value(depth + 1));
          ws();
          if (peek('}')) return m;
          expect(',');
        }
      }
      case '[': {
        i++;
        List<Object> l = new ArrayList<>();
        ws();
        if (peek(']')) return l;
        while (true) {
          ws();
          l.add(value(depth + 1));
          ws();
          if (peek(']')) return l;
          expect(',');
        }
      }
      case '"':
        return string();
      case 't':
        word("true");
        return Boolean.TRUE;
      case 'f':
        word("false");
        return Boolean.FALSE;
      case 'n':
        word("null");
        return null;
      default:
        return number();
    }
  }

  private boolean peek(char c) {
    if (i < s.length() && s.charAt(i) == c) {
      i++;
      return true;
    }
    return false;
  }

  private void expect(char c) {
    if (!peek(c)) throw err("expected '" + c + "'");
  }

  private void word(String w) {
    if (!s.startsWith(w, i)) throw err("bad literal");
    i += w.length();
  }

  private Double number() {
    int start = i;
    peek('-');
    if (!peek('0')) {
      if (i >= s.length() || s.charAt(i) < '1' || s.charAt(i) > '9') throw err("bad number");
      while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
    }
    if (peek('.')) {
      int d = i;
      while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
      if (i == d) throw err("bad fraction");
    }
    if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
      i++;
      if (!peek('+')) peek('-');
      int d = i;
      while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
      if (i == d) throw err("bad exponent");
    }
    String lit = s.substring(start, i);
    // Over 100 characters or a 5-digit exponent is refused in every SDK: BigDecimal takes 40 s
    // on a megabyte of digits.
    int e = Math.max(lit.indexOf('e'), lit.indexOf('E'));
    if (exact && (lit.length() > 100 || (e >= 0 && lit.substring(e + 1).replaceFirst("^[+-]", "").length() > 4))) {
      throw err("number is too long to bind");
    }
    double v = Double.parseDouble(lit);
    if (Double.isInfinite(v)) throw err("number out of range");
    // 9007199254740993 and 1.0000000000000001 read as the doubles 2^53 and 1: a credential for
    // those would verify numbers a big-integer or decimal parser reads differently.
    if (exact && (Math.abs(v) >= 9007199254740992.0 || new BigDecimal(lit).compareTo(new BigDecimal(esNumber(v))) != 0)) {
      throw err("number is not exactly a double");
    }
    return v;
  }

  private String string() {
    expect('"');
    StringBuilder b = new StringBuilder();
    while (true) {
      if (i >= s.length()) throw err("unterminated string");
      char c = s.charAt(i++);
      if (c == '"') return b.toString();
      if (c < 0x20) throw err("control character in string");
      if (c != '\\') {
        b.append(c);
        continue;
      }
      if (i >= s.length()) throw err("bad escape");
      char e = s.charAt(i++);
      switch (e) {
        case '"': b.append('"'); break;
        case '\\': b.append('\\'); break;
        case '/': b.append('/'); break;
        case 'b': b.append('\b'); break;
        case 'f': b.append('\f'); break;
        case 'n': b.append('\n'); break;
        case 'r': b.append('\r'); break;
        case 't': b.append('\t'); break;
        case 'u':
          // parseInt alone also reads a sign ("+041").
          if (i + 4 > s.length() || !s.substring(i, i + 4).matches("[0-9a-fA-F]{4}")) throw err("bad \\u escape");
          b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
          i += 4;
          break;
        default:
          throw err("bad escape");
      }
    }
  }

  // ------------------------------------------------------------------ writing

  /** Plain JSON for request bodies (key order kept). */
  public static String write(Object v) {
    StringBuilder b = new StringBuilder();
    emit(b, v, false, 0);
    return b.toString();
  }

  /** Canonical JSON: keys in UTF-16 order, minimal escapes, numbers as ECMAScript writes them. */
  public static String canonical(Object v) {
    StringBuilder b = new StringBuilder();
    emit(b, v, true, 0);
    return b.toString();
  }

  private static void emit(StringBuilder b, Object v, boolean canon, int depth) {
    if (depth > MAX_DEPTH) throw new IllegalArgumentException("arguments nest too deeply");
    if (v == null) {
      b.append("null");
    } else if (v instanceof Boolean) {
      b.append(v.toString());
    } else if (v instanceof Number) {
      String text = esNumber(((Number) v).doubleValue());
      // A BigDecimal of 1.0000000000000001 reads as the double 1: a credential for 1 would verify it.
      if (!(v instanceof Double || v instanceof Float) && new BigDecimal(v.toString()).compareTo(new BigDecimal(text)) != 0) {
        throw new IllegalArgumentException("number is not exactly a double and cannot be bound");
      }
      b.append(text);
    } else if (v instanceof String) {
      str(b, (String) v, canon);
    } else if (v instanceof List) {
      b.append('[');
      boolean first = true;
      for (Object x : (List<?>) v) {
        if (!first) b.append(',');
        first = false;
        emit(b, x, canon, depth + 1);
      }
      b.append(']');
    } else if (v instanceof Map) {
      Map<?, ?> m = (Map<?, ?>) v;
      Map<String, Object> ordered = canon ? new TreeMap<>() : new LinkedHashMap<>(); // String order is UTF-16
      for (Map.Entry<?, ?> e : m.entrySet()) {
        if (!(e.getKey() instanceof String)) throw new IllegalArgumentException("object keys must be strings");
        ordered.put((String) e.getKey(), e.getValue());
      }
      b.append('{');
      boolean first = true;
      for (Map.Entry<String, Object> e : ordered.entrySet()) {
        if (!first) b.append(',');
        first = false;
        str(b, e.getKey(), canon);
        b.append(':');
        emit(b, e.getValue(), canon, depth + 1);
      }
      b.append('}');
    } else {
      throw new IllegalArgumentException(v.getClass().getSimpleName() + " is not a JSON type");
    }
  }

  private static void str(StringBuilder b, String s, boolean canon) {
    b.append('"');
    for (int k = 0; k < s.length(); k++) {
      char c = s.charAt(k);
      // getBytes(UTF_8) writes a lone surrogate as '?': two values, one digest.
      if (canon && Character.isSurrogate(c)) {
        boolean pair = Character.isHighSurrogate(c) && k + 1 < s.length() && Character.isLowSurrogate(s.charAt(k + 1));
        if (!pair) throw new IllegalArgumentException("strings with a lone UTF-16 surrogate cannot be bound");
        b.append(c).append(s.charAt(++k));
        continue;
      }
      switch (c) {
        case '"': b.append("\\\""); break;
        case '\\': b.append("\\\\"); break;
        case '\b': b.append("\\b"); break;
        case '\f': b.append("\\f"); break;
        case '\n': b.append("\\n"); break;
        case '\r': b.append("\\r"); break;
        case '\t': b.append("\\t"); break;
        default:
          if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
          else b.append(c);
      }
    }
    b.append('"');
  }

  /** {@code d} as ECMAScript's Number::toString writes it (needs JDK 19+ shortest Double.toString). */
  static String esNumber(double d) {
    if (Double.isNaN(d) || Double.isInfinite(d)) throw new IllegalArgumentException("NaN and infinity are not JSON");
    // 2^53 + 1 reads as the double 2^53: a credential for 2^53 would verify it. So 2^53 is refused too.
    if (Math.abs(d) >= 9007199254740992.0) throw new IllegalArgumentException("numbers of 2**53 or more cannot be bound to a credential");
    if (d == 0) return "0";
    String sign = d < 0 ? "-" : "";
    BigDecimal bd = new BigDecimal(Double.toString(Math.abs(d))).stripTrailingZeros();
    // Double.toString writes at least two digits (4.9E-324 for 5e-324): take the fewest digits
    // that still read back as the same double, as ECMAScript does.
    for (int p = 1; p < bd.precision(); p++) {
      BigDecimal r = bd.round(new java.math.MathContext(p, java.math.RoundingMode.HALF_EVEN));
      if (r.doubleValue() == Math.abs(d)) {
        bd = r.stripTrailingZeros();
        break;
      }
    }
    String digits = bd.unscaledValue().toString();
    int k = digits.length();
    int n = k - bd.scale(); // value = 0.<digits> * 10^n
    if (k <= n && n <= 21) return sign + digits + "0".repeat(n - k);
    if (0 < n && n <= 21) return sign + digits.substring(0, n) + "." + digits.substring(n);
    if (-6 < n && n <= 0) return sign + "0." + "0".repeat(-n) + digits;
    int e = n - 1;
    String frac = k > 1 ? "." + digits.substring(1) : "";
    return sign + digits.charAt(0) + frac + "e" + (e >= 0 ? "+" : "-") + Math.abs(e);
  }
}
