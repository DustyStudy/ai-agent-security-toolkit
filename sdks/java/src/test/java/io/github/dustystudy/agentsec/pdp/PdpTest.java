package io.github.dustystudy.agentsec.pdp;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/** Dependency-free tests: run with {@code java ... PdpTest <path to sdks/testdata/vectors.json>}. */
public final class PdpTest {
  private static int failures = 0;

  private static void check(boolean ok, String what) {
    if (!ok) {
      failures++;
      System.err.println("FAIL: " + what);
    }
  }

  private static boolean refused(Credentials.ReplayCache cache, String token, PublicKey key, String tool, Object args, String aud, double now) {
    try {
      Credentials.verify(token, key, tool, args, aud, cache, now);
      return false;
    } catch (Credentials.CredentialException e) {
      return true;
    }
  }

  @SuppressWarnings("unchecked")
  public static void main(String[] argv) throws Exception {
    Map<String, Object> v = (Map<String, Object>) Json.parse(Files.readString(Path.of(argv[0]), StandardCharsets.UTF_8));

    for (Object o : (List<Object>) v.get("canonical")) {
      Map<String, Object> c = (Map<String, Object>) o;
      String got = Json.canonical(c.get("value"));
      check(got.equals(c.get("json")), "canonical " + got + " != " + c.get("json"));
      check(Credentials.argsDigest(c.get("value")).equals(c.get("sha256")), "digest of " + c.get("json"));
    }

    for (Object n : (List<Object>) v.get("canonical_rejects")) {
      boolean threw = false;
      try {
        Json.canonical(List.of(n));
      } catch (IllegalArgumentException e) {
        threw = true;
      }
      check(threw, "canonical accepted " + n);
    }

    // 9007199254740993 reads as 2^53 and 1.0000000000000001 as 1: a tool reading it as a big
    // integer or decimal would run with a number the credential never named.
    for (Object o : (List<Object>) v.get("raw")) {
      Map<String, Object> c = (Map<String, Object>) o;
      String got = Json.canonical(Json.parse(((String) c.get("raw")).getBytes(StandardCharsets.UTF_8)));
      check(got.equals(c.get("json")), "raw canonical " + got + " != " + c.get("json"));
    }
    for (Object o : (List<Object>) v.get("raw_rejects")) {
      boolean threw = false;
      try {
        Json.canonical(Json.parse(((String) o).getBytes(StandardCharsets.UTF_8)));
      } catch (IllegalArgumentException e) {
        threw = true;
      }
      check(threw, "raw accepted " + o);
    }
    boolean bigThrew = false;
    try {
      Json.canonical(List.of(9007199254740993L));
    } catch (IllegalArgumentException e) {
      bigThrew = true;
    }
    check(bigThrew, "long 2^53+1 accepted");
    // Arguments the caller parsed itself: only a number that is exactly its double.
    for (String n : new String[] {"1.0000000000000001", "1E-400", "0.1000000000000000055"}) {
      boolean threw = false;
      try {
        Json.canonical(List.of(new java.math.BigDecimal(n)));
      } catch (IllegalArgumentException e) {
        threw = true;
      }
      check(threw, "BigDecimal " + n + " accepted");
    }
    check(
        Json.canonical(List.of(new java.math.BigDecimal("0.10"), new java.math.BigInteger("7"), 5L, 3, 0.1f)).startsWith("[0.1,7,5,3,0.1"),
        "exact numbers refused");

    Map<String, Object> cr = (Map<String, Object>) v.get("credential");
    PublicKey key = Credentials.publicKey((String) cr.get("public_key_pem"));
    String token = String.join(".", (List<String>) cr.get("token_parts"));
    String tool = (String) cr.get("tool");
    Object args = cr.get("arguments");
    double now = (Double) cr.get("now");
    Map<String, Object> claims = Credentials.verify(token, key, tool, args, null, new Credentials.ReplayCache(), now);
    check("send_email".equals(claims.get("tool")), "claims tool");
    for (Object o : (List<Object>) cr.get("rejects")) {
      Map<String, Object> r = (Map<String, Object>) o;
      check(refused(null, token, key, (String) r.get("tool"), r.get("arguments"), null, (Double) r.get("now")), "reject " + r.get("why"));
    }
    check(refused(null, token, key, tool, args, "other", now), "wrong audience");

    Map<String, Object> rot = (Map<String, Object>) cr.get("rotation");
    List<PublicKey> keys = new java.util.ArrayList<>();
    List<String> kids = (List<String>) rot.get("kids");
    for (Object pem : (List<Object>) rot.get("keys_pem")) {
      PublicKey k = Credentials.publicKey((String) pem);
      check(kids.get(keys.size()).equals(Credentials.kidFor(k)), "kidFor");
      keys.add(k);
    }
    double rnow = (Double) rot.get("now");
    for (Object o : (List<Object>) rot.get("cases")) {
      Map<String, Object> c = (Map<String, Object>) o;
      String t = String.join(".", (List<String>) c.get("token_parts"));
      boolean accepted;
      try {
        Credentials.verify(t, keys, (String) rot.get("tool"), rot.get("arguments"), null, Credentials.ReplayCache.DISABLED, rnow);
        accepted = true;
      } catch (Credentials.CredentialException e) {
        accepted = false;
      }
      check(accepted == (Boolean) c.get("accept"), "keyset " + c.get("why"));
    }
    String[] p = token.split("\\.");
    String none = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
    check(refused(null, none + "." + p[1] + "." + p[2], key, tool, args, null, now), "alg none");
    String body = new String(Base64.getUrlDecoder().decode(p[1]), StandardCharsets.UTF_8).replace("send_email", "delete_all");
    String forged = Base64.getUrlEncoder().withoutPadding().encodeToString(body.getBytes(StandardCharsets.UTF_8));
    check(refused(null, p[0] + "." + forged + "." + p[2], key, "delete_all", args, null, now), "forged claims");
    check(refused(null, "a.b", key, tool, args, null, now), "not a JWT");
    check(refused(Credentials.ReplayCache.DISABLED, token, key, tool, args, null, Double.NaN), "NaN clock");
    Credentials.ReplayCache cache = new Credentials.ReplayCache();
    check(!refused(cache, token, key, tool, args, null, now), "first use");
    check(refused(cache, token, key, tool, args, null, now), "replay");
    // A full cache must not forget a credential still inside the expiry leeway.
    Credentials.ReplayCache one = new Credentials.ReplayCache(1);
    check(!refused(one, token, key, tool, args, null, now), "first use, small cache");
    check(refused(one, token, key, tool, args, null, now + 112), "replay in the leeway window");

    // Single use by default (a null cache), unless replay protection is turned off.
    check(!refused(Credentials.ReplayCache.DISABLED, token, key, tool, args, null, now), "opt-out, first use");
    check(!refused(Credentials.ReplayCache.DISABLED, token, key, tool, args, null, now), "opt-out, second use");
    check(!refused(null, token, key, tool, args, null, now), "default cache, first use");
    check(refused(null, token, key, tool, args, null, now), "default cache refuses a replay");

    // Raw argument bytes: invalid UTF-8 is refused, not read as U+FFFD.
    byte[] rawArgs = Json.write(args).getBytes(StandardCharsets.UTF_8);
    check(!refused(Credentials.ReplayCache.DISABLED, token, key, tool, rawArgs, null, now), "raw arguments");
    byte[] ff = {'{', '"', 'p', '"', ':', '"', (byte) 0xff, '"', '}'};
    byte[] cesu = {'{', '"', 'p', '"', ':', '"', (byte) 0xed, (byte) 0xa0, (byte) 0x80, '"', '}'};
    for (byte[] bad : new byte[][] {ff, cesu}) {
      boolean threw = false;
      try {
        Json.parse(bad);
      } catch (IllegalArgumentException e) {
        threw = true;
      }
      check(threw, "parser accepted invalid UTF-8");
      check(refused(Credentials.ReplayCache.DISABLED, token, key, tool, bad, null, now), "verify accepted invalid UTF-8");
    }

    // getBytes(UTF_8) writes a lone surrogate as '?': a credential for "?" would verify it.
    for (String lone : new String[] {"\ud800", "a\udc00", "\ud800x"}) {
      boolean threw = false;
      try {
        Json.canonical(Map.of("p", lone));
      } catch (IllegalArgumentException e) {
        threw = true;
      }
      check(threw, "canonical accepted a lone surrogate");
    }
    check(Json.canonical(List.of("\ud83d\ude00")).equals("[\"\ud83d\ude00\"]"), "surrogate pair");

    for (String bad : new String[] {"{\"a\":1,\"a\":2}", "[1,]", "01", "\"\u0001\"", "nul", "{} x", "\"\\u+041\"", "\"\\u-041\"", "\"\\u00g1\""}) {
      boolean threw = false;
      try {
        Json.parse(bad);
      } catch (IllegalArgumentException e) {
        threw = true;
      }
      check(threw, "parser accepted " + bad);
    }

    String[] answer = {"200", "{\"action\":\"allow\",\"reason_code\":null,\"remediation\":\"\",\"risk\":0,\"reasons\":[]}"};
    HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    srv.createContext("/", ex -> {
      boolean auth = "Bearer tok".equals(ex.getRequestHeaders().getFirst("Authorization"));
      byte[] out = answer[1].getBytes(StandardCharsets.ISO_8859_1); // one byte a char, so a test can send any bytes
      ex.sendResponseHeaders(auth ? Integer.parseInt(answer[0]) : 401, out.length == 0 ? -1 : out.length);
      if (out.length > 0) ex.getResponseBody().write(out);
      ex.close();
    });
    srv.start();
    try {
      String url = "http://127.0.0.1:" + srv.getAddress().getPort();
      PdpClient c = new PdpClient(url, "tok", Duration.ofSeconds(2));
      Map<String, Object> req = Map.of("tool", "t", "session_id", "s");
      check(c.check("tool-call", req).allowed(), "allow");
      answer[1] = "{\"action\":\"ask\"}";
      check(!c.check("tool-call", req).allowed(), "ask is not allowed");
      String[][] bad = {{"500", "{}"}, {"200", "nope"}, {"200", "{\"action\":\"ALLOW\"}"}, {"200", "x".repeat((1 << 20) + 1)}, {"302", ""}};
      for (String[] b : bad) {
        answer[0] = b[0];
        answer[1] = b[1];
        PdpClient.Decision d = c.check("tool-call", req);
        check("block".equals(d.action()) && "pdp.unavailable".equals(d.reasonCode()), "fail closed on " + b[0]);
      }
      answer[0] = "200";
      for (String b : new String[] {
        "{\"action\":\"block\",\"action\":\"allow\"}",
        "{\"ACTION\":\"allow\"}",
        "{\"action\":\"allow\",\"remediation\":\"\u00ff\"}"
      }) {
        answer[1] = b;
        check("pdp.unavailable".equals(c.check("tool-call", req).reasonCode()), "fail closed on " + b);
      }
      // "\u00c3\u00a9" is e-acute in UTF-8; the risk is no exact double; new_field is from a newer PDP.
      answer[1] = "{\"action\":\"log\",\"reason_code\":null,\"risk\":0.12345678901234567890,\"redacted\":\"\u00c3\u00a9\",\"new_field\":[1]}";
      PdpClient.Decision ok = c.check("tool-call", req);
      check(ok.allowed() && "\u00e9".equals(ok.redacted()), "a valid answer with an unknown field");
      PdpClient wrong = new PdpClient(url, "nope", Duration.ofSeconds(2));
      answer[0] = "200";
      answer[1] = "{\"action\":\"allow\"}";
      check(!wrong.check("input", Map.of("text", "x")).allowed(), "401 blocks");
    } finally {
      srv.stop(0);
    }

    // A PDP that trickles its answer: the call times out, and its worker must end too.
    java.net.ServerSocket trickle = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress());
    Thread dripper = Thread.ofPlatform().daemon().start(() -> {
      try (java.net.Socket s = trickle.accept()) {
        var out = s.getOutputStream();
        out.write("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        for (int i = 0; i < 400; i++) {
          out.write(' ');
          out.flush();
          Thread.sleep(50);
        }
      } catch (Exception ignored) {
        // the client closed the connection: what the test wants
      }
    });
    PdpClient slow = new PdpClient("http://127.0.0.1:" + trickle.getLocalPort(), "tok", Duration.ofMillis(500));
    check("pdp.unavailable".equals(slow.check("input", Map.of("text", "x")).reasonCode()), "trickled answer blocks");
    dripper.join(5000);
    check(!dripper.isAlive(), "the worker went on reading a trickled answer after the timeout");
    trickle.close();
    check(!new PdpClient("http://127.0.0.1:9", "tok", Duration.ofSeconds(1)).check("input", Map.of("text", "x")).allowed(), "dead PDP blocks");
    for (String bad : new String[] {"http://pdp.example.com", "https://u:p@pdp.example.com", "https://x/?y=1"}) {
      boolean threw = false;
      try {
        new PdpClient(bad, "tok", Duration.ofSeconds(1));
      } catch (IllegalArgumentException e) {
        threw = true;
      }
      check(threw, "accepted URL " + bad);
    }

    for (String bad : new String[] {"", "SECRETVALUE\0", "SECRETVALUE\u0001", "SECRETVALUE\u007f", "\uFEFFSECRETVALUE", "SECRETVALUE\n"}) {
      String message = null;
      try {
        new PdpClient("http://127.0.0.1:9", bad, Duration.ofSeconds(1));
      } catch (IllegalArgumentException e) {
        message = e.getMessage();
      }
      check(message != null && !message.contains("SECRETVALUE"), "a token that is no header value is refused, unquoted");
    }
    for (String h : new String[] {"127.0.0.1", "127.255.0.9", "[::1]", "::1", "localhost"}) check(PdpClient.isLoopback(h), "loopback " + h);
    for (String h : new String[] {"cafe", "db", "10.0.0.1", "127.0.0.999", "999.1.1.1", "127.0.0.1.example", "[::2]"}) {
      check(!PdpClient.isLoopback(h), "not loopback " + h);
    }

    if (failures > 0) {
      System.err.println(failures + " failure(s)");
      System.exit(1);
    }
    System.out.println("PdpTest: all checks passed");
  }
}
