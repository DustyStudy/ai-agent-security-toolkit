package io.github.dustystudy.agentsec.pdp;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** A fail-closed client for the agentsec PDP. Every failure is a {@code block} decision. */
public final class PdpClient {
  public static final int MAX_ANSWER_BYTES = 1 << 20;
  private static final Set<String> CHECKS = Set.of("input", "tool-call", "tool-result", "output");
  private static final Set<String> ACTIONS = Set.of("allow", "log", "ask", "block");

  /** The PDP's answer. {@code reasonCode} is null on allow. */
  public record Decision(
      String action,
      String reasonCode,
      String remediation,
      double risk,
      List<String> reasons,
      boolean wouldBlock,
      String redacted,
      String credential) {
    /** Whether to proceed with no approver: {@code ask} counts as {@code block}. */
    public boolean allowed() {
      return "allow".equals(action) || "log".equals(action);
    }
  }

  public static Decision unavailable(String why) {
    return new Decision(
        "block",
        "pdp.unavailable",
        "Check that the PDP is running and reachable; calls are blocked until it is.",
        1.0,
        List.of(why),
        false,
        null,
        null);
  }

  private final String base;
  private final String token;
  private final Duration timeout;
  private final HttpClient http;

  static boolean isLoopback(String host) {
    if (host == null) return false;
    String h = host.replaceAll("^\\[|\\]$", "");
    if (h.equals("localhost")) return true;
    // Literal addresses only: a name is looked up (also "cafe" or "999.1.1.1"), and could
    // point elsewhere by the time the token is sent.
    if (h.matches("127(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}")) return true;
    if (!h.contains(":") || !h.matches("[0-9a-fA-F:]+")) return false;
    try {
      return InetAddress.getByName(h).isLoopbackAddress();
    } catch (Exception e) {
      return false;
    }
  }

  /** {@code url}: https, or http to a loopback host only. */
  public PdpClient(String url, String token, Duration timeout) {
    URI u = URI.create(url);
    String scheme = u.getScheme();
    if (!"https".equals(scheme) && !("http".equals(scheme) && isLoopback(u.getHost()))) {
      throw new IllegalArgumentException("PDP URL must be https (http only to a loopback host)");
    }
    if (u.getUserInfo() != null || u.getQuery() != null || u.getFragment() != null) {
      throw new IllegalArgumentException("PDP URL must be a plain base URL");
    }
    // Checked here, never quoted: the JDK's own error would put the token in the reasons.
    if (token == null || !token.matches("[\\t\\x20-\\x7e\\x80-\\xff]+")) {
      throw new IllegalArgumentException("PDP token is empty or not a valid header value");
    }
    int end = url.length();
    while (end > 0 && url.charAt(end - 1) == '/') end--;
    this.base = url.substring(0, end);
    this.token = token;
    this.timeout = timeout;
    HttpClient.Builder b =
        HttpClient.newBuilder().connectTimeout(timeout).followRedirects(HttpClient.Redirect.NEVER);
    // Never send a loopback request, and its token, through a proxy.
    if (isLoopback(u.getHost())) b.proxy(HttpClient.Builder.NO_PROXY);
    this.http = b.build();
  }

  /** Asks the PDP; never throws for a PDP failure, returns block instead. */
  public Decision check(String kind, Map<String, Object> body) {
    if (!CHECKS.contains(kind)) return unavailable("unknown check " + kind);
    // HttpRequest.timeout ends at the response headers: a body trickled byte by byte would
    // hold the caller for ever. So the whole exchange gets the timeout, then is cut: the
    // worker is interrupted and its stream closed, so it ends rather than read on.
    Exchange ex = new Exchange();
    CompletableFuture<Decision> answer = new CompletableFuture<>();
    Thread worker = Thread.ofVirtual().start(() -> answer.complete(ask(kind, body, ex)));
    try {
      return answer.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException e) {
      ex.cut(worker);
      Thread.currentThread().interrupt();
      return unavailable("interrupted");
    } catch (TimeoutException | ExecutionException e) {
      ex.cut(worker);
      return unavailable("no answer within " + timeout);
    }
  }

  /** One exchange's response stream, so a late exchange can be cut from the caller's thread. */
  private static final class Exchange {
    private final AtomicReference<InputStream> stream = new AtomicReference<>();
    private final AtomicBoolean cut = new AtomicBoolean();

    /** Records the stream; closes it at once if the exchange was already cut. */
    void open(InputStream in) {
      stream.set(in);
      if (cut.get()) close();
    }

    void cut(Thread worker) {
      cut.set(true);
      worker.interrupt(); // ends a blocked send() or a read waiting for the next buffer
      close();
    }

    private void close() {
      InputStream in = stream.getAndSet(null);
      if (in == null) return;
      try {
        in.close();
      } catch (Exception ignored) {
        // closing is best effort: the interrupt above still ends the worker
      }
    }
  }

  private Decision ask(String kind, Map<String, Object> body, Exchange ex) {
    try {
      HttpRequest req =
          HttpRequest.newBuilder(URI.create(base + "/v1/check/" + kind))
              .timeout(timeout)
              .header("Authorization", "Bearer " + token)
              .header("Content-Type", "application/json")
              .POST(HttpRequest.BodyPublishers.ofString(Json.write(body)))
              .build();
      HttpResponse<InputStream> res = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
      ex.open(res.body());
      try (InputStream in = res.body()) {
        if (res.statusCode() != 200) return unavailable("HTTP " + res.statusCode());
        byte[] raw = in.readNBytes(MAX_ANSWER_BYTES + 1);
        if (raw.length > MAX_ANSWER_BYTES) return unavailable("answer too large");
        return decode(Json.parse(new String(raw, StandardCharsets.UTF_8)));
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return unavailable("interrupted");
    } catch (Exception e) {
      return unavailable(e.getClass().getSimpleName() + ": " + e.getMessage());
    }
  }

  private static Decision decode(Object parsed) {
    if (!(parsed instanceof Map<?, ?> m) || !(m.get("action") instanceof String action) || !ACTIONS.contains(action)) {
      return unavailable("malformed answer");
    }
    List<String> reasons = new ArrayList<>();
    if (m.get("reasons") instanceof List<?> l) for (Object r : l) reasons.add(String.valueOf(r));
    return new Decision(
        action,
        m.get("reason_code") instanceof String s ? s : null,
        m.get("remediation") instanceof String s ? s : "",
        m.get("risk") instanceof Double d ? d : 0.0,
        reasons,
        Boolean.TRUE.equals(m.get("would_block")),
        m.get("redacted") instanceof String s ? s : null,
        m.get("credential") instanceof String s ? s : null);
  }
}
