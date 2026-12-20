package io.github.dustystudy.agentsec.pdp;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.List;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Verifies the PDP's scoped credentials: EdDSA JWTs bound to one tool and its arguments. */
public final class Credentials {
  public static final int MAX_TTL_S = 300;

  private Credentials() {}

  public static final class CredentialException extends Exception {
    private static final long serialVersionUID = 1L;

    public CredentialException(String why) {
      super(why);
    }
  }

  /** Remembers credential ids until they expire, so each credential works once. */
  public static final class ReplayCache {
    /** The cache {@code verify} uses when given null. Process-wide. */
    public static final ReplayCache DEFAULT = new ReplayCache();

    /**
     * Turns replay protection off, for a verifier that checks the returned {@code jti} in a
     * store of its own (several processes or hosts behind one audience).
     */
    public static final ReplayCache DISABLED = new ReplayCache(0, true);

    private final Map<String, Long> seen = new ConcurrentHashMap<>();
    private final int max;
    private final boolean disabled;

    private ReplayCache(int max, boolean disabled) {
      this.max = max;
      this.disabled = disabled;
    }

    public ReplayCache(int max) {
      this(max, false);
    }

    public ReplayCache() {
      this(100_000);
    }

    synchronized void use(String jti, long exp, double now) throws CredentialException {
      if (disabled) return;
      if (seen.size() >= max) seen.values().removeIf(e -> e <= now);
      if (seen.containsKey(jti)) throw new CredentialException("credential already used");
      if (seen.size() >= max) throw new CredentialException("replay cache full");
      seen.put(jti, exp);
    }
  }

  /** An Ed25519 public key from PEM (SubjectPublicKeyInfo). */
  public static PublicKey publicKey(String pem) throws Exception {
    String b64 = pem.replaceAll("-----(BEGIN|END) PUBLIC KEY-----", "").replaceAll("\\s", "");
    PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
    if (!"EdDSA".equals(key.getAlgorithm()) && !"Ed25519".equals(key.getAlgorithm())) {
      throw new IllegalArgumentException("verify key must be Ed25519");
    }
    return key;
  }

  public static String argsDigest(Object args) throws Exception {
    byte[] data = Json.canonical(args).getBytes(StandardCharsets.UTF_8);
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
  }

  private static byte[] unb64(String s) throws CredentialException {
    if (s.isEmpty() || !s.matches("[A-Za-z0-9_-]+")) throw new CredentialException("credential is not base64url");
    return Base64.getUrlDecoder().decode(s);
  }

  /**
   * The claims if {@code token} allows {@code tool(args)} at {@code nowS} (Unix seconds); args as
   * {@link Json#parse} returns them, or the raw request bytes ({@code byte[]}, parsed with
   * {@link Json#parse(byte[])}, which refuses invalid UTF-8). {@code audience} null means
   * "agentsec-tools". {@code replay} null means {@link ReplayCache#DEFAULT}, so each credential
   * works once; {@link ReplayCache#DISABLED} turns replay protection off.
   */
  public static Map<String, Object> verify(
      String token, PublicKey key, String tool, Object args, String audience, ReplayCache replay, double nowS)
      throws CredentialException {
    return verify(token, List.of(key), tool, args, audience, replay, nowS);
  }

  /** A key's id: the first 16 hex characters of SHA-256 over the raw 32-byte Ed25519 public key. */
  public static String kidFor(PublicKey key) throws Exception {
    byte[] der = key.getEncoded();
    byte[] raw = Arrays.copyOfRange(der, der.length - 32, der.length);
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)).substring(0, 16);
  }

  /**
   * As above against several keys: the header's kid picks the key, so old and new keys both
   * verify during a rotation. An unknown kid is refused; a token without a kid (minted before
   * agentsec 1.0) is tried against every key.
   */
  public static Map<String, Object> verify(
      String token, List<PublicKey> keys, String tool, Object args, String audience, ReplayCache replay, double nowS)
      throws CredentialException {
    if (keys == null || keys.isEmpty()) throw new IllegalArgumentException("no verify key");
    String[] p = token == null ? new String[0] : token.split("\\.", -1);
    if (p.length != 3 || token.length() > 8192) throw new CredentialException("credential is not a JWT");
    Object header, body;
    try {
      header = Json.parse(new String(unb64(p[0]), StandardCharsets.UTF_8));
      body = Json.parse(new String(unb64(p[1]), StandardCharsets.UTF_8));
    } catch (IllegalArgumentException e) {
      throw new CredentialException("credential is not a JWT");
    }
    if (!(header instanceof Map<?, ?> h) || !"EdDSA".equals(h.get("alg")) || h.containsKey("crit")) {
      throw new CredentialException("credential must be signed with EdDSA");
    }
    Object kid = h.get("kid");
    if (kid != null && !(kid instanceof String)) throw new CredentialException("credential kid is not a string");
    boolean ok = false;
    try {
      byte[] signature = unb64(p[2]);
      byte[] signed = (p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII);
      for (PublicKey key : keys) {
        if (kid != null && !kid.equals(kidFor(key))) continue;
        Signature sig = Signature.getInstance("Ed25519");
        sig.initVerify(key);
        sig.update(signed);
        if (sig.verify(signature)) {
          ok = true;
          break;
        }
      }
    } catch (CredentialException e) {
      throw e;
    } catch (Exception e) {
      ok = false;
    }
    if (!ok) throw new CredentialException("credential signature is invalid");
    if (!(body instanceof Map<?, ?> raw)) throw new CredentialException("credential claims are not an object");
    @SuppressWarnings("unchecked")
    Map<String, Object> claims = (Map<String, Object>) raw;
    Long iat = integer(claims.get("iat")), exp = integer(claims.get("exp"));
    if (iat == null || exp == null) throw new CredentialException("credential lacks iat/exp");
    if (exp - iat > MAX_TTL_S || exp <= iat) throw new CredentialException("credential lifetime exceeds the maximum");
    double leeway = 5;
    // NaN compares false to everything: the expiry checks below would pass.
    if (!Double.isFinite(nowS)) throw new CredentialException("verifier clock is not a usable number");
    if (nowS >= exp + leeway) throw new CredentialException("credential expired");
    if (iat > nowS + leeway) throw new CredentialException("credential issued in the future");
    String aud = audience == null ? "agentsec-tools" : audience;
    if (!"agentsec-pdp".equals(claims.get("iss")) || !aud.equals(claims.get("aud"))) {
      throw new CredentialException("credential is for another issuer or audience");
    }
    if (!tool.equals(claims.get("tool"))) throw new CredentialException("credential is for another tool");
    String digest;
    try {
      digest = argsDigest(args instanceof byte[] bytes ? Json.parse(bytes) : args);
    } catch (Exception e) {
      throw new CredentialException("arguments cannot be canonicalised: " + e.getMessage());
    }
    if (!digest.equals(claims.get("args_sha256"))) throw new CredentialException("credential is for other arguments");
    if (!(claims.get("jti") instanceof String jti) || jti.isEmpty()) throw new CredentialException("credential lacks jti");
    // Kept for as long as the expiry check above accepts the credential.
    (replay == null ? ReplayCache.DEFAULT : replay).use(jti, exp + (long) leeway, nowS);
    return claims;
  }

  /** As above, now, default audience, the default replay cache. */
  public static Map<String, Object> verify(String token, PublicKey key, String tool, Object args)
      throws CredentialException {
    return verify(token, key, tool, args, null, null, System.currentTimeMillis() / 1000.0);
  }

  private static Long integer(Object v) {
    if (v instanceof Double d && d == Math.rint(d) && Math.abs(d) < 9.007199254740992E15) return d.longValue();
    return null;
  }
}
