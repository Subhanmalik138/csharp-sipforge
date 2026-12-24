using System.Security.Cryptography;
using System.Text;

namespace SipForge.Core;

/// <summary>
/// HTTP Digest authentication as SIP uses it (RFC 3261 §22, RFC 7616 with MD5 for
/// interop). Nonces are stateless: issue-time plus an HMAC of it under a server
/// secret, so verification needs no nonce table and stale nonces are detectable
/// (the <c>stale=true</c> retry path) instead of looking like wrong passwords.
/// </summary>
public static class DigestAuth
{
    public sealed record Challenge(string Realm, string Nonce, string? Qop, bool Stale = false)
    {
        public string ToHeaderValue() =>
            $"Digest realm=\"{Realm}\", nonce=\"{Nonce}\"" +
            (Qop is null ? "" : $", qop=\"{Qop}\"") +
            ", algorithm=MD5" + (Stale ? ", stale=true" : "");
    }

    public sealed record Credentials(
        string Username, string Realm, string Nonce, string Uri, string Response,
        string? Qop = null, string? Nc = null, string? Cnonce = null, string? Algorithm = null);

    public enum Verdict { Ok, BadResponse, StaleNonce, WrongRealm, Unsupported }

    public static string Md5Hex(string input) =>
        Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(input))).ToLowerInvariant();

    public static string Ha1(string username, string realm, string password) =>
        Md5Hex($"{username}:{realm}:{password}");

    public static string Ha2(string method, string uri) => Md5Hex($"{method}:{uri}");

    public static string Response(string ha1, string nonce, string ha2,
        string? qop = null, string? nc = null, string? cnonce = null) =>
        qop is null
            ? Md5Hex($"{ha1}:{nonce}:{ha2}")
            : Md5Hex($"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}");

    /// <summary>Parse a Digest challenge/credentials header value (quoted-string aware).</summary>
    public static IReadOnlyDictionary<string, string> ParseParams(string headerValue)
    {
        var text = headerValue.Trim();
        if (text.StartsWith("Digest", StringComparison.OrdinalIgnoreCase))
            text = text["Digest".Length..].Trim();
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var i = 0;
        while (i < text.Length)
        {
            while (i < text.Length && (text[i] == ',' || char.IsWhiteSpace(text[i]))) i++;
            if (i >= text.Length) break;
            var eq = text.IndexOf('=', i);
            if (eq < 0) throw new SipException($"malformed Digest parameter near '{text[i..]}'");
            var name = text[i..eq].Trim();
            i = eq + 1;
            string value;
            if (i < text.Length && text[i] == '"')
            {
                var sb = new StringBuilder();
                i++;
                while (i < text.Length && text[i] != '"')
                {
                    if (text[i] == '\\' && i + 1 < text.Length) i++;
                    sb.Append(text[i++]);
                }
                if (i >= text.Length) throw new SipException("unterminated quoted Digest value");
                i++; // closing quote
                value = sb.ToString();
            }
            else
            {
                var end = text.IndexOf(',', i);
                if (end < 0) end = text.Length;
                value = text[i..end].Trim();
                i = end;
            }
            result[name] = value;
        }
        return result;
    }

    public static Credentials ParseCredentials(string headerValue)
    {
        var p = ParseParams(headerValue);
        string Req(string name) => p.TryGetValue(name, out var v)
            ? v : throw new SipException($"Digest credentials missing '{name}'");
        return new Credentials(
            Req("username"), Req("realm"), Req("nonce"), Req("uri"), Req("response"),
            p.GetValueOrDefault("qop"), p.GetValueOrDefault("nc"),
            p.GetValueOrDefault("cnonce"), p.GetValueOrDefault("algorithm"));
    }

    /// <summary>Build the Authorization header value answering a challenge.</summary>
    public static string Authorize(string username, string password, string method,
        string uri, Challenge challenge, string cnonce = "0a4f113b", int nc = 1)
    {
        var qop = challenge.Qop?.Split(',').Select(s => s.Trim())
            .FirstOrDefault(s => s == "auth");
        var ncText = nc.ToString("x8");
        var response = Response(Ha1(username, challenge.Realm, password),
            challenge.Nonce, Ha2(method, uri), qop, ncText, cnonce);
        return $"Digest username=\"{username}\", realm=\"{challenge.Realm}\", " +
               $"nonce=\"{challenge.Nonce}\", uri=\"{uri}\", response=\"{response}\", " +
               "algorithm=MD5" +
               (qop is null ? "" : $", qop={qop}, nc={ncText}, cnonce=\"{cnonce}\"");
    }

    // ---- stateless nonces ---------------------------------------------------
    public static string IssueNonce(string secret, DateTimeOffset now)
    {
        var stamp = now.ToUnixTimeSeconds().ToString();
        return $"{stamp}.{NonceMac(secret, stamp)}";
    }

    private static string NonceMac(string secret, string stamp) =>
        Convert.ToHexString(HMACSHA256.HashData(
            Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(stamp)))[..32]
            .ToLowerInvariant();

    public static bool NonceIsAuthentic(string secret, string nonce, out DateTimeOffset issuedAt)
    {
        issuedAt = default;
        var dot = nonce.IndexOf('.');
        if (dot <= 0) return false;
        var stamp = nonce[..dot];
        if (!long.TryParse(stamp, out var seconds)) return false;
        var expected = NonceMac(secret, stamp);
        var given = nonce[(dot + 1)..];
        var ok = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(given));
        if (ok) issuedAt = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return ok;
    }

    /// <summary>
    /// Verify credentials against a stored HA1 (never a plaintext password).
    /// A correct response to an expired-but-authentic nonce is <see cref="Verdict.StaleNonce"/>,
    /// so the client retries silently instead of re-prompting the user.
    /// </summary>
    public static Verdict Verify(Credentials creds, string method, string storedHa1,
        string realm, string secret, DateTimeOffset now, TimeSpan maxNonceAge)
    {
        if (creds.Algorithm is not null &&
            !creds.Algorithm.Equals("MD5", StringComparison.OrdinalIgnoreCase))
            return Verdict.Unsupported;
        if (!creds.Realm.Equals(realm, StringComparison.Ordinal)) return Verdict.WrongRealm;
        if (creds.Qop is not null && creds.Qop != "auth") return Verdict.Unsupported;

        var expected = Response(storedHa1, creds.Nonce, Ha2(method, creds.Uri),
            creds.Qop, creds.Nc, creds.Cnonce);
        var matches = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(expected),
            Encoding.UTF8.GetBytes(creds.Response.ToLowerInvariant()));
        if (!matches) return Verdict.BadResponse;

        if (!NonceIsAuthentic(secret, creds.Nonce, out var issuedAt))
            return Verdict.BadResponse; // forged nonce, even with a "correct" hash
        return now - issuedAt > maxNonceAge ? Verdict.StaleNonce : Verdict.Ok;
    }
}
