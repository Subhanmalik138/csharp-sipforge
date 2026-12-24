using System.Globalization;
using System.Text;

namespace SipForge.Core;

/// <summary>A SIP syntax or validation failure, carrying the 1-based line when known.</summary>
public sealed class SipException(string message, int? line = null) : Exception(
    line is null ? message : $"{message} (line {line})")
{
    public int? Line { get; } = line;
}

/// <summary>
/// A sip:/sips: URI (RFC 3261 §19.1). Userinfo, host, optional port, URI parameters
/// (<c>;transport=udp</c>) and URI headers (<c>?Subject=hi</c>) are kept apart, because
/// parameters inside angle brackets belong to the URI while parameters after them
/// belong to the header — confusing the two is the classic SIP parsing bug.
/// </summary>
public sealed class SipUri
{
    public string Scheme { get; init; } = "sip";
    public string? User { get; init; }
    public string? Password { get; init; }
    public string Host { get; init; } = "";
    public int? Port { get; init; }
    public IReadOnlyDictionary<string, string?> Parameters { get; init; } =
        new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyDictionary<string, string> Headers { get; init; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public bool IsSecure => Scheme.Equals("sips", StringComparison.OrdinalIgnoreCase);
    public int EffectivePort => Port ?? (IsSecure ? 5061 : 5060);

    /// <summary>Address-of-record identity: scheme + user@host, no port/params (RFC 3261 §10).</summary>
    public string Aor => User is null
        ? $"{Scheme.ToLowerInvariant()}:{Host.ToLowerInvariant()}"
        : $"{Scheme.ToLowerInvariant()}:{User}@{Host.ToLowerInvariant()}";

    public static SipUri Parse(string text)
    {
        text = text.Trim();
        var colon = text.IndexOf(':');
        if (colon <= 0) throw new SipException($"URI has no scheme: '{text}'");
        var scheme = text[..colon].ToLowerInvariant();
        if (scheme is not ("sip" or "sips"))
            throw new SipException($"unsupported URI scheme '{scheme}' (only sip/sips)");

        var rest = text[(colon + 1)..];
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var q = rest.IndexOf('?');
        if (q >= 0)
        {
            foreach (var pair in rest[(q + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=');
                if (eq < 0) headers[Uri.UnescapeDataString(pair)] = "";
                else headers[Uri.UnescapeDataString(pair[..eq])] = Uri.UnescapeDataString(pair[(eq + 1)..]);
            }
            rest = rest[..q];
        }

        var parameters = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        // Parameters start at the first ';' that is not inside userinfo. Userinfo may
        // itself contain ';' (escaped in practice), so anchor on '@' first.
        var at = rest.LastIndexOf('@');
        var semi = rest.IndexOf(';', at >= 0 ? at : 0);
        if (semi >= 0)
        {
            foreach (var p in rest[(semi + 1)..].Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = p.IndexOf('=');
                if (eq < 0) parameters[p.Trim()] = null;
                else parameters[p[..eq].Trim()] = p[(eq + 1)..].Trim();
            }
            rest = rest[..semi];
        }

        string? user = null, password = null;
        var hostPort = rest;
        if (at >= 0)
        {
            var userinfo = rest[..at];
            hostPort = rest[(at + 1)..];
            var pc = userinfo.IndexOf(':');
            if (pc >= 0) { user = userinfo[..pc]; password = userinfo[(pc + 1)..]; }
            else user = userinfo;
            if (user.Length == 0) throw new SipException("URI has an empty user part");
        }

        string host;
        int? port = null;
        if (hostPort.StartsWith('[')) // IPv6 literal
        {
            var close = hostPort.IndexOf(']');
            if (close < 0) throw new SipException($"unterminated IPv6 host in '{text}'");
            host = hostPort[..(close + 1)];
            var tail = hostPort[(close + 1)..];
            if (tail.Length > 0)
            {
                if (!tail.StartsWith(':') || !int.TryParse(tail[1..], out var p))
                    throw new SipException($"bad port in '{text}'");
                port = p;
            }
        }
        else
        {
            var pc = hostPort.LastIndexOf(':');
            if (pc >= 0)
            {
                if (!int.TryParse(hostPort[(pc + 1)..], out var p))
                    throw new SipException($"bad port in '{text}'");
                port = p;
                host = hostPort[..pc];
            }
            else host = hostPort;
        }
        if (host.Length == 0) throw new SipException($"URI has no host: '{text}'");
        if (port is < 1 or > 65535) throw new SipException($"port out of range in '{text}'");

        return new SipUri
        {
            Scheme = scheme, User = user, Password = password, Host = host,
            Port = port, Parameters = parameters, Headers = headers,
        };
    }

    public SipUri WithPort(int? port) => new()
    {
        Scheme = Scheme, User = User, Password = Password, Host = Host, Port = port,
        Parameters = Parameters, Headers = Headers,
    };

    public override string ToString()
    {
        var sb = new StringBuilder();
        sb.Append(Scheme).Append(':');
        if (User is not null)
        {
            sb.Append(User);
            if (Password is not null) sb.Append(':').Append(Password);
            sb.Append('@');
        }
        sb.Append(Host);
        if (Port is not null) sb.Append(':').Append(Port.Value);
        foreach (var (k, v) in Parameters)
        {
            sb.Append(';').Append(k);
            if (v is not null) sb.Append('=').Append(v);
        }
        if (Headers.Count > 0)
        {
            sb.Append('?');
            sb.Append(string.Join("&", Headers.Select(h =>
                $"{Uri.EscapeDataString(h.Key)}={Uri.EscapeDataString(h.Value)}")));
        }
        return sb.ToString();
    }
}

/// <summary>A name-addr / addr-spec header value: display name, URI, header parameters (tag, q, expires…).</summary>
public sealed class NameAddr
{
    public string? DisplayName { get; init; }
    public required SipUri Uri { get; init; }
    public IReadOnlyDictionary<string, string?> Parameters { get; init; } =
        new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

    public string? Tag => Parameters.TryGetValue("tag", out var t) ? t : null;
    public double Q => Parameters.TryGetValue("q", out var q) && q is not null &&
        double.TryParse(q, NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : 1.0;

    public static NameAddr Parse(string text)
    {
        text = text.Trim();
        string? display = null;
        string uriText;
        string paramText = "";
        var lt = text.IndexOf('<');
        if (lt >= 0)
        {
            var gt = text.IndexOf('>', lt);
            if (gt < 0) throw new SipException($"unterminated '<' in address '{text}'");
            display = text[..lt].Trim();
            if (display.StartsWith('"') && display.EndsWith('"') && display.Length >= 2)
                display = display[1..^1].Replace("\\\"", "\"").Replace("\\\\", "\\");
            if (display.Length == 0) display = null;
            uriText = text[(lt + 1)..gt].Trim();
            paramText = text[(gt + 1)..].Trim();
        }
        else
        {
            // addr-spec form: header parameters follow the URI. A ';' here could be a
            // URI parameter or a header parameter; RFC 3261 grammar treats parameters
            // of a bare addr-spec as header parameters only for known names like tag.
            // We split on the first known header parameter to stay unambiguous.
            var split = FindHeaderParamSplit(text);
            uriText = (split >= 0 ? text[..split] : text).Trim();
            paramText = split >= 0 ? text[split..] : "";
        }

        var parameters = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in paramText.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = p.IndexOf('=');
            if (eq < 0) parameters[p] = null;
            else parameters[p[..eq].Trim()] = p[(eq + 1)..].Trim().Trim('"');
        }
        return new NameAddr { DisplayName = display, Uri = SipUri.Parse(uriText), Parameters = parameters };
    }

    private static readonly string[] HeaderParams = ["tag", "q", "expires", "purpose"];
    private static int FindHeaderParamSplit(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] != ';') continue;
            var name = text[(i + 1)..].Split('=', ';')[0].Trim();
            if (HeaderParams.Contains(name, StringComparer.OrdinalIgnoreCase)) return i;
        }
        return -1;
    }

    public NameAddr WithTag(string tag)
    {
        var p = new Dictionary<string, string?>(Parameters, StringComparer.OrdinalIgnoreCase) { ["tag"] = tag };
        return new NameAddr { DisplayName = DisplayName, Uri = Uri, Parameters = p };
    }

    public override string ToString()
    {
        var sb = new StringBuilder();
        if (DisplayName is not null) sb.Append('"').Append(DisplayName.Replace("\"", "\\\"")).Append("\" ");
        sb.Append('<').Append(Uri).Append('>');
        foreach (var (k, v) in Parameters)
        {
            sb.Append(';').Append(k);
            if (v is not null) sb.Append('=').Append(v);
        }
        return sb.ToString();
    }
}

/// <summary>One Via entry: transport, sent-by, branch and the RFC 3581 rport/received pair.</summary>
public sealed record ViaEntry(string Transport, string Host, int? Port,
    IReadOnlyDictionary<string, string?> Parameters)
{
    public string? Branch => Parameters.TryGetValue("branch", out var b) ? b : null;
    public string? Received => Parameters.TryGetValue("received", out var r) ? r : null;
    public int? Rport => Parameters.TryGetValue("rport", out var r) && r is not null &&
        int.TryParse(r, out var p) ? p : null;
    public bool HasMagicCookie => Branch?.StartsWith("z9hG4bK", StringComparison.Ordinal) == true;

    public static ViaEntry Parse(string text)
    {
        var parts = text.Trim().Split(';', StringSplitOptions.TrimEntries);
        var head = parts[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (head.Length != 2 || !head[0].StartsWith("SIP/2.0/", StringComparison.OrdinalIgnoreCase))
            throw new SipException($"malformed Via entry '{text}'");
        var transport = head[0]["SIP/2.0/".Length..].ToUpperInvariant();
        var sentBy = head[1];
        string host; int? port = null;
        if (sentBy.StartsWith('['))
        {
            var close = sentBy.IndexOf(']');
            host = sentBy[..(close + 1)];
            if (close + 1 < sentBy.Length && sentBy[close + 1] == ':')
                port = int.Parse(sentBy[(close + 2)..], CultureInfo.InvariantCulture);
        }
        else
        {
            var c = sentBy.LastIndexOf(':');
            if (c >= 0) { host = sentBy[..c]; port = int.Parse(sentBy[(c + 1)..], CultureInfo.InvariantCulture); }
            else host = sentBy;
        }
        var parameters = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in parts.Skip(1))
        {
            var eq = p.IndexOf('=');
            if (eq < 0) parameters[p] = null;
            else parameters[p[..eq].Trim()] = p[(eq + 1)..].Trim();
        }
        return new ViaEntry(transport, host, port, parameters);
    }

    public override string ToString()
    {
        var sb = new StringBuilder($"SIP/2.0/{Transport} {Host}");
        if (Port is not null) sb.Append(':').Append(Port.Value);
        foreach (var (k, v) in Parameters)
        {
            sb.Append(';').Append(k);
            if (v is not null) sb.Append('=').Append(v);
        }
        return sb.ToString();
    }
}

public sealed record SipHeader(string Name, string Value);

/// <summary>
/// A SIP request or response. Headers keep wire order and multiplicity (Via and
/// Record-Route are order-significant); compact forms are normalised on lookup,
/// never on storage, so a parsed message re-serialises faithfully.
/// </summary>
public sealed class SipMessage
{
    public bool IsRequest { get; private init; }
    public string Method { get; private init; } = "";
    public SipUri? RequestUri { get; private init; }
    public int StatusCode { get; private init; }
    public string Reason { get; private init; } = "";
    public List<SipHeader> Headers { get; } = [];
    public byte[] Body { get; set; } = [];

    public bool IsResponse => !IsRequest;
    public bool IsProvisional => IsResponse && StatusCode is >= 100 and < 200;
    public bool IsFinal => IsResponse && StatusCode >= 200;
    public bool IsSuccess => IsResponse && StatusCode is >= 200 and < 300;

    private static readonly Dictionary<string, string> Compact = new(StringComparer.OrdinalIgnoreCase)
    {
        ["a"] = "Accept-Contact", ["b"] = "Referred-By", ["c"] = "Content-Type",
        ["e"] = "Content-Encoding", ["f"] = "From", ["i"] = "Call-ID",
        ["k"] = "Supported", ["l"] = "Content-Length", ["m"] = "Contact",
        ["o"] = "Event", ["r"] = "Refer-To", ["s"] = "Subject", ["t"] = "To",
        ["u"] = "Allow-Events", ["v"] = "Via",
    };

    public static string CanonicalName(string name) =>
        Compact.TryGetValue(name.Trim(), out var full) ? full : name.Trim();

    public string? Get(string name)
    {
        name = CanonicalName(name);
        return Headers.FirstOrDefault(h =>
            CanonicalName(h.Name).Equals(name, StringComparison.OrdinalIgnoreCase))?.Value;
    }

    public IReadOnlyList<string> GetAll(string name)
    {
        name = CanonicalName(name);
        return Headers.Where(h =>
            CanonicalName(h.Name).Equals(name, StringComparison.OrdinalIgnoreCase))
            .Select(h => h.Value).ToList();
    }

    public void Add(string name, string value) => Headers.Add(new SipHeader(name, value));

    public void Set(string name, string value)
    {
        var canonical = CanonicalName(name);
        Headers.RemoveAll(h => CanonicalName(h.Name).Equals(canonical, StringComparison.OrdinalIgnoreCase));
        Headers.Add(new SipHeader(canonical, value));
    }

    public void Insert(int index, string name, string value) =>
        Headers.Insert(index, new SipHeader(name, value));

    public bool RemoveFirst(string name)
    {
        var canonical = CanonicalName(name);
        var i = Headers.FindIndex(h =>
            CanonicalName(h.Name).Equals(canonical, StringComparison.OrdinalIgnoreCase));
        if (i < 0) return false;
        Headers.RemoveAt(i);
        return true;
    }

    // ---- typed accessors -------------------------------------------------
    public string? CallId => Get("Call-ID");
    public NameAddr? From => Get("From") is { } v ? NameAddr.Parse(v) : null;
    public NameAddr? To => Get("To") is { } v ? NameAddr.Parse(v) : null;
    public IReadOnlyList<NameAddr> Contacts =>
        GetAll("Contact").SelectMany(SplitList).Select(NameAddr.Parse).ToList();
    public IReadOnlyList<ViaEntry> Vias =>
        GetAll("Via").SelectMany(SplitList).Select(ViaEntry.Parse).ToList();
    public ViaEntry? TopVia => Vias.FirstOrDefault();
    public string? ContentType => Get("Content-Type")?.Split(';')[0].Trim();
    public int? MaxForwards => int.TryParse(Get("Max-Forwards"), out var v) ? v : null;
    public int? Expires => int.TryParse(Get("Expires"), out var v) ? v : null;

    public (int Number, string Method) CSeq
    {
        get
        {
            var raw = Get("CSeq") ?? throw new SipException("message has no CSeq header");
            var parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2 || !int.TryParse(parts[0], out var n) || n < 0)
                throw new SipException($"malformed CSeq '{raw}'");
            return (n, parts[1].ToUpperInvariant());
        }
    }

    /// <summary>Split a comma list header, ignoring commas inside quotes and angle brackets.</summary>
    public static IEnumerable<string> SplitList(string value)
    {
        var depth = 0; var quoted = false; var start = 0;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (quoted) { if (c == '"' && value[i - 1] != '\\') quoted = false; continue; }
            switch (c)
            {
                case '"': quoted = true; break;
                case '<': depth++; break;
                case '>': depth--; break;
                case ',' when depth == 0:
                    yield return value[start..i].Trim();
                    start = i + 1;
                    break;
            }
        }
        var tail = value[start..].Trim();
        if (tail.Length > 0) yield return tail;
    }

    // ---- parsing ----------------------------------------------------------
    public static SipMessage Parse(byte[] data)
    {
        var sep = IndexOfHeaderEnd(data, out var sepLen);
        if (sep < 0) throw new SipException("no header/body separator found");
        var headText = Encoding.UTF8.GetString(data, 0, sep);
        var body = data[(sep + sepLen)..];
        var msg = ParseHead(headText);

        var lengths = msg.GetAll("Content-Length");
        if (lengths.Count > 0)
        {
            var declared = lengths.Select(l =>
                int.TryParse(l.Trim(), out var n) && n >= 0 ? n
                    : throw new SipException($"bad Content-Length '{l}'")).Distinct().ToList();
            if (declared.Count > 1)
                throw new SipException("conflicting Content-Length headers");
            if (body.Length < declared[0])
                throw new SipException(
                    $"truncated body: Content-Length {declared[0]}, got {body.Length} bytes");
            if (body.Length > declared[0])
                throw new SipException(
                    $"trailing bytes after body: Content-Length {declared[0]}, got {body.Length} bytes");
        }
        msg.Body = body;
        return msg;
    }

    public static SipMessage Parse(string text) => Parse(Encoding.UTF8.GetBytes(text));

    private static int IndexOfHeaderEnd(byte[] data, out int sepLen)
    {
        for (var i = 0; i + 3 < data.Length; i++)
            if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
            { sepLen = 4; return i; }
        for (var i = 0; i + 1 < data.Length; i++)
            if (data[i] == '\n' && data[i + 1] == '\n')
            { sepLen = 2; return i; }
        sepLen = 0;
        return -1;
    }

    private static SipMessage ParseHead(string headText)
    {
        var rawLines = headText.Replace("\r\n", "\n").Split('\n');
        // Unfold continuation lines (RFC 3261 §7.3.1): a line starting with SP/HTAB
        // continues the previous header.
        var lines = new List<(string Text, int Line)>();
        for (var i = 0; i < rawLines.Length; i++)
        {
            var raw = rawLines[i];
            if (raw.Length > 0 && (raw[0] == ' ' || raw[0] == '\t'))
            {
                if (lines.Count == 0) throw new SipException("continuation line with no header", i + 1);
                var last = lines[^1];
                lines[^1] = (last.Text + " " + raw.Trim(), last.Line);
            }
            else lines.Add((raw, i + 1));
        }
        if (lines.Count == 0 || lines[0].Text.Trim().Length == 0)
            throw new SipException("empty start line", 1);

        var start = lines[0].Text.Trim();
        SipMessage msg;
        if (start.StartsWith("SIP/2.0", StringComparison.OrdinalIgnoreCase))
        {
            var parts = start.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !int.TryParse(parts[1], out var code) || code is < 100 or > 699)
                throw new SipException($"malformed status line '{start}'", 1);
            msg = new SipMessage
            {
                IsRequest = false, StatusCode = code,
                Reason = parts.Length > 2 ? parts[2] : DefaultReason(code),
            };
        }
        else
        {
            var parts = start.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 3 || !parts[2].Equals("SIP/2.0", StringComparison.OrdinalIgnoreCase))
                throw new SipException($"malformed request line '{start}'", 1);
            if (!parts[0].All(c => char.IsAsciiLetterUpper(c) || c == '-'))
                throw new SipException($"method must be uppercase token: '{parts[0]}'", 1);
            msg = new SipMessage
            {
                IsRequest = true, Method = parts[0].ToUpperInvariant(),
                RequestUri = SipUri.Parse(parts[1]),
            };
        }

        foreach (var (text, lineNo) in lines.Skip(1))
        {
            if (text.Trim().Length == 0) continue;
            var colon = text.IndexOf(':');
            if (colon <= 0) throw new SipException($"header without colon: '{text}'", lineNo);
            var name = text[..colon].Trim();
            if (name.Any(char.IsWhiteSpace))
                throw new SipException($"whitespace in header name '{name}'", lineNo);
            msg.Headers.Add(new SipHeader(name, text[(colon + 1)..].Trim()));
        }
        return msg;
    }

    /// <summary>Structural checks a receiver should run before acting (RFC 3261 §8.2.2 / §12).</summary>
    public IReadOnlyList<string> Validate()
    {
        var problems = new List<string>();
        foreach (var required in new[] { "Via", "From", "To", "Call-ID", "CSeq" })
            if (Get(required) is null) problems.Add($"missing {required} header");
        if (IsRequest && MaxForwards is null) problems.Add("missing Max-Forwards header");
        try { _ = CSeq; } catch (SipException e) { problems.Add(e.Message); }
        try
        {
            foreach (var via in Vias)
                if (!via.HasMagicCookie)
                    problems.Add($"Via branch '{via.Branch}' lacks the z9hG4bK magic cookie");
        }
        catch (SipException e) { problems.Add(e.Message); }
        if (IsRequest && Get("CSeq") is not null && CSeq.Method != Method)
            problems.Add($"CSeq method {CSeq.Method} does not match request method {Method}");
        return problems;
    }

    // ---- building ---------------------------------------------------------
    public static string DefaultReason(int code) => code switch
    {
        100 => "Trying", 180 => "Ringing", 181 => "Call Is Being Forwarded",
        182 => "Queued", 183 => "Session Progress", 200 => "OK",
        202 => "Accepted", 300 => "Multiple Choices", 301 => "Moved Permanently",
        302 => "Moved Temporarily", 305 => "Use Proxy", 380 => "Alternative Service",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden",
        404 => "Not Found", 405 => "Method Not Allowed", 407 => "Proxy Authentication Required",
        408 => "Request Timeout", 410 => "Gone", 413 => "Request Entity Too Large",
        414 => "Request-URI Too Long", 415 => "Unsupported Media Type",
        416 => "Unsupported URI Scheme", 420 => "Bad Extension",
        421 => "Extension Required", 423 => "Interval Too Brief",
        480 => "Temporarily Unavailable", 481 => "Call/Transaction Does Not Exist",
        482 => "Loop Detected", 483 => "Too Many Hops", 484 => "Address Incomplete",
        485 => "Ambiguous", 486 => "Busy Here", 487 => "Request Terminated",
        488 => "Not Acceptable Here", 491 => "Request Pending",
        493 => "Undecipherable", 500 => "Server Internal Error",
        501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable",
        504 => "Server Time-out", 505 => "Version Not Supported",
        513 => "Message Too Large", 580 => "Precondition Failure",
        600 => "Busy Everywhere", 603 => "Decline", 604 => "Does Not Exist Anywhere",
        606 => "Not Acceptable", _ => "",
    };

    public static SipMessage Request(string method, SipUri uri) => new()
    {
        IsRequest = true, Method = method.ToUpperInvariant(), RequestUri = uri,
    };

    /// <summary>
    /// Build a response copying the dialog/transaction headers verbatim (RFC 3261 §8.2.6.2).
    /// The caller adds a To tag for dialog-creating responses.
    /// </summary>
    public static SipMessage ResponseTo(SipMessage request, int code, string? reason = null)
    {
        if (!request.IsRequest) throw new SipException("cannot respond to a response");
        var resp = new SipMessage
        {
            IsRequest = false, StatusCode = code, Reason = reason ?? DefaultReason(code),
        };
        foreach (var h in request.Headers)
        {
            var name = CanonicalName(h.Name);
            if (name is "Via" or "From" or "To" or "Call-ID" or "CSeq" or "Record-Route")
                resp.Headers.Add(new SipHeader(name, h.Value));
        }
        return resp;
    }

    public SipMessage Clone()
    {
        var copy = new SipMessage
        {
            IsRequest = IsRequest, Method = Method, RequestUri = RequestUri,
            StatusCode = StatusCode, Reason = Reason, Body = (byte[])Body.Clone(),
        };
        copy.Headers.AddRange(Headers);
        return copy;
    }

    public byte[] Serialize()
    {
        var sb = new StringBuilder();
        sb.Append(IsRequest
            ? $"{Method} {RequestUri} SIP/2.0\r\n"
            : $"SIP/2.0 {StatusCode} {Reason}\r\n");
        var wroteLength = false;
        foreach (var h in Headers)
        {
            if (CanonicalName(h.Name) == "Content-Length")
            {
                if (wroteLength) continue;
                sb.Append("Content-Length: ").Append(Body.Length).Append("\r\n");
                wroteLength = true;
            }
            else sb.Append(h.Name).Append(": ").Append(h.Value).Append("\r\n");
        }
        if (!wroteLength) sb.Append("Content-Length: ").Append(Body.Length).Append("\r\n");
        sb.Append("\r\n");
        var head = Encoding.UTF8.GetBytes(sb.ToString());
        var result = new byte[head.Length + Body.Length];
        head.CopyTo(result, 0);
        Body.CopyTo(result, head.Length);
        return result;
    }

    public override string ToString() => Encoding.UTF8.GetString(Serialize());
}
