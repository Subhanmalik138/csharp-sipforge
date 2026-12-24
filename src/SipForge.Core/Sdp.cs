using System.Text;

namespace SipForge.Core;

/// <summary>One m= media section with its a= attributes (RFC 4566 §5.14).</summary>
public sealed class SdpMedia
{
    public required string Type { get; init; }          // audio, video, application…
    public required int Port { get; init; }
    public int PortCount { get; init; } = 1;
    public required string Protocol { get; init; }      // RTP/AVP, UDP/TLS/RTP/SAVPF…
    public required IReadOnlyList<string> Formats { get; init; }
    public string? ConnectionAddress { get; set; }
    public List<(string Name, string? Value)> Attributes { get; } = [];

    public string? Attribute(string name) =>
        Attributes.FirstOrDefault(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;
    public bool HasAttribute(string name) =>
        Attributes.Any(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    public string Direction =>
        new[] { "sendrecv", "sendonly", "recvonly", "inactive" }
            .FirstOrDefault(HasAttribute) ?? "sendrecv";

    /// <summary>Codec name for a payload type: static table first, then a=rtpmap.</summary>
    public string? CodecName(string format)
    {
        foreach (var (name, value) in Attributes)
        {
            if (!name.Equals("rtpmap", StringComparison.OrdinalIgnoreCase) || value is null) continue;
            var sp = value.IndexOf(' ');
            if (sp > 0 && value[..sp] == format) return value[(sp + 1)..].Split('/')[0];
        }
        return format switch
        {
            "0" => "PCMU", "3" => "GSM", "4" => "G723", "8" => "PCMA",
            "9" => "G722", "18" => "G729", _ => null,
        };
    }

    public IReadOnlyList<string> CodecNames =>
        Formats.Select(f => CodecName(f) ?? f).ToList();
}

/// <summary>
/// An SDP session description (RFC 4566) with offer/answer negotiation
/// (RFC 3264): the answer keeps the offer's m-line order and count, picks the
/// intersection of codecs in the answerer's preference order, and mirrors
/// direction attributes. Rejecting a stream is port 0, never dropping the line.
/// </summary>
public sealed class SdpSession
{
    public string OriginUser { get; init; } = "-";
    public long SessionId { get; init; }
    public long SessionVersion { get; init; }
    public string SessionName { get; init; } = "-";
    public string? ConnectionAddress { get; init; }
    public List<SdpMedia> Media { get; } = [];
    public List<(string Name, string? Value)> Attributes { get; } = [];

    public static SdpSession Parse(string text)
    {
        string? originUser = null, name = null, connection = null;
        long sessionId = 0, version = 0;
        var session = new SdpSession();
        SdpMedia? current = null;
        var seen = new HashSet<char>();
        var lines = text.Replace("\r\n", "\n").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].TrimEnd();
            if (line.Length < 2 || line[1] != '=')
                throw new SipException($"malformed SDP line '{line}'", i + 1);
            var kind = line[0];
            var value = line[2..];
            switch (kind)
            {
                case 'v':
                    if (value.Trim() != "0") throw new SipException($"unsupported SDP version '{value}'", i + 1);
                    seen.Add('v'); break;
                case 'o':
                {
                    var p = value.Split(' ');
                    if (p.Length != 6) throw new SipException($"malformed o= line '{value}'", i + 1);
                    originUser = p[0];
                    if (!long.TryParse(p[1], out sessionId) || !long.TryParse(p[2], out version))
                        throw new SipException($"o= session id/version must be numeric: '{value}'", i + 1);
                    seen.Add('o'); break;
                }
                case 's': name = value; seen.Add('s'); break;
                case 'c':
                {
                    var p = value.Split(' ');
                    if (p.Length != 3) throw new SipException($"malformed c= line '{value}'", i + 1);
                    if (current is null) connection = p[2]; else current.ConnectionAddress = p[2];
                    break;
                }
                case 't':
                {
                    var p = value.Split(' ');
                    if (p.Length != 2 || !long.TryParse(p[0], out _) || !long.TryParse(p[1], out _))
                        throw new SipException($"malformed t= line '{value}'", i + 1);
                    seen.Add('t'); break;
                }
                case 'm':
                {
                    var p = value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (p.Length < 4) throw new SipException($"malformed m= line '{value}'", i + 1);
                    var portParts = p[1].Split('/');
                    if (!int.TryParse(portParts[0], out var port) || port is < 0 or > 65535)
                        throw new SipException($"bad media port in '{value}'", i + 1);
                    current = new SdpMedia
                    {
                        Type = p[0], Port = port,
                        PortCount = portParts.Length > 1 && int.TryParse(portParts[1], out var pc) ? pc : 1,
                        Protocol = p[2], Formats = p[3..],
                    };
                    session.Media.Add(current);
                    break;
                }
                case 'a':
                {
                    var colon = value.IndexOf(':');
                    var attr = colon >= 0
                        ? (value[..colon], (string?)value[(colon + 1)..])
                        : (value, (string?)null);
                    if (current is null) session.Attributes.Add(attr);
                    else current.Attributes.Add(attr);
                    break;
                }
                case 'b' or 'i' or 'u' or 'e' or 'p' or 'r' or 'z' or 'k':
                    break; // recognised, not modelled
                default:
                    throw new SipException($"unknown SDP line type '{kind}'", i + 1);
            }
        }
        foreach (var required in new[] { 'v', 'o', 's', 't' })
            if (!seen.Contains(required))
                throw new SipException($"SDP is missing the required {required}= line");
        if (session.Media.Count == 0) throw new SipException("SDP has no m= media lines");

        return new SdpSession
        {
            OriginUser = originUser ?? "-", SessionId = sessionId, SessionVersion = version,
            SessionName = name ?? "-", ConnectionAddress = connection,
        }.WithMediaFrom(session);
    }

    private SdpSession WithMediaFrom(SdpSession other)
    {
        Media.AddRange(other.Media);
        Attributes.AddRange(other.Attributes);
        return this;
    }

    public string Render()
    {
        var sb = new StringBuilder();
        sb.Append("v=0\r\n");
        sb.Append($"o={OriginUser} {SessionId} {SessionVersion} IN IP4 {ConnectionAddress ?? "127.0.0.1"}\r\n");
        sb.Append($"s={SessionName}\r\n");
        if (ConnectionAddress is not null) sb.Append($"c=IN IP4 {ConnectionAddress}\r\n");
        sb.Append("t=0 0\r\n");
        foreach (var (n, v) in Attributes)
            sb.Append(v is null ? $"a={n}\r\n" : $"a={n}:{v}\r\n");
        foreach (var m in Media)
        {
            sb.Append($"m={m.Type} {m.Port}");
            if (m.PortCount > 1) sb.Append('/').Append(m.PortCount);
            sb.Append($" {m.Protocol} {string.Join(' ', m.Formats)}\r\n");
            if (m.ConnectionAddress is not null) sb.Append($"c=IN IP4 {m.ConnectionAddress}\r\n");
            foreach (var (n, v) in m.Attributes)
                sb.Append(v is null ? $"a={n}\r\n" : $"a={n}:{v}\r\n");
        }
        return sb.ToString();
    }

    /// <summary>Build a one-stream audio offer. Dynamic payload types start at 96.</summary>
    public static SdpSession AudioOffer(string address, int rtpPort,
        IReadOnlyList<string> codecs, long sessionId = 1)
    {
        var formats = new List<string>();
        var media = new SdpMedia
        {
            Type = "audio", Port = rtpPort, Protocol = "RTP/AVP", Formats = formats,
        };
        var nextDynamic = 96;
        foreach (var codec in codecs)
        {
            var pt = codec.ToUpperInvariant() switch
            {
                "PCMU" => "0", "PCMA" => "8", "G722" => "9", "G729" => "18",
                _ => (nextDynamic++).ToString(),
            };
            formats.Add(pt);
            var clock = codec.ToUpperInvariant() switch
            {
                "OPUS" => "48000/2", "G722" => "8000", _ => "8000",
            };
            if (int.Parse(pt) >= 96 || codec.Equals("opus", StringComparison.OrdinalIgnoreCase))
                media.Attributes.Add(("rtpmap", $"{pt} {codec}/{clock}"));
            if (codec.Equals("telephone-event", StringComparison.OrdinalIgnoreCase))
                media.Attributes.Add(("fmtp", $"{pt} 0-16"));
        }
        media.Attributes.Add(("ptime", "20"));
        media.Attributes.Add(("sendrecv", null));
        var session = new SdpSession
        {
            SessionId = sessionId, SessionVersion = sessionId, ConnectionAddress = address,
        };
        session.Media.Add(media);
        return session;
    }

    /// <summary>
    /// Answer an offer (RFC 3264 §6): same m-line count/order, codec intersection in
    /// this endpoint's preference order, direction mirrored, unsupported streams
    /// rejected with port 0. Returns null when nothing at all is acceptable (488).
    /// </summary>
    public static SdpSession? Answer(SdpSession offer, string address,
        Func<SdpMedia, int> portFor, IReadOnlyList<string> supportedCodecs)
    {
        var answer = new SdpSession
        {
            SessionId = offer.SessionId, SessionVersion = offer.SessionVersion + 1,
            ConnectionAddress = address,
        };
        var anyAccepted = false;
        foreach (var offered in offer.Media)
        {
            var chosen = new List<(string Format, string Codec)>();
            foreach (var want in supportedCodecs)
            {
                foreach (var format in offered.Formats)
                {
                    var name = offered.CodecName(format);
                    if (name is not null && name.Equals(want, StringComparison.OrdinalIgnoreCase) &&
                        chosen.All(c => c.Format != format))
                        chosen.Add((format, name));
                }
            }
            if (offered.Port == 0 || chosen.Count == 0)
            {
                answer.Media.Add(new SdpMedia
                {
                    Type = offered.Type, Port = 0, Protocol = offered.Protocol,
                    Formats = offered.Formats,
                });
                continue;
            }
            anyAccepted = true;
            var media = new SdpMedia
            {
                Type = offered.Type, Port = portFor(offered), Protocol = offered.Protocol,
                Formats = chosen.Select(c => c.Format).ToList(),
            };
            foreach (var (format, codec) in chosen)
            {
                // Carry over rtpmap/fmtp for dynamic payload types verbatim.
                foreach (var (n, v) in offered.Attributes)
                    if (v is not null && (n is "rtpmap" or "fmtp") &&
                        v.Split(' ')[0] == format)
                        media.Attributes.Add((n, v));
                _ = codec;
            }
            var direction = offered.Direction switch
            {
                "sendonly" => "recvonly",
                "recvonly" => "sendonly",
                "inactive" => "inactive",
                _ => "sendrecv",
            };
            media.Attributes.Add((direction, null));
            answer.Media.Add(media);
        }
        return anyAccepted ? answer : null;
    }
}
