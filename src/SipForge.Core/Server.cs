using System.Security.Cryptography;
using System.Text;

namespace SipForge.Core;

/// <summary>A message the server core wants sent, and where: "sender" or a contact URI.</summary>
public sealed record Outbound(SipMessage Message, string Destination);

/// <summary>
/// A stateful proxy + registrar core (RFC 3261 §16), transport-free: feed it parsed
/// requests, it returns the messages to send. Endpoints (user agents) plug in as
/// handlers keyed by AOR, which is how the demo and tests run a full call in memory;
/// the CLI's UDP serve mode uses the same core with real datagrams.
///
/// Forking is sequential: contacts are tried best-q first, a final failure moves to
/// the next contact, and the first success wins. Provisional responses are relayed
/// as they arrive. Record-Route is added so in-dialog requests (ACK/BYE) come back
/// through the proxy.
/// </summary>
public sealed class SipServerCore
{
    public const string SupportedMethods = "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, MESSAGE, REFER, NOTIFY, SUBSCRIBE";

    private readonly Dictionary<string, Func<SipMessage, IEnumerable<SipMessage>>> _endpoints =
        new(StringComparer.OrdinalIgnoreCase);
    private int _branchCounter;

    public Registrar Registrar { get; }
    public string Realm { get; init; } = "sipforge.local";
    public string Host { get; init; } = "sipforge.local";
    public string NonceSecret { get; init; } = "change-me-in-production";
    public TimeSpan NonceLifetime { get; init; } = TimeSpan.FromMinutes(5);
    /// <summary>username → HA1. When non-empty, REGISTER requires digest auth.</summary>
    public Dictionary<string, string> Users { get; } = new(StringComparer.Ordinal);

    public SipServerCore(Registrar? registrar = null) => Registrar = registrar ?? new Registrar();

    public void RegisterEndpoint(string aor, Func<SipMessage, IEnumerable<SipMessage>> handler) =>
        _endpoints[aor] = handler;

    private string NewBranch() =>
        "z9hG4bK" + Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes($"{Host}:{++_branchCounter}")))[..16]
            .ToLowerInvariant();

    public IReadOnlyList<Outbound> Handle(SipMessage request)
    {
        if (!request.IsRequest) return [];
        var problems = request.Validate();
        if (problems.Count > 0)
        {
            var bad = SipMessage.ResponseTo(request, 400);
            bad.Add("Warning", $"399 {Host} \"{problems[0]}\"");
            return [new Outbound(bad, "sender")];
        }
        if (request.MaxForwards is 0)
            return [new Outbound(SipMessage.ResponseTo(request, 483), "sender")];
        // Loop detection: our own branch already in the Via stack (§16.3 step 4).
        if (request.Vias.Any(v => v.Host.Equals(Host, StringComparison.OrdinalIgnoreCase) &&
                                  v.Branch?.StartsWith("z9hG4bK") == true &&
                                  _ownBranches.Contains(v.Branch)))
            return [new Outbound(SipMessage.ResponseTo(request, 482), "sender")];

        return request.Method switch
        {
            "REGISTER" => HandleRegister(request),
            "OPTIONS" => [new Outbound(OptionsResponse(request), "sender")],
            "INVITE" or "MESSAGE" or "REFER" or "SUBSCRIBE" => Proxy(request),
            "ACK" => ProxyInDialog(request, expectResponse: false),
            "BYE" or "NOTIFY" => ProxyInDialog(request, expectResponse: true),
            "CANCEL" => [new Outbound(SipMessage.ResponseTo(request, 481), "sender")],
            _ => [MethodNotAllowed(request)],
        };
    }

    private readonly HashSet<string> _ownBranches = [];

    private Outbound MethodNotAllowed(SipMessage request)
    {
        var resp = SipMessage.ResponseTo(request, 405);
        resp.Add("Allow", SupportedMethods);
        return new Outbound(resp, "sender");
    }

    private SipMessage OptionsResponse(SipMessage request)
    {
        var resp = SipMessage.ResponseTo(request, 200);
        resp.Add("Allow", SupportedMethods);
        resp.Add("Accept", "application/sdp");
        resp.Add("Supported", "path");
        resp.Add("Contact", $"<sip:{Host}>");
        return resp;
    }

    private IReadOnlyList<Outbound> HandleRegister(SipMessage request)
    {
        if (Users.Count > 0)
        {
            var auth = request.Get("Authorization");
            if (auth is null) return [new Outbound(Challenge(request, stale: false), "sender")];
            DigestAuth.Credentials creds;
            try { creds = DigestAuth.ParseCredentials(auth); }
            catch (SipException) { return [new Outbound(SipMessage.ResponseTo(request, 400), "sender")]; }
            if (!Users.TryGetValue(creds.Username, out var ha1))
                return [new Outbound(SipMessage.ResponseTo(request, 403), "sender")];
            // The authenticated user may only register their own AOR.
            if (request.To is { } to && to.Uri.User is { } aorUser &&
                !aorUser.Equals(creds.Username, StringComparison.Ordinal))
                return [new Outbound(SipMessage.ResponseTo(request, 403), "sender")];
            var verdict = DigestAuth.Verify(creds, "REGISTER", ha1, Realm, NonceSecret,
                Registrar.Now, NonceLifetime);
            switch (verdict)
            {
                case DigestAuth.Verdict.Ok: break;
                case DigestAuth.Verdict.StaleNonce:
                    return [new Outbound(Challenge(request, stale: true), "sender")];
                default:
                    return [new Outbound(SipMessage.ResponseTo(request, 403), "sender")];
            }
        }
        return [new Outbound(Registrar.HandleRegister(request), "sender")];
    }

    private SipMessage Challenge(SipMessage request, bool stale)
    {
        var resp = SipMessage.ResponseTo(request, 401);
        var challenge = new DigestAuth.Challenge(Realm,
            DigestAuth.IssueNonce(NonceSecret, Registrar.Now), "auth", stale);
        resp.Add("WWW-Authenticate", challenge.ToHeaderValue());
        return resp;
    }

    /// <summary>Forward a dialog-creating request to the callee's registered contacts.</summary>
    private IReadOnlyList<Outbound> Proxy(SipMessage request)
    {
        var target = request.RequestUri!;
        var bindings = Registrar.Lookup(target);
        var handler = _endpoints.GetValueOrDefault(target.Aor);
        if (bindings.Count == 0 && handler is null)
            return [new Outbound(SipMessage.ResponseTo(request, 404), "sender")];

        var output = new List<Outbound>();
        if (request.Method == "INVITE")
            output.Add(new Outbound(SipMessage.ResponseTo(request, 100), "sender"));

        // With no live binding but a plugged-in endpoint (tests/demo), ring it directly.
        var contacts = bindings.Count > 0
            ? bindings.Select(b => b.Contact).ToList()
            : [target];

        SipMessage? lastFailure = null;
        foreach (var contact in contacts)
        {
            var forwarded = Forward(request, contact);
            output.Add(new Outbound(forwarded, contact.ToString()));
            if (handler is null) return output; // real transport: responses come back via HandleResponse

            var answered = false;
            foreach (var response in handler(forwarded.Clone()))
            {
                var relayed = RelayResponse(response);
                if (relayed.IsProvisional)
                {
                    output.Add(new Outbound(relayed, "sender"));
                }
                else if (relayed.IsSuccess)
                {
                    output.Add(new Outbound(relayed, "sender"));
                    answered = true;
                    break;
                }
                else
                {
                    lastFailure = relayed; // try the next contact before reporting failure
                }
            }
            if (answered) return output;
        }
        output.Add(new Outbound(lastFailure ?? SipMessage.ResponseTo(request, 480), "sender"));
        return output;
    }

    /// <summary>ACK/BYE/NOTIFY: route by Request-URI to the endpoint that owns the dialog leg.</summary>
    private IReadOnlyList<Outbound> ProxyInDialog(SipMessage request, bool expectResponse)
    {
        var target = request.RequestUri!;
        // In-dialog requests address the remote Contact, not the AOR, so resolve
        // the endpoint through the registrar's bindings as well as by AOR.
        var handler = _endpoints.GetValueOrDefault(target.Aor);
        if (handler is null)
        {
            foreach (var aor in Registrar.RegisteredAors)
            {
                if (Registrar.Lookup(aor).Any(b => SameEndpoint(b.Contact, target)) &&
                    _endpoints.TryGetValue(aor, out var found))
                { handler = found; break; }
            }
        }
        var forwarded = Forward(request, target);
        var output = new List<Outbound> { new(forwarded, target.ToString()) };
        if (handler is null)
        {
            if (expectResponse) output.Add(new Outbound(SipMessage.ResponseTo(request, 200), "sender"));
            return output;
        }
        foreach (var response in handler(forwarded.Clone()))
            output.Add(new Outbound(RelayResponse(response), "sender"));
        return output;
    }

    private static bool SameEndpoint(SipUri a, SipUri b) =>
        string.Equals(a.User, b.User, StringComparison.Ordinal) &&
        a.Host.Equals(b.Host, StringComparison.OrdinalIgnoreCase) &&
        a.EffectivePort == b.EffectivePort;

    private SipMessage Forward(SipMessage request, SipUri contact)
    {
        var forwarded = request.Clone();
        // Rebuild with the contact as Request-URI: clone keeps headers/body.
        var rebuilt = SipMessage.Request(request.Method, contact);
        rebuilt.Headers.AddRange(forwarded.Headers);
        rebuilt.Body = forwarded.Body;
        var branch = NewBranch();
        _ownBranches.Add(branch);
        rebuilt.Insert(0, "Via", $"SIP/2.0/UDP {Host};branch={branch};rport");
        if (request.Method == "INVITE")
            rebuilt.Insert(1, "Record-Route", $"<sip:{Host};lr>");
        rebuilt.Set("Max-Forwards", ((request.MaxForwards ?? 70) - 1).ToString());
        return rebuilt;
    }

    /// <summary>Strip our top Via before relaying a response upstream (§16.7).</summary>
    public SipMessage RelayResponse(SipMessage response)
    {
        var relayed = response.Clone();
        var top = relayed.TopVia;
        if (top is not null && top.Host.Equals(Host, StringComparison.OrdinalIgnoreCase))
            relayed.RemoveFirst("Via");
        return relayed;
    }

    /// <summary>Entry point for responses arriving from the wire in serve mode.</summary>
    public IReadOnlyList<Outbound> HandleResponse(SipMessage response) =>
        [new Outbound(RelayResponse(response), "sender")];
}
