namespace SipForge.Core;

/// <summary>One contact binding for an address-of-record (RFC 3261 §10.3).</summary>
public sealed record Binding(
    string Aor, SipUri Contact, DateTimeOffset ExpiresAt, double Q,
    string CallId, int CSeq, string? UserAgent, string? InstanceId)
{
    public int SecondsLeft(DateTimeOffset now) =>
        Math.Max(0, (int)(ExpiresAt - now).TotalSeconds);
    public string ToHeaderValue(DateTimeOffset now) =>
        $"<{Contact}>;expires={SecondsLeft(now)}" +
        (Q != 1.0 ? $";q={Q:0.0}" : "") +
        (InstanceId is null ? "" : $";+sip.instance=\"{InstanceId}\"");
}

/// <summary>
/// The location service behind REGISTER. Bindings are keyed by AOR + contact URI;
/// a REGISTER refreshes, shortens or removes them, <c>Contact: *</c> with
/// <c>Expires: 0</c> removes all, and out-of-order CSeq for the same Call-ID is
/// rejected so a delayed retransmit cannot resurrect a dead binding.
/// Time is injected so expiry is testable without sleeping.
/// </summary>
public sealed class Registrar
{
    private readonly Func<DateTimeOffset> _clock;
    private readonly Dictionary<string, List<Binding>> _byAor = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _lastCSeqByCall = new();

    public int DefaultExpires { get; init; } = 3600;
    public int MaxExpires { get; init; } = 86400;
    public int MinExpires { get; init; } = 60;

    public Registrar(Func<DateTimeOffset>? clock = null) =>
        _clock = clock ?? (() => DateTimeOffset.UtcNow);

    public DateTimeOffset Now => _clock();

    /// <summary>Process a REGISTER; returns the response to send back.</summary>
    public SipMessage HandleRegister(SipMessage request)
    {
        if (request.Method != "REGISTER")
            throw new SipException($"registrar cannot handle {request.Method}");
        var to = request.To ?? throw new SipException("REGISTER without To header");
        var aor = to.Uri.Aor;
        var callId = request.CallId ?? "";
        var cseq = request.CSeq.Number;

        if (_lastCSeqByCall.TryGetValue(callId, out var last) && cseq <= last)
            return SipMessage.ResponseTo(request, 500, "CSeq Out Of Order");

        var contactHeaders = request.GetAll("Contact");
        if (contactHeaders.Count == 0)
        {
            // A REGISTER with no Contact is a query: return current bindings.
            var query = SipMessage.ResponseTo(request, 200);
            foreach (var b in Lookup(aor)) query.Add("Contact", b.ToHeaderValue(Now));
            return query;
        }

        var star = contactHeaders.Any(c => c.Trim() == "*");
        if (star)
        {
            if (request.Expires != 0)
                return SipMessage.ResponseTo(request, 400, "Contact * Requires Expires 0");
            _byAor.Remove(aor);
            _lastCSeqByCall[callId] = cseq;
            return SipMessage.ResponseTo(request, 200);
        }

        // Validate all expiries before mutating anything (423 must be atomic).
        var parsed = new List<(NameAddr Addr, int Expires)>();
        foreach (var contact in request.Contacts)
        {
            var expires = contact.Parameters.TryGetValue("expires", out var e) && e is not null &&
                          int.TryParse(e, out var ev)
                ? ev
                : request.Expires ?? DefaultExpires;
            if (expires > 0 && expires < MinExpires)
            {
                var tooBrief = SipMessage.ResponseTo(request, 423);
                tooBrief.Add("Min-Expires", MinExpires.ToString());
                return tooBrief;
            }
            parsed.Add((contact, Math.Min(expires, MaxExpires)));
        }

        var bindings = _byAor.GetValueOrDefault(aor) ?? [];
        foreach (var (addr, expires) in parsed)
        {
            bindings.RemoveAll(b => SameContact(b.Contact, addr.Uri));
            if (expires == 0) continue; // explicit de-registration of this contact
            bindings.Add(new Binding(
                aor, addr.Uri, Now.AddSeconds(expires), addr.Q, callId, cseq,
                request.Get("User-Agent"),
                addr.Parameters.TryGetValue("+sip.instance", out var inst) ? inst : null));
        }
        if (bindings.Count == 0) _byAor.Remove(aor); else _byAor[aor] = bindings;
        _lastCSeqByCall[callId] = cseq;

        var ok = SipMessage.ResponseTo(request, 200);
        foreach (var b in Lookup(aor)) ok.Add("Contact", b.ToHeaderValue(Now));
        ok.Add("Date", Now.UtcDateTime.ToString("R"));
        return ok;
    }

    private static bool SameContact(SipUri a, SipUri b) =>
        a.Scheme.Equals(b.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.User, b.User, StringComparison.Ordinal) &&
        a.Host.Equals(b.Host, StringComparison.OrdinalIgnoreCase) &&
        a.EffectivePort == b.EffectivePort;

    /// <summary>Live bindings for an AOR, best q-value first; expired ones are purged.</summary>
    public IReadOnlyList<Binding> Lookup(string aor)
    {
        if (!_byAor.TryGetValue(aor, out var bindings)) return [];
        bindings.RemoveAll(b => b.ExpiresAt <= Now);
        if (bindings.Count == 0) { _byAor.Remove(aor); return []; }
        return bindings.OrderByDescending(b => b.Q).ThenBy(b => b.ExpiresAt).ToList();
    }

    public IReadOnlyList<Binding> Lookup(SipUri uri) => Lookup(uri.Aor);

    public IReadOnlyCollection<string> RegisteredAors
    {
        get
        {
            foreach (var aor in _byAor.Keys.ToList()) Lookup(aor);
            return _byAor.Keys.ToList();
        }
    }

    public int PurgeExpired()
    {
        var before = _byAor.Values.Sum(v => v.Count);
        foreach (var aor in _byAor.Keys.ToList()) Lookup(aor);
        return before - _byAor.Values.Sum(v => v.Count);
    }
}
