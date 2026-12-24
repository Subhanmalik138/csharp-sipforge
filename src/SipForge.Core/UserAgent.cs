using System.Security.Cryptography;
using System.Text;

namespace SipForge.Core;

/// <summary>Deterministic id generation (seeded) so demos and tests are reproducible.</summary>
public sealed class IdGenerator(string seed)
{
    private int _counter;
    public string Next(string prefix = "") =>
        prefix + Convert.ToHexString(SHA256.HashData(
            Encoding.UTF8.GetBytes($"{seed}:{++_counter}")))[..12].ToLowerInvariant();
    public string Branch() => "z9hG4bK" + Next();
}

/// <summary>
/// Client transaction state machine (RFC 3261 §17.1) with the UDP retransmission
/// schedule: T1 doubling to T2 for INVITE, and Timer B/F (64×T1) as the overall
/// timeout. Time is passed in, never read, so the schedule is unit-testable.
/// </summary>
public sealed class ClientTransaction(string method, string branch, TimeSpan? t1 = null)
{
    public string Method { get; } = method.ToUpperInvariant();
    public string Branch { get; } = branch;
    public bool IsInvite => Method == "INVITE";
    public TimeSpan T1 { get; } = t1 ?? TimeSpan.FromMilliseconds(500);
    public TimeSpan T2 { get; } = TimeSpan.FromSeconds(4);
    public string State { get; private set; } = "Trying";
    public int Retransmissions { get; private set; }

    private DateTimeOffset _startedAt;
    private DateTimeOffset _nextRetransmit;
    private TimeSpan _interval;

    public void Start(DateTimeOffset now)
    {
        _startedAt = now;
        _interval = T1;
        _nextRetransmit = now + _interval;
        State = IsInvite ? "Calling" : "Trying";
    }

    /// <summary>True when the request should be retransmitted now.</summary>
    public bool Tick(DateTimeOffset now)
    {
        if (State is "Completed" or "Terminated") return false;
        if (now - _startedAt >= T1 * 64) { State = "Terminated"; return false; }
        if (now < _nextRetransmit) return false;
        // Once a provisional arrives, INVITE retransmissions stop (§17.1.1.2);
        // non-INVITE keeps going until a final response.
        if (IsInvite && State == "Proceeding") return false;
        Retransmissions++;
        _interval = TimeSpan.FromMilliseconds(
            Math.Min(_interval.TotalMilliseconds * 2, T2.TotalMilliseconds));
        _nextRetransmit = now + _interval;
        return true;
    }

    public bool TimedOut(DateTimeOffset now) =>
        State != "Completed" && now - _startedAt >= T1 * 64;

    public void OnResponse(SipMessage response)
    {
        if (response.IsProvisional) State = "Proceeding";
        else if (response.IsFinal) State = "Completed";
    }

    /// <summary>
    /// ACK for a final INVITE response: non-2xx ACKs reuse the INVITE branch (same
    /// transaction); 2xx ACKs get a fresh branch (new transaction, §17.1.1.3).
    /// </summary>
    public string AckBranch(SipMessage finalResponse, IdGenerator ids) =>
        finalResponse.IsSuccess ? ids.Branch() : Branch;
}

/// <summary>Server transaction: absorbs retransmitted requests, replays the last response.</summary>
public sealed class ServerTransaction(SipMessage request)
{
    public string Method { get; } = request.Method;
    public string Branch { get; } = request.TopVia?.Branch ?? "";
    public string State { get; private set; } = "Trying";
    public SipMessage? LastResponse { get; private set; }

    public bool Matches(SipMessage request) =>
        request.Method == Method &&
        (request.TopVia?.Branch ?? "") == Branch &&
        request.CallId == _callId;
    private readonly string? _callId = request.CallId;

    public void OnResponse(SipMessage response)
    {
        LastResponse = response;
        State = response.IsProvisional ? "Proceeding" : "Completed";
    }

    /// <summary>For a retransmitted request: the response to re-send, if any.</summary>
    public SipMessage? Absorb(SipMessage request) =>
        Matches(request) ? LastResponse : null;
}

public enum DialogState { Early, Confirmed, Terminated }

/// <summary>
/// A dialog (RFC 3261 §12): identified by Call-ID + local/remote tags, with the
/// route set learned from Record-Route (reversed for the UAC) and the remote
/// target from Contact. In-dialog requests bump the local CSeq monotonically.
/// </summary>
public sealed class Dialog
{
    public required string CallId { get; init; }
    public required string LocalTag { get; init; }
    public string? RemoteTag { get; set; }
    public required SipUri LocalUri { get; init; }
    public required SipUri RemoteUri { get; init; }
    public SipUri? RemoteTarget { get; set; }
    public List<SipUri> RouteSet { get; } = [];
    public int LocalSeq { get; set; }
    public int RemoteSeq { get; set; }
    public DialogState State { get; set; } = DialogState.Early;

    public string Id => $"{CallId}:{LocalTag}:{RemoteTag ?? ""}";

    public static Dialog FromInviteRequest(SipMessage invite, string localTag)
    {
        var dialog = new Dialog
        {
            CallId = invite.CallId ?? "",
            LocalTag = localTag,
            RemoteTag = invite.From?.Tag,
            LocalUri = invite.To!.Uri,
            RemoteUri = invite.From!.Uri,
            RemoteTarget = invite.Contacts.FirstOrDefault()?.Uri,
            RemoteSeq = invite.CSeq.Number,
        };
        // UAS route set: Record-Route as received (§12.1.1).
        foreach (var rr in invite.GetAll("Record-Route").SelectMany(SipMessage.SplitList))
            dialog.RouteSet.Add(NameAddr.Parse(rr).Uri);
        return dialog;
    }

    public void OnResponse(SipMessage response)
    {
        RemoteTag ??= response.To?.Tag;
        if (response.Contacts.FirstOrDefault() is { } contact)
            RemoteTarget = contact.Uri;
        if (RouteSet.Count == 0)
        {
            // UAC route set: Record-Route reversed (§12.1.2).
            var routes = response.GetAll("Record-Route")
                .SelectMany(SipMessage.SplitList)
                .Select(v => NameAddr.Parse(v).Uri).ToList();
            routes.Reverse();
            RouteSet.AddRange(routes);
        }
        if (response.IsSuccess) State = DialogState.Confirmed;
        else if (response.IsFinal) State = DialogState.Terminated;
    }

    /// <summary>Build an in-dialog request (ACK, BYE, re-INVITE…) with correct CSeq and Route.</summary>
    public SipMessage CreateRequest(string method, SipUri localContact, IdGenerator ids,
        string? branchOverride = null)
    {
        method = method.ToUpperInvariant();
        if (method != "ACK") LocalSeq++; // ACK reuses the INVITE's CSeq number
        var target = RemoteTarget ?? RemoteUri;
        var request = SipMessage.Request(method, target);
        request.Add("Via", $"SIP/2.0/UDP {localContact.Host};branch={branchOverride ?? ids.Branch()};rport");
        request.Add("Max-Forwards", "70");
        foreach (var route in RouteSet) request.Add("Route", $"<{route}>");
        request.Add("From", new NameAddr
        {
            Uri = LocalUri,
            Parameters = new Dictionary<string, string?> { ["tag"] = LocalTag },
        }.ToString());
        request.Add("To", new NameAddr
        {
            Uri = RemoteUri,
            Parameters = RemoteTag is null
                ? new Dictionary<string, string?>()
                : new Dictionary<string, string?> { ["tag"] = RemoteTag },
        }.ToString());
        request.Add("Call-ID", CallId);
        request.Add("CSeq", $"{LocalSeq} {method}");
        request.Add("Contact", $"<{localContact}>");
        return request;
    }
}

/// <summary>
/// A minimal user agent: registers, places and answers calls, exchanges MESSAGEs.
/// It is transport-free — <see cref="Handle"/> consumes requests and returns
/// responses — so the proxy core can plug it in directly, and the CLI can run a
/// whole call in memory.
/// </summary>
public sealed class UserAgent
{
    private readonly IdGenerator _ids;
    private int _cseq;

    public SipUri Aor { get; }
    public SipUri Contact { get; }
    public string? DisplayName { get; init; }
    public IReadOnlyList<string> Codecs { get; init; } = ["opus", "PCMU", "PCMA", "telephone-event"];
    public bool AutoAnswer { get; init; } = true;
    public int RtpPort { get; init; } = 4000;
    public Dictionary<string, Dialog> Dialogs { get; } = new();
    public List<string> Inbox { get; } = [];
    public bool Busy => Dialogs.Values.Any(d => d.State == DialogState.Confirmed);

    public UserAgent(string aor, string contact, string seed = "ua")
    {
        Aor = SipUri.Parse(aor);
        Contact = SipUri.Parse(contact);
        _ids = new IdGenerator(seed + ":" + aor);
    }

    private NameAddr Self(string? tag = null) => new()
    {
        DisplayName = DisplayName, Uri = Aor,
        Parameters = tag is null
            ? new Dictionary<string, string?>()
            : new Dictionary<string, string?> { ["tag"] = tag },
    };

    public SipMessage BuildRegister(int expires = 3600, string? authorization = null)
    {
        var request = SipMessage.Request("REGISTER", SipUri.Parse($"sip:{Aor.Host}"));
        request.Add("Via", $"SIP/2.0/UDP {Contact.Host};branch={_ids.Branch()};rport");
        request.Add("Max-Forwards", "70");
        request.Add("From", Self(_ids.Next()).ToString());
        request.Add("To", Self().ToString());
        request.Add("Call-ID", _ids.Next() + "@" + Contact.Host);
        request.Add("CSeq", $"{++_cseq} REGISTER");
        request.Add("Contact", $"<{Contact}>;expires={expires}");
        request.Add("Expires", expires.ToString());
        if (authorization is not null) request.Add("Authorization", authorization);
        return request;
    }

    public (SipMessage Invite, Dialog Dialog, ClientTransaction Tx) BuildInvite(
        SipUri callee, SdpSession offer)
    {
        var tag = _ids.Next();
        var callId = _ids.Next() + "@" + Contact.Host;
        var branch = _ids.Branch();
        var dialog = new Dialog
        {
            CallId = callId, LocalTag = tag, LocalUri = Aor, RemoteUri = callee,
            LocalSeq = ++_cseq,
        };
        Dialogs[dialog.Id] = dialog;
        var request = SipMessage.Request("INVITE", callee);
        request.Add("Via", $"SIP/2.0/UDP {Contact.Host};branch={branch};rport");
        request.Add("Max-Forwards", "70");
        request.Add("From", Self(tag).ToString());
        request.Add("To", new NameAddr { Uri = callee }.ToString());
        request.Add("Call-ID", callId);
        request.Add("CSeq", $"{dialog.LocalSeq} INVITE");
        request.Add("Contact", $"<{Contact}>");
        request.Add("Content-Type", "application/sdp");
        request.Body = Encoding.UTF8.GetBytes(offer.Render());
        var tx = new ClientTransaction("INVITE", branch);
        tx.Start(DateTimeOffset.UtcNow);
        return (request, dialog, tx);
    }

    /// <summary>Feed a response to an outbound INVITE; returns the ACK to send, if any.</summary>
    public SipMessage? OnInviteResponse(Dialog dialog, ClientTransaction tx, SipMessage response)
    {
        tx.OnResponse(response);
        dialog.OnResponse(response);
        Dialogs[dialog.Id] = dialog;
        if (!response.IsFinal) return null;
        return dialog.CreateRequest("ACK", Contact, _ids, tx.AckBranch(response, _ids));
    }

    public SipMessage BuildBye(Dialog dialog) => dialog.CreateRequest("BYE", Contact, _ids);

    public SipMessage BuildMessage(SipUri to, string text)
    {
        var request = SipMessage.Request("MESSAGE", to);
        request.Add("Via", $"SIP/2.0/UDP {Contact.Host};branch={_ids.Branch()};rport");
        request.Add("Max-Forwards", "70");
        request.Add("From", Self(_ids.Next()).ToString());
        request.Add("To", new NameAddr { Uri = to }.ToString());
        request.Add("Call-ID", _ids.Next() + "@" + Contact.Host);
        request.Add("CSeq", $"{++_cseq} MESSAGE");
        request.Add("Contact", $"<{Contact}>");
        request.Add("Content-Type", "text/plain");
        request.Body = Encoding.UTF8.GetBytes(text);
        return request;
    }

    /// <summary>Handle an inbound request; returns the responses to send (possibly none, for ACK).</summary>
    public IEnumerable<SipMessage> Handle(SipMessage request)
    {
        switch (request.Method)
        {
            case "INVITE":
            {
                if (Busy) { yield return Respond(request, 486); yield break; }
                SdpSession? answer = null;
                if (request.Body.Length > 0 &&
                    (request.ContentType?.Equals("application/sdp", StringComparison.OrdinalIgnoreCase) ?? false))
                {
                    SdpSession? offer = null;
                    try { offer = SdpSession.Parse(Encoding.UTF8.GetString(request.Body)); }
                    catch (SipException) { /* handled below */ }
                    if (offer is null) { yield return Respond(request, 400); yield break; }
                    answer = SdpSession.Answer(offer, Contact.Host, _ => RtpPort, Codecs);
                    if (answer is null)
                    {
                        var notAcceptable = Respond(request, 488);
                        notAcceptable.Add("Warning", "305 sipforge \"no common codec\"");
                        yield return notAcceptable;
                        yield break;
                    }
                }
                var dialog = Dialog.FromInviteRequest(request, _ids.Next());
                dialog.State = DialogState.Confirmed;
                Dialogs[dialog.Id] = dialog;
                yield return Respond(request, 180, dialog.LocalTag);
                var ok = Respond(request, 200, dialog.LocalTag);
                ok.Set("Contact", $"<{Contact}>");
                if (answer is not null)
                {
                    ok.Add("Content-Type", "application/sdp");
                    ok.Body = Encoding.UTF8.GetBytes(answer.Render());
                }
                yield return ok;
                break;
            }
            case "ACK":
                break; // dialog already confirmed on 200; nothing to send
            case "BYE":
            {
                foreach (var d in Dialogs.Values.Where(d => d.CallId == request.CallId))
                    d.State = DialogState.Terminated;
                yield return Respond(request, 200);
                break;
            }
            case "CANCEL":
                yield return Respond(request, 200);
                break;
            case "MESSAGE":
                Inbox.Add(Encoding.UTF8.GetString(request.Body));
                yield return Respond(request, 200);
                break;
            case "OPTIONS":
            {
                var ok = Respond(request, 200);
                ok.Add("Allow", SipServerCore.SupportedMethods);
                ok.Add("Accept", "application/sdp");
                yield return ok;
                break;
            }
            default:
            {
                var notAllowed = Respond(request, 405);
                notAllowed.Add("Allow", SipServerCore.SupportedMethods);
                yield return notAllowed;
                break;
            }
        }
    }

    private SipMessage Respond(SipMessage request, int code, string? toTag = null)
    {
        var response = SipMessage.ResponseTo(request, code);
        if (toTag is not null && response.To is { Tag: null } to)
            response.Set("To", to.WithTag(toTag).ToString());
        response.Add("Contact", $"<{Contact}>");
        response.Add("User-Agent", "SipForge/1.0");
        return response;
    }
}
