using System.Text;
using SipForge.Core;

namespace SipForge.Tests;

public class RegistrarTests
{
    private DateTimeOffset _now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
    private Registrar NewRegistrar() => new(() => _now);

    private static SipMessage Register(string contact, int cseq = 1, int? expires = null,
        string callId = "reg1@host")
    {
        var msg = SipMessage.Request("REGISTER", SipUri.Parse("sip:example.com"));
        msg.Add("Via", "SIP/2.0/UDP 192.0.2.10;branch=z9hG4bKreg");
        msg.Add("Max-Forwards", "70");
        msg.Add("From", "<sip:alice@example.com>;tag=1");
        msg.Add("To", "<sip:alice@example.com>");
        msg.Add("Call-ID", callId);
        msg.Add("CSeq", $"{cseq} REGISTER");
        msg.Add("Contact", contact);
        if (expires is not null) msg.Add("Expires", expires.Value.ToString());
        return msg;
    }

    [Fact]
    public void RegisterCreatesBindingAndEchoesIt()
    {
        var registrar = NewRegistrar();
        var response = registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=600"));
        Assert.Equal(200, response.StatusCode);
        Assert.Contains("expires=600", response.Get("Contact"));
        var bindings = registrar.Lookup("sip:alice@example.com");
        Assert.Single(bindings);
        Assert.Equal("192.0.2.10", bindings[0].Contact.Host);
    }

    [Fact]
    public void BindingsExpireAndArePurged()
    {
        var registrar = NewRegistrar();
        registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=600"));
        _now = _now.AddSeconds(601);
        Assert.Empty(registrar.Lookup("sip:alice@example.com"));
        Assert.Empty(registrar.RegisteredAors);
    }

    [Fact]
    public void TooBriefExpiryGets423AndChangesNothing()
    {
        var registrar = NewRegistrar();
        var response = registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=30"));
        Assert.Equal(423, response.StatusCode);
        Assert.Equal("60", response.Get("Min-Expires"));
        Assert.Empty(registrar.Lookup("sip:alice@example.com"));
    }

    [Fact]
    public void StarContactWithExpiresZeroRemovesAll()
    {
        var registrar = NewRegistrar();
        registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=600"));
        registrar.HandleRegister(Register("<sip:alice@192.0.2.11>;expires=600", cseq: 2));
        Assert.Equal(2, registrar.Lookup("sip:alice@example.com").Count);
        var response = registrar.HandleRegister(Register("*", cseq: 3, expires: 0));
        Assert.Equal(200, response.StatusCode);
        Assert.Empty(registrar.Lookup("sip:alice@example.com"));
    }

    [Fact]
    public void SingleContactRemovalKeepsOthers()
    {
        var registrar = NewRegistrar();
        registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=600"));
        registrar.HandleRegister(Register("<sip:alice@192.0.2.11>;expires=600", cseq: 2));
        registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=0", cseq: 3));
        var bindings = registrar.Lookup("sip:alice@example.com");
        Assert.Single(bindings);
        Assert.Equal("192.0.2.11", bindings[0].Contact.Host);
    }

    [Fact]
    public void OutOfOrderCSeqIsRejected()
    {
        var registrar = NewRegistrar();
        registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=600", cseq: 5));
        var replay = registrar.HandleRegister(Register("*", cseq: 3, expires: 0));
        Assert.Equal(500, replay.StatusCode);
        Assert.Single(registrar.Lookup("sip:alice@example.com"));
    }

    [Fact]
    public void LookupOrdersByQValue()
    {
        var registrar = NewRegistrar();
        registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;q=0.2;expires=600"));
        registrar.HandleRegister(Register("<sip:alice@192.0.2.11>;q=0.9;expires=600", cseq: 2));
        var bindings = registrar.Lookup("sip:alice@example.com");
        Assert.Equal("192.0.2.11", bindings[0].Contact.Host);
    }

    [Fact]
    public void QueryRegisterReturnsBindingsWithoutMutating()
    {
        var registrar = NewRegistrar();
        registrar.HandleRegister(Register("<sip:alice@192.0.2.10>;expires=600"));
        var query = Register("<sip:alice@192.0.2.10>", cseq: 2);
        query.RemoveFirst("Contact");
        var response = registrar.HandleRegister(query);
        Assert.Equal(200, response.StatusCode);
        Assert.Contains("192.0.2.10", response.Get("Contact"));
    }
}

public class ProxyAndCallTests
{
    private static (SipServerCore Server, UserAgent Alice, UserAgent Bob) Setup()
    {
        var server = new SipServerCore(new Registrar())
            { Host = "proxy.example.com", Realm = "example.com" };
        var alice = new UserAgent("sip:alice@example.com", "sip:alice@192.0.2.10:5060", "alice");
        var bob = new UserAgent("sip:bob@example.com", "sip:bob@192.0.2.20:5060", "bob")
            { Codecs = ["PCMU", "PCMA"] };
        server.RegisterEndpoint(alice.Aor.Aor, alice.Handle);
        server.RegisterEndpoint(bob.Aor.Aor, bob.Handle);
        server.Handle(alice.BuildRegister());
        server.Handle(bob.BuildRegister());
        return (server, alice, bob);
    }

    [Fact]
    public void FullCallFlowRegisterInviteAckBye()
    {
        var (server, alice, bob) = Setup();
        var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["opus", "PCMU"]);
        var (invite, dialog, tx) = alice.BuildInvite(bob.Aor, offer);
        var outbound = server.Handle(invite);

        var codes = outbound.Where(o => o.Destination == "sender")
            .Select(o => o.Message.StatusCode).ToList();
        Assert.Equal([100, 180, 200], codes);
        var forwarded = outbound.Single(o => o.Destination != "sender").Message;
        Assert.Equal("sip:bob@192.0.2.20:5060", forwarded.RequestUri!.ToString());
        Assert.Equal(2, forwarded.Vias.Count); // proxy prepended its Via
        Assert.NotNull(forwarded.Get("Record-Route"));

        SipMessage? ack = null;
        foreach (var o in outbound.Where(o => o.Destination == "sender"))
            ack = alice.OnInviteResponse(dialog, tx, o.Message) ?? ack;
        Assert.Equal(DialogState.Confirmed, dialog.State);
        Assert.NotNull(ack);
        server.Handle(ack!);

        var bye = alice.BuildBye(dialog);
        var byeOut = server.Handle(bye);
        Assert.Contains(byeOut, o => o.Destination == "sender" && o.Message.StatusCode == 200);
        Assert.All(bob.Dialogs.Values, d => Assert.Equal(DialogState.Terminated, d.State));
    }

    [Fact]
    public void InviteToUnregisteredUserGets404()
    {
        var (server, alice, _) = Setup();
        var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["PCMU"]);
        var (invite, _, _) = alice.BuildInvite(SipUri.Parse("sip:carol@example.com"), offer);
        var outbound = server.Handle(invite);
        Assert.Single(outbound);
        Assert.Equal(404, outbound[0].Message.StatusCode);
    }

    [Fact]
    public void MaxForwardsZeroGets483()
    {
        var (server, alice, bob) = Setup();
        var (invite, _, _) = alice.BuildInvite(bob.Aor,
            SdpSession.AudioOffer("192.0.2.10", 4000, ["PCMU"]));
        invite.Set("Max-Forwards", "0");
        Assert.Equal(483, server.Handle(invite)[0].Message.StatusCode);
    }

    [Fact]
    public void UnknownMethodGets405WithAllow()
    {
        var (server, alice, _) = Setup();
        var request = SipMessage.Request("PUBLISH", SipUri.Parse("sip:alice@example.com"));
        request.Add("Via", "SIP/2.0/UDP 192.0.2.10;branch=z9hG4bKpub");
        request.Add("Max-Forwards", "70");
        request.Add("From", "<sip:alice@example.com>;tag=1");
        request.Add("To", "<sip:alice@example.com>");
        request.Add("Call-ID", "pub@host");
        request.Add("CSeq", "1 PUBLISH");
        var response = server.Handle(request)[0].Message;
        Assert.Equal(405, response.StatusCode);
        Assert.Contains("INVITE", response.Get("Allow"));
        _ = alice;
    }

    [Fact]
    public void BusyCalleeGets486()
    {
        var (server, alice, bob) = Setup();
        var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["PCMU"]);
        var (invite1, dialog, tx) = alice.BuildInvite(bob.Aor, offer);
        foreach (var o in server.Handle(invite1).Where(o => o.Destination == "sender"))
            alice.OnInviteResponse(dialog, tx, o.Message);
        var (invite2, _, _) = alice.BuildInvite(bob.Aor, offer);
        var codes = server.Handle(invite2).Where(o => o.Destination == "sender")
            .Select(o => o.Message.StatusCode).ToList();
        Assert.Equal([100, 486], codes);
    }

    [Fact]
    public void NoCommonCodecGets488()
    {
        var (server, alice, bob) = Setup();
        var (invite, _, _) = alice.BuildInvite(bob.Aor,
            SdpSession.AudioOffer("192.0.2.10", 4000, ["opus"]));
        var codes = server.Handle(invite).Where(o => o.Destination == "sender")
            .Select(o => o.Message.StatusCode).ToList();
        Assert.Equal([100, 488], codes);
    }

    [Fact]
    public void MessageIsDeliveredToInbox()
    {
        var (server, alice, bob) = Setup();
        var outbound = server.Handle(alice.BuildMessage(bob.Aor, "hello bob"));
        Assert.Contains(outbound, o => o.Destination == "sender" && o.Message.StatusCode == 200);
        Assert.Equal(["hello bob"], bob.Inbox);
    }

    [Fact]
    public void SequentialForkFallsThroughToSecondContact()
    {
        var server = new SipServerCore(new Registrar()) { Host = "proxy.example.com" };
        var alice = new UserAgent("sip:alice@example.com", "sip:alice@192.0.2.10:5060", "alice");
        var bobDesk = new UserAgent("sip:bob@example.com", "sip:bob@192.0.2.20:5060", "desk")
            { Codecs = ["opus"] }; // will 488 the PCMU-only offer… via codec mismatch
        var bobMobile = new UserAgent("sip:bob@example.com", "sip:bob@192.0.2.21:5060", "mobile")
            { Codecs = ["PCMU"] };
        var ringing = new List<string>();
        server.RegisterEndpoint(bobDesk.Aor.Aor, req =>
        {
            ringing.Add("desk");
            return bobDesk.Handle(req);
        });
        // Endpoint handler is per-AOR; emulate two devices by dispatching on contact host.
        server.RegisterEndpoint(bobMobile.Aor.Aor, req =>
        {
            var ua = req.RequestUri!.Host == "192.0.2.20" ? bobDesk : bobMobile;
            ringing.Add(ua.Contact.Host);
            return ua.Handle(req);
        });
        server.Handle(alice.BuildRegister());
        server.Handle(bobDesk.BuildRegister());
        server.Handle(bobMobile.BuildRegister());

        var (invite, _, _) = alice.BuildInvite(bobDesk.Aor,
            SdpSession.AudioOffer("192.0.2.10", 4000, ["PCMU"]));
        var outbound = server.Handle(invite);
        var codes = outbound.Where(o => o.Destination == "sender")
            .Select(o => o.Message.StatusCode).ToList();
        Assert.Contains(200, codes);
        Assert.Equal(2, ringing.Count); // both contacts were tried
    }

    [Fact]
    public void RegisterRequiresDigestWhenUsersConfigured()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var server = new SipServerCore(new Registrar(() => now))
        {
            Host = "proxy.example.com", Realm = "example.com", NonceSecret = "s3cret",
        };
        server.Users["alice"] = DigestAuth.Ha1("alice", "example.com", "wonderland");
        var alice = new UserAgent("sip:alice@example.com", "sip:alice@192.0.2.10:5060", "alice");

        var challenged = server.Handle(alice.BuildRegister())[0].Message;
        Assert.Equal(401, challenged.StatusCode);
        var challenge = DigestAuth.ParseParams(challenged.Get("WWW-Authenticate")!);
        var authorization = DigestAuth.Authorize("alice", "wonderland", "REGISTER",
            "sip:example.com",
            new DigestAuth.Challenge("example.com", challenge["nonce"], "auth"));
        var ok = server.Handle(alice.BuildRegister(authorization: authorization))[0].Message;
        Assert.Equal(200, ok.StatusCode);
        Assert.Single(server.Registrar.Lookup("sip:alice@example.com"));
    }

    [Fact]
    public void RegisterWithWrongPasswordGets403()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var server = new SipServerCore(new Registrar(() => now))
        {
            Host = "proxy.example.com", Realm = "example.com", NonceSecret = "s3cret",
        };
        server.Users["alice"] = DigestAuth.Ha1("alice", "example.com", "wonderland");
        var alice = new UserAgent("sip:alice@example.com", "sip:alice@192.0.2.10:5060", "alice");
        var challenged = server.Handle(alice.BuildRegister())[0].Message;
        var nonce = DigestAuth.ParseParams(challenged.Get("WWW-Authenticate")!)["nonce"];
        var authorization = DigestAuth.Authorize("alice", "wrong", "REGISTER",
            "sip:example.com", new DigestAuth.Challenge("example.com", nonce, "auth"));
        Assert.Equal(403, server.Handle(alice.BuildRegister(authorization: authorization))[0]
            .Message.StatusCode);
    }
}

public class TransactionTests
{
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);

    [Fact]
    public void InviteRetransmitsWithBackoffUntilProvisional()
    {
        var tx = new ClientTransaction("INVITE", "z9hG4bK1");
        tx.Start(T0);
        Assert.False(tx.Tick(T0.AddMilliseconds(400)));
        Assert.True(tx.Tick(T0.AddMilliseconds(500)));   // T1
        Assert.True(tx.Tick(T0.AddMilliseconds(1500)));  // +1s
        var ringing = SipMessage.Parse(
            "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n" +
            "From: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>;tag=2\r\n" +
            "Call-ID: c@h\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n");
        tx.OnResponse(ringing);
        Assert.Equal("Proceeding", tx.State);
        Assert.False(tx.Tick(T0.AddSeconds(10))); // no more retransmits
    }

    [Fact]
    public void NonInviteKeepsRetransmittingThroughProvisional()
    {
        var tx = new ClientTransaction("MESSAGE", "z9hG4bK2");
        tx.Start(T0);
        Assert.True(tx.Tick(T0.AddMilliseconds(500)));
        Assert.True(tx.Tick(T0.AddMilliseconds(1500)));
        Assert.Equal(2, tx.Retransmissions);
    }

    [Fact]
    public void TransactionTimesOutAt64T1()
    {
        var tx = new ClientTransaction("INVITE", "z9hG4bK3");
        tx.Start(T0);
        Assert.False(tx.TimedOut(T0.AddSeconds(31)));
        Assert.True(tx.TimedOut(T0.AddSeconds(32)));
    }

    [Fact]
    public void AckBranchReusedForFailureFreshForSuccess()
    {
        var ids = new IdGenerator("test");
        var tx = new ClientTransaction("INVITE", "z9hG4bKoriginal");
        var busy = SipMessage.Parse(
            "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKoriginal\r\n" +
            "From: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>;tag=2\r\n" +
            "Call-ID: c@h\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n");
        Assert.Equal("z9hG4bKoriginal", tx.AckBranch(busy, ids));
        var ok = SipMessage.Parse(busy.ToString().Replace("486 Busy Here", "200 OK"));
        Assert.NotEqual("z9hG4bKoriginal", tx.AckBranch(ok, ids));
    }

    [Fact]
    public void ServerTransactionAbsorbsRetransmits()
    {
        var request = SipMessage.Parse(
            "INVITE sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK9\r\n" +
            "Max-Forwards: 70\r\nFrom: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>\r\n" +
            "Call-ID: c@h\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n");
        var tx = new ServerTransaction(request);
        var ringing = SipMessage.ResponseTo(request, 180);
        tx.OnResponse(ringing);
        Assert.Same(ringing, tx.Absorb(request.Clone()));
        var other = request.Clone();
        other.Set("Via", "SIP/2.0/UDP h;branch=z9hG4bKdifferent");
        Assert.Null(tx.Absorb(other));
    }

    [Fact]
    public void DialogCSeqBumpsExceptAck()
    {
        var dialog = new Dialog
        {
            CallId = "c@h", LocalTag = "lt", RemoteTag = "rt",
            LocalUri = SipUri.Parse("sip:alice@example.com"),
            RemoteUri = SipUri.Parse("sip:bob@example.com"),
            RemoteTarget = SipUri.Parse("sip:bob@192.0.2.20"),
            LocalSeq = 10, State = DialogState.Confirmed,
        };
        var ids = new IdGenerator("dlg");
        var contact = SipUri.Parse("sip:alice@192.0.2.10");
        Assert.Equal("10 ACK", dialog.CreateRequest("ACK", contact, ids).Get("CSeq"));
        Assert.Equal("11 BYE", dialog.CreateRequest("BYE", contact, ids).Get("CSeq"));
    }
}
