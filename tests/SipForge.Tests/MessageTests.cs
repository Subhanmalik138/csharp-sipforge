using SipForge.Core;

namespace SipForge.Tests;

public class MessageTests
{
    private const string Invite = """
        INVITE sip:bob@example.com SIP/2.0
        Via: SIP/2.0/UDP pc33.example.com;branch=z9hG4bKnashds8
        Max-Forwards: 70
        To: Bob <sip:bob@example.com>
        From: Alice <sip:alice@example.com>;tag=1928301774
        Call-ID: a84b4c76e66710@pc33.example.com
        CSeq: 314159 INVITE
        Contact: <sip:alice@pc33.example.com>
        Content-Type: application/sdp
        Content-Length: 0

        """;

    [Fact]
    public void ParsesRfc3261ExampleInvite()
    {
        var msg = SipMessage.Parse(Invite.Replace("\n", "\r\n") + "\r\n");
        Assert.True(msg.IsRequest);
        Assert.Equal("INVITE", msg.Method);
        Assert.Equal("bob", msg.RequestUri!.User);
        Assert.Equal("1928301774", msg.From!.Tag);
        Assert.Equal("Alice", msg.From.DisplayName);
        Assert.Equal((314159, "INVITE"), msg.CSeq);
        Assert.Equal("z9hG4bKnashds8", msg.TopVia!.Branch);
        Assert.Empty(msg.Validate());
    }

    [Fact]
    public void CompactFormsResolveOnLookup()
    {
        var msg = SipMessage.Parse(
            "OPTIONS sip:bob@example.com SIP/2.0\r\nv: SIP/2.0/UDP h;branch=z9hG4bK1\r\n" +
            "f: <sip:a@example.com>;tag=1\r\nt: <sip:bob@example.com>\r\ni: x@h\r\n" +
            "CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nl: 0\r\n\r\n");
        Assert.Equal("x@h", msg.CallId);
        Assert.Equal("1", msg.From!.Tag);
        Assert.Empty(msg.Validate());
    }

    [Fact]
    public void FoldedHeadersUnfold()
    {
        var msg = SipMessage.Parse(
            "MESSAGE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n" +
            "From: <sip:a@example.com>;tag=1\r\nTo: <sip:bob@example.com>\r\nCall-ID: x@h\r\n" +
            "CSeq: 1 MESSAGE\r\nMax-Forwards: 70\r\nSubject: a very long\r\n subject line\r\n" +
            "Content-Length: 0\r\n\r\n");
        Assert.Equal("a very long subject line", msg.Get("Subject"));
    }

    [Fact]
    public void TruncatedBodyIsRejected()
    {
        var ex = Assert.Throws<SipException>(() => SipMessage.Parse(
            "MESSAGE sip:b@example.com SIP/2.0\r\nContent-Length: 10\r\n\r\nshort"));
        Assert.Contains("truncated", ex.Message);
    }

    [Fact]
    public void TrailingBytesAreRejected() =>
        Assert.Throws<SipException>(() => SipMessage.Parse(
            "MESSAGE sip:b@example.com SIP/2.0\r\nContent-Length: 2\r\n\r\nhello"));

    [Fact]
    public void ConflictingContentLengthsAreRejected() =>
        Assert.Throws<SipException>(() => SipMessage.Parse(
            "MESSAGE sip:b@example.com SIP/2.0\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n"));

    [Fact]
    public void LowercaseMethodIsRejected() =>
        Assert.Throws<SipException>(() => SipMessage.Parse(
            "invite sip:b@example.com SIP/2.0\r\nContent-Length: 0\r\n\r\n"));

    [Fact]
    public void ResponseCopiesDialogHeaders()
    {
        var request = SipMessage.Parse(Invite.Replace("\n", "\r\n") + "\r\n");
        var response = SipMessage.ResponseTo(request, 180);
        Assert.Equal(180, response.StatusCode);
        Assert.Equal("Ringing", response.Reason);
        Assert.Equal(request.CallId, response.CallId);
        Assert.Equal(request.From!.Tag, response.From!.Tag);
        Assert.Single(response.Vias);
    }

    [Fact]
    public void SerializeRoundTripsAndFixesContentLength()
    {
        var msg = SipMessage.Parse(Invite.Replace("\n", "\r\n") + "\r\n");
        msg.Body = "hello"u8.ToArray();
        var reparsed = SipMessage.Parse(msg.Serialize());
        Assert.Equal("hello", System.Text.Encoding.UTF8.GetString(reparsed.Body));
        Assert.Equal("5", reparsed.Get("Content-Length"));
    }

    [Fact]
    public void ValidateFlagsMissingMagicCookie()
    {
        var msg = SipMessage.Parse(Invite.Replace("z9hG4bKnashds8", "nashds8").Replace("\n", "\r\n") + "\r\n");
        Assert.Contains(msg.Validate(), p => p.Contains("magic cookie"));
    }

    [Fact]
    public void UriParsesUserHostPortAndParams()
    {
        var uri = SipUri.Parse("sips:alice@Example.COM:5061;transport=tls;lr?Subject=hi%20there");
        Assert.True(uri.IsSecure);
        Assert.Equal("alice", uri.User);
        Assert.Equal(5061, uri.Port);
        Assert.Equal("tls", uri.Parameters["transport"]);
        Assert.Null(uri.Parameters["lr"]);
        Assert.Equal("hi there", uri.Headers["Subject"]);
        Assert.Equal("sips:alice@example.com", uri.Aor);
    }

    [Fact]
    public void UriParsesIpv6Host()
    {
        var uri = SipUri.Parse("sip:alice@[2001:db8::1]:5070");
        Assert.Equal("[2001:db8::1]", uri.Host);
        Assert.Equal(5070, uri.Port);
        Assert.Equal("sip:alice@[2001:db8::1]:5070", uri.ToString());
    }

    [Fact]
    public void UriRejectsOtherSchemesAndBadPorts()
    {
        Assert.Throws<SipException>(() => SipUri.Parse("tel:+15551234"));
        Assert.Throws<SipException>(() => SipUri.Parse("sip:alice@example.com:99999"));
        Assert.Throws<SipException>(() => SipUri.Parse("sip:alice@"));
    }

    [Fact]
    public void NameAddrKeepsUriParamsAndHeaderParamsApart()
    {
        var addr = NameAddr.Parse("\"Alice A.\" <sip:alice@example.com;transport=udp>;tag=99;q=0.5");
        Assert.Equal("Alice A.", addr.DisplayName);
        Assert.Equal("udp", addr.Uri.Parameters["transport"]);
        Assert.Equal("99", addr.Tag);
        Assert.Equal(0.5, addr.Q);
    }

    [Fact]
    public void ContactListSplitsOutsideQuotesAndAngles()
    {
        var msg = SipMessage.Parse(
            "REGISTER sip:example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n" +
            "From: <sip:a@example.com>;tag=1\r\nTo: <sip:a@example.com>\r\nCall-ID: x@h\r\n" +
            "CSeq: 1 REGISTER\r\nMax-Forwards: 70\r\n" +
            "Contact: \"Doe, John\" <sip:a@192.0.2.1>;q=0.8, <sip:a@192.0.2.2>;q=0.2\r\n" +
            "Content-Length: 0\r\n\r\n");
        Assert.Equal(2, msg.Contacts.Count);
        Assert.Equal("Doe, John", msg.Contacts[0].DisplayName);
        Assert.Equal(0.2, msg.Contacts[1].Q);
    }

    [Fact]
    public void ViaParsesRportAndReceived()
    {
        var via = ViaEntry.Parse("SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776;received=198.51.100.9;rport=12345");
        Assert.Equal("UDP", via.Transport);
        Assert.Equal(5060, via.Port);
        Assert.Equal("198.51.100.9", via.Received);
        Assert.Equal(12345, via.Rport);
        Assert.True(via.HasMagicCookie);
    }
}
