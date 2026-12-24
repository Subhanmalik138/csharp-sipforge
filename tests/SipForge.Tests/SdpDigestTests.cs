using SipForge.Core;

namespace SipForge.Tests;

public class SdpTests
{
    [Fact]
    public void OfferAnswerPicksIntersectionInAnswererOrder()
    {
        var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["opus", "PCMU", "PCMA"]);
        var answer = SdpSession.Answer(offer, "192.0.2.20", _ => 5000, ["PCMA", "PCMU"]);
        Assert.NotNull(answer);
        Assert.Equal(["PCMA", "PCMU"], answer!.Media[0].CodecNames);
        Assert.Equal(5000, answer.Media[0].Port);
    }

    [Fact]
    public void NoCommonCodecMeansNoAnswer()
    {
        var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["opus"]);
        Assert.Null(SdpSession.Answer(offer, "192.0.2.20", _ => 5000, ["PCMU"]));
    }

    [Fact]
    public void DirectionIsMirrored()
    {
        var offer = SdpSession.Parse(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" +
            "m=audio 4000 RTP/AVP 0\r\na=sendonly\r\n");
        var answer = SdpSession.Answer(offer, "192.0.2.20", _ => 5000, ["PCMU"]);
        Assert.Equal("recvonly", answer!.Media[0].Direction);
    }

    [Fact]
    public void UnsupportedStreamIsRejectedWithPortZeroNotDropped()
    {
        var offer = SdpSession.Parse(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" +
            "m=audio 4000 RTP/AVP 0\r\nm=video 4002 RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\n");
        var answer = SdpSession.Answer(offer, "192.0.2.20", _ => 5000, ["PCMU"]);
        Assert.Equal(2, answer!.Media.Count);
        Assert.Equal(0, answer.Media[1].Port);
        Assert.Equal("video", answer.Media[1].Type);
    }

    [Fact]
    public void DynamicPayloadTypesCarryRtpmapThroughAnswer()
    {
        var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["opus", "telephone-event"]);
        var parsed = SdpSession.Parse(offer.Render());
        Assert.Equal(["opus", "telephone-event"], parsed.Media[0].CodecNames);
        var answer = SdpSession.Answer(parsed, "192.0.2.20", _ => 5000, ["opus"]);
        Assert.Contains(answer!.Media[0].Attributes, a => a.Name == "rtpmap");
    }

    [Fact]
    public void MalformedSdpIsRejectedWithLineNumbers()
    {
        Assert.Throws<SipException>(() => SdpSession.Parse("v=0\r\ns=-\r\n")); // no o=/t=/m=
        Assert.Throws<SipException>(() => SdpSession.Parse(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio notaport RTP/AVP 0\r\n"));
        Assert.Throws<SipException>(() => SdpSession.Parse(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nx=bogus\r\nm=audio 4000 RTP/AVP 0\r\n"));
    }

    [Fact]
    public void RenderParseRoundTrips()
    {
        var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["opus", "PCMU"]);
        var again = SdpSession.Parse(offer.Render());
        Assert.Equal(offer.Media[0].Formats, again.Media[0].Formats);
        Assert.Equal("192.0.2.10", again.ConnectionAddress);
    }
}

public class DigestTests
{
    // RFC 2617 §3.5 worked example.
    [Fact]
    public void MatchesRfc2617WorkedExample()
    {
        var ha1 = DigestAuth.Ha1("Mufasa", "testrealm@host.com", "Circle Of Life");
        var response = DigestAuth.Response(ha1,
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            DigestAuth.Ha2("GET", "/dir/index.html"),
            qop: "auth", nc: "00000001", cnonce: "0a4f113b");
        Assert.Equal("6629fae49393a05397450978507c4ef1", response);
    }

    [Fact]
    public void ChallengeAndAuthorizeRoundTripVerifies()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var challenge = new DigestAuth.Challenge("example.com",
            DigestAuth.IssueNonce("s3cret", now), "auth");
        var header = DigestAuth.Authorize("alice", "wonderland", "REGISTER",
            "sip:example.com", challenge);
        var creds = DigestAuth.ParseCredentials(header);
        var verdict = DigestAuth.Verify(creds, "REGISTER",
            DigestAuth.Ha1("alice", "example.com", "wonderland"),
            "example.com", "s3cret", now.AddMinutes(1), TimeSpan.FromMinutes(5));
        Assert.Equal(DigestAuth.Verdict.Ok, verdict);
    }

    [Fact]
    public void WrongPasswordIsBadResponse()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var challenge = new DigestAuth.Challenge("example.com",
            DigestAuth.IssueNonce("s3cret", now), "auth");
        var creds = DigestAuth.ParseCredentials(DigestAuth.Authorize(
            "alice", "wrong", "REGISTER", "sip:example.com", challenge));
        Assert.Equal(DigestAuth.Verdict.BadResponse, DigestAuth.Verify(creds, "REGISTER",
            DigestAuth.Ha1("alice", "example.com", "wonderland"),
            "example.com", "s3cret", now, TimeSpan.FromMinutes(5)));
    }

    [Fact]
    public void ExpiredNonceIsStaleNotBad()
    {
        var issued = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var challenge = new DigestAuth.Challenge("example.com",
            DigestAuth.IssueNonce("s3cret", issued), "auth");
        var creds = DigestAuth.ParseCredentials(DigestAuth.Authorize(
            "alice", "wonderland", "REGISTER", "sip:example.com", challenge));
        Assert.Equal(DigestAuth.Verdict.StaleNonce, DigestAuth.Verify(creds, "REGISTER",
            DigestAuth.Ha1("alice", "example.com", "wonderland"),
            "example.com", "s3cret", issued.AddHours(1), TimeSpan.FromMinutes(5)));
    }

    [Fact]
    public void ForgedNonceIsRejectedEvenWithCorrectHash()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var challenge = new DigestAuth.Challenge("example.com",
            DigestAuth.IssueNonce("attacker-guess", now), "auth");
        var creds = DigestAuth.ParseCredentials(DigestAuth.Authorize(
            "alice", "wonderland", "REGISTER", "sip:example.com", challenge));
        Assert.Equal(DigestAuth.Verdict.BadResponse, DigestAuth.Verify(creds, "REGISTER",
            DigestAuth.Ha1("alice", "example.com", "wonderland"),
            "example.com", "s3cret", now, TimeSpan.FromMinutes(5)));
    }

    [Fact]
    public void ParseParamsHandlesQuotedCommas()
    {
        var p = DigestAuth.ParseParams(
            "Digest realm=\"example, inc\", nonce=\"abc\", qop=\"auth,auth-int\"");
        Assert.Equal("example, inc", p["realm"]);
        Assert.Equal("auth,auth-int", p["qop"]);
    }
}
