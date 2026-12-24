using System.Net;
using System.Net.Sockets;
using System.Text;
using SipForge.Core;

return args.Length == 0 ? Usage() : args[0] switch
{
    "demo" => Demo(),
    "parse" when args.Length >= 2 => Parse(args[1]),
    "check" when args.Length >= 2 => Check(args[1], args.Contains("--json")),
    "serve" => Serve(args.Length >= 2 && int.TryParse(args[1], out var p) ? p : 5060),
    _ => Usage(),
};

static int Usage()
{
    Console.WriteLine("""
        sipforge — zero-dependency SIP (RFC 3261) stack

        usage:
          sipforge demo                 run a full in-memory call: REGISTER, INVITE/180/200, ACK, MESSAGE, BYE
          sipforge parse <file.sip>     summarise a SIP message (use - for stdin)
          sipforge check <file.sip> [--json]
                                        validate a message; exit 0 ok, 1 problems, 2 unparseable
          sipforge serve [port]         UDP registrar/proxy on the given port (default 5060)
        """);
    return 2;
}

static byte[] ReadInput(string path) =>
    path == "-" ? ReadAllStdin() : File.ReadAllBytes(path);

static byte[] ReadAllStdin()
{
    using var ms = new MemoryStream();
    Console.OpenStandardInput().CopyTo(ms);
    return ms.ToArray();
}

static int Parse(string path)
{
    SipMessage msg;
    try { msg = SipMessage.Parse(ReadInput(path)); }
    catch (SipException e) { Console.Error.WriteLine($"parse error: {e.Message}"); return 2; }
    Console.WriteLine(msg.IsRequest
        ? $"{msg.Method} {msg.RequestUri} SIP/2.0"
        : $"SIP/2.0 {msg.StatusCode} {msg.Reason}");
    Console.WriteLine($"  From:    {msg.From}");
    Console.WriteLine($"  To:      {msg.To}");
    Console.WriteLine($"  Call-ID: {msg.CallId}");
    Console.WriteLine($"  CSeq:    {msg.CSeq.Number} {msg.CSeq.Method}");
    foreach (var via in msg.Vias)
        Console.WriteLine($"  Via:     {via.Transport} {via.Host}{(via.Port is null ? "" : ":" + via.Port)} branch={via.Branch}");
    foreach (var contact in msg.Contacts)
        Console.WriteLine($"  Contact: {contact.Uri} (q={contact.Q})");
    if (msg.Body.Length > 0)
    {
        Console.WriteLine($"  Body:    {msg.Body.Length} bytes, {msg.ContentType ?? "no Content-Type"}");
        if (msg.ContentType == "application/sdp")
        {
            var sdp = SdpSession.Parse(Encoding.UTF8.GetString(msg.Body));
            foreach (var m in sdp.Media)
                Console.WriteLine($"  SDP:     {m.Type} port {m.Port} {m.Protocol} codecs [{string.Join(", ", m.CodecNames)}] {m.Direction}");
        }
    }
    return 0;
}

static int Check(string path, bool json)
{
    SipMessage msg;
    try { msg = SipMessage.Parse(ReadInput(path)); }
    catch (SipException e)
    {
        Console.WriteLine(json
            ? $"{{\"ok\":false,\"error\":\"{Escape(e.Message)}\"}}"
            : $"INVALID: {e.Message}");
        return 2;
    }
    var problems = msg.Validate();
    if (json)
    {
        var items = string.Join(",", problems.Select(p => $"\"{Escape(p)}\""));
        Console.WriteLine($"{{\"ok\":{(problems.Count == 0 ? "true" : "false")},\"problems\":[{items}]}}");
    }
    else if (problems.Count == 0) Console.WriteLine("OK");
    else foreach (var p in problems) Console.WriteLine($"PROBLEM: {p}");
    return problems.Count == 0 ? 0 : 1;
}

static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");

static int Demo()
{
    var server = new SipServerCore(new Registrar()) { Host = "proxy.example.com", Realm = "example.com" };
    var alice = new UserAgent("sip:alice@example.com", "sip:alice@192.0.2.10:5060", "alice")
        { DisplayName = "Alice" };
    var bob = new UserAgent("sip:bob@example.com", "sip:bob@192.0.2.20:5060", "bob")
        { DisplayName = "Bob", Codecs = ["PCMU", "PCMA"] };
    server.RegisterEndpoint(alice.Aor.Aor, alice.Handle);
    server.RegisterEndpoint(bob.Aor.Aor, bob.Handle);

    void Show(string arrow, SipMessage m) => Console.WriteLine(
        $"  {arrow} {(m.IsRequest ? $"{m.Method} {m.RequestUri}" : $"{m.StatusCode} {m.Reason}")}");

    Console.WriteLine("== REGISTER ==");
    foreach (var ua in new[] { alice, bob })
    {
        var register = ua.BuildRegister();
        Show($"{ua.Aor.User} -> proxy:", register);
        foreach (var outbound in server.Handle(register))
            Show("proxy -> " + ua.Aor.User + ":", outbound.Message);
    }
    Console.WriteLine($"  registrar now holds: {string.Join(", ", server.Registrar.RegisteredAors)}");

    Console.WriteLine("== INVITE (alice offers opus + PCMU, bob only speaks G.711) ==");
    var offer = SdpSession.AudioOffer("192.0.2.10", 4000, ["opus", "PCMU", "telephone-event"]);
    var (invite, dialog, tx) = alice.BuildInvite(bob.Aor, offer);
    SipMessage? ack = null;
    foreach (var outbound in server.Handle(invite))
    {
        Show(outbound.Destination == "sender" ? "proxy -> alice:" : "proxy -> bob:  ", outbound.Message);
        if (outbound.Destination == "sender" && outbound.Message.IsResponse)
        {
            var maybeAck = alice.OnInviteResponse(dialog, tx, outbound.Message);
            if (maybeAck is not null) ack = maybeAck;
            if (outbound.Message.Body.Length > 0)
            {
                var answer = SdpSession.Parse(Encoding.UTF8.GetString(outbound.Message.Body));
                Console.WriteLine($"  SDP answer codecs: [{string.Join(", ", answer.Media[0].CodecNames)}] port {answer.Media[0].Port}");
            }
        }
    }
    Console.WriteLine($"  dialog state: {dialog.State}, route set: [{string.Join(", ", dialog.RouteSet)}]");

    Console.WriteLine("== ACK ==");
    if (ack is not null)
    {
        Show("alice -> proxy:", ack);
        foreach (var outbound in server.Handle(ack))
            Show("proxy -> bob:  ", outbound.Message);
    }

    Console.WriteLine("== MESSAGE ==");
    var message = alice.BuildMessage(bob.Aor, "the call sounds great");
    foreach (var outbound in server.Handle(message))
        Show(outbound.Destination == "sender" ? "proxy -> alice:" : "proxy -> bob:  ", outbound.Message);
    Console.WriteLine($"  bob's inbox: [{string.Join(", ", bob.Inbox)}]");

    Console.WriteLine("== BYE ==");
    var bye = alice.BuildBye(dialog);
    Show("alice -> proxy:", bye);
    foreach (var outbound in server.Handle(bye))
        Show(outbound.Destination == "sender" ? "proxy -> alice:" : "proxy -> bob:  ", outbound.Message);
    Console.WriteLine("call complete.");
    return 0;
}

static int Serve(int port)
{
    var server = new SipServerCore(new Registrar()) { Host = Dns.GetHostName() };
    using var udp = new UdpClient(port);
    Console.WriteLine($"sipforge registrar/proxy listening on udp/{port} (Ctrl+C to stop)");
    var remote = new IPEndPoint(IPAddress.Any, 0);
    while (true)
    {
        byte[] data;
        try { data = udp.Receive(ref remote); }
        catch (SocketException) { continue; }
        try
        {
            var msg = SipMessage.Parse(data);
            Console.WriteLine($"{remote}: {(msg.IsRequest ? msg.Method + " " + msg.RequestUri : msg.StatusCode.ToString())}");
            var outbound = msg.IsRequest ? server.Handle(msg) : server.HandleResponse(msg);
            foreach (var item in outbound)
            {
                if (item.Destination == "sender")
                {
                    var bytes = item.Message.Serialize();
                    udp.Send(bytes, bytes.Length, remote);
                }
                else
                {
                    var uri = SipUri.Parse(item.Destination);
                    var bytes = item.Message.Serialize();
                    udp.Send(bytes, bytes.Length, uri.Host.Trim('[', ']'), uri.EffectivePort);
                }
            }
        }
        catch (SipException e)
        {
            Console.WriteLine($"{remote}: dropped malformed datagram: {e.Message}");
        }
    }
}
