using SipForge.Core;

if (args.Length >= 2 && args[0] == "parse")
{
    var msg = SipMessage.Parse(File.ReadAllBytes(args[1]));
    Console.WriteLine(msg.IsRequest
        ? $"{msg.Method} {msg.RequestUri}"
        : $"{msg.StatusCode} {msg.Reason}");
    foreach (var h in msg.Headers) Console.WriteLine($"{h.Name}: {h.Value}");
    return 0;
}
Console.WriteLine("usage: sipforge parse <message.sip>");
return 2;
