using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

const int MaxHops = 30;
const int ProbesPerHop = 3;
const int TimeoutMs = 1500;
const int PayloadSize = 32;

if (args.Length != 1 || args[0] is "-h" or "--help")
{
    Console.WriteLine("Usage: mytraceroute <target-ipv4>");
    Console.WriteLine("Example: mytraceroute 8.8.8.8");
    return args.Length == 1 ? 0 : 1;
}

if (!IPAddress.TryParse(args[0], out var targetIp) || targetIp.AddressFamily != AddressFamily.InterNetwork)
{
    Console.Error.WriteLine("Error: target must be a valid IPv4 address.");
    return 1;
}

Console.WriteLine($"Tracing route to {targetIp}");
Console.WriteLine($"over a maximum of {MaxHops} hops:\n");

ushort id = (ushort)Environment.ProcessId;
ushort seq = 0;

try
{
    using var send = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
    using var recv = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
    recv.Bind(new IPEndPoint(IPAddress.Any, 0));

    var target = new IPEndPoint(targetIp, 0);

    for (int ttl = 1; ttl <= MaxHops; ttl++)
    {
        Console.Write($"{ttl,2}  ");

        bool reached = false;
        IPAddress? hopAddress = null;

        for (int i = 0; i < ProbesPerHop; i++)
        {
            seq++;
            send.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, ttl);

            byte[] req = BuildEchoRequest(id, seq);
            var sw = Stopwatch.StartNew();
            send.SendTo(req, target);

            var res = WaitReply(recv, id, seq, TimeoutMs);
            sw.Stop();

            if (!res.matched)
            {
                Console.Write($"{"*",9}");
                continue;
            }

            hopAddress = res.from;
            Console.Write($"{sw.Elapsed.TotalMilliseconds,8:0.00} ms");

            if (res.type == 0)
            {
                reached = true;
            }
        }

        Console.WriteLine(hopAddress is null ? "  Request timed out." : $"  {hopAddress}");

        if (reached)
        {
            break;
        }
    }

    Console.WriteLine("\nTrace complete.");
    return 0;
}
catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied || ex.SocketErrorCode == SocketError.OperationNotSupported)
{
    Console.Error.WriteLine("Raw ICMP sockets require elevated privileges (Administrator/root).");
    Console.Error.WriteLine($"Socket error: {ex.Message}");
    return 2;
}
catch (SocketException ex)
{
    Console.Error.WriteLine($"Socket error: {ex.Message}");
    return 2;
}

static byte[] BuildEchoRequest(ushort id, ushort seq)
{
    byte[] p = new byte[8 + PayloadSize];
    p[0] = 8; // Echo Request
    p[1] = 0;
    WriteU16(p, 4, id);
    WriteU16(p, 6, seq);

    for (int i = 8; i < p.Length; i++)
    {
        p[i] = (byte)('A' + (i % 26));
    }

    WriteU16(p, 2, Checksum(p));
    return p;
}

static (bool matched, byte type, IPAddress? from) WaitReply(Socket recv, ushort id, ushort seq, int timeoutMs)
{
    byte[] buf = new byte[2048];
    var timer = Stopwatch.StartNew();

    while (timer.ElapsedMilliseconds < timeoutMs)
    {
        int left = timeoutMs - (int)timer.ElapsedMilliseconds;
        if (left <= 0 || !recv.Poll(left * 1000, SelectMode.SelectRead))
        {
            break;
        }

        EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
        int len = recv.ReceiveFrom(buf, ref remote);
        if (len < 28)
        {
            continue;
        }

        int ipLen = (buf[0] & 0x0F) * 4;
        if (ipLen < 20 || len < ipLen + 8)
        {
            continue;
        }

        byte type = buf[ipLen];

        // Echo Reply: id/seq лежат прямо в ICMP заголовке
        if (type == 0)
        {
            ushort rid = (ushort)((buf[ipLen + 4] << 8) | buf[ipLen + 5]);
            ushort rseq = (ushort)((buf[ipLen + 6] << 8) | buf[ipLen + 7]);
            if (rid == id && rseq == seq)
            {
                return (true, type, ((IPEndPoint)remote).Address);
            }
        }

        // Time Exceeded / Dest Unreachable: внутри вложен исходный IP+ICMP
        if (type is 11 or 3)
        {
            int innerIp = ipLen + 8;
            if (len < innerIp + 28)
            {
                continue;
            }

            int innerIpLen = (buf[innerIp] & 0x0F) * 4;
            int innerIcmp = innerIp + innerIpLen;
            if (innerIpLen < 20 || len < innerIcmp + 8 || buf[innerIcmp] != 8)
            {
                continue;
            }

            ushort rid = (ushort)((buf[innerIcmp + 4] << 8) | buf[innerIcmp + 5]);
            ushort rseq = (ushort)((buf[innerIcmp + 6] << 8) | buf[innerIcmp + 7]);
            if (rid == id && rseq == seq)
            {
                return (true, type, ((IPEndPoint)remote).Address);
            }
        }
    }

    return (false, 0, null);
}

static ushort Checksum(ReadOnlySpan<byte> data)
{
    uint sum = 0;
    int i = 0;

    while (i + 1 < data.Length)
    {
        sum += (ushort)((data[i] << 8) | data[i + 1]);
        i += 2;
    }

    if (i < data.Length)
    {
        sum += (uint)(data[i] << 8);
    }

    while ((sum >> 16) != 0)
    {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (ushort)~sum;
}

static void WriteU16(byte[] b, int o, ushort v)
{
    b[o] = (byte)(v >> 8);
    b[o + 1] = (byte)(v & 0xFF);
}
