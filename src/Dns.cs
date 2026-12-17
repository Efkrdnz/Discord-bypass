using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DiscordFixer
{
    public static class Names
    {
        public static readonly string[] Domains = { "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discord.gift", "discord.new", "discord.dev", "discordcdn.com" };
        public static bool Under(string n, string d) { return n == d || n.EndsWith("." + d, StringComparison.Ordinal); }
        public static bool IsDiscord(string n) { foreach (var d in Domains) if (Under(n, d)) return true; return false; }
        public static bool IsMedia(string n) { return Under(n, "discord.media"); }
    }

    public class DnsReply { public bool Answered; public int Rcode; public int Ttl = 60; public List<IPAddress> A = new List<IPAddress>(); }

    public static class DnsWire
    {
        static int _id = Environment.TickCount;

        public static byte[] Query(string name, int type)
        {
            int id = System.Threading.Interlocked.Increment(ref _id);
            var b = new List<byte> { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (var l in name.TrimEnd('.').Split('.')) { b.Add((byte)l.Length); b.AddRange(Encoding.ASCII.GetBytes(l)); }
            b.Add(0); b.Add((byte)(type >> 8)); b.Add((byte)type); b.Add(0); b.Add(1);
            return b.ToArray();
        }

        static int SkipName(byte[] m, int p)
        {
            while (m[p] != 0) { if ((m[p] & 0xc0) == 0xc0) return p + 2; p += m[p] + 1; }
            return p + 1;
        }

        public static string Question(byte[] m, out int type, out int end)
        {
            var sb = new StringBuilder(); int p = 12;
            while (m[p] != 0)
            {
                if (m[p] > 63) throw new FormatException();
                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.ASCII.GetString(m, p + 1, m[p])); p += m[p] + 1;
            }
            p++; type = m[p] << 8 | m[p + 1]; end = p + 4;
            if (end > m.Length) throw new FormatException();
            return sb.ToString().ToLowerInvariant();
        }

        public static DnsReply Parse(byte[] m)
        {
            var r = new DnsReply();
            try
            {
                if (m.Length < 12 || (m[2] & 0x80) == 0) return r;
                r.Rcode = m[3] & 15; int qd = m[4] << 8 | m[5], an = m[6] << 8 | m[7], p = 12, ttl = int.MaxValue;
                for (int i = 0; i < qd; i++) p = SkipName(m, p) + 4;
                for (int i = 0; i < an; i++)
                {
                    p = SkipName(m, p); int type = m[p] << 8 | m[p + 1];
                    int t = (m[p + 4] & 0x7f) << 24 | m[p + 5] << 16 | m[p + 6] << 8 | m[p + 7], len = m[p + 8] << 8 | m[p + 9]; p += 10;
                    if (type == 1 && len == 4) { r.A.Add(new IPAddress(new[] { m[p], m[p + 1], m[p + 2], m[p + 3] })); ttl = Math.Min(ttl, t); }
                    p += len;
                }
                if (ttl != int.MaxValue) r.Ttl = ttl;
                r.Answered = true;
            }
            catch (IndexOutOfRangeException) { r.Answered = false; }
            return r;
        }

        public static DnsReply Udp(string name, IPAddress server, int port, int timeoutMs)
        {
            var q = Query(name, 1);
            try
            {
                using (var s = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
                {
                    s.ReceiveTimeout = timeoutMs; s.Connect(new IPEndPoint(server, port)); s.Send(q);
                    var buf = new byte[4096]; int n = s.Receive(buf); Array.Resize(ref buf, n);
                    if (n < 12 || buf[0] != q[0] || buf[1] != q[1]) return new DnsReply();
                    return Parse(buf);
                }
            }
            catch (SocketException) { return new DnsReply(); }
        }

        public static DnsReply Doh(string name, string host, int timeoutMs)
        {
            try
            {
                var q = Query(name, 1); q[0] = 0; q[1] = 0;
                var b64 = Convert.ToBase64String(q).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                var rq = (HttpWebRequest)WebRequest.Create("https://" + host + "/dns-query?dns=" + b64);
                rq.Accept = "application/dns-message"; rq.Proxy = null; rq.Timeout = timeoutMs; rq.ReadWriteTimeout = timeoutMs;
                using (var rs = rq.GetResponse())
                using (var st = rs.GetResponseStream())
                using (var ms = new MemoryStream()) { st.CopyTo(ms); return Parse(ms.ToArray()); }
            }
            catch (WebException) { return new DnsReply(); }
            catch (IOException) { return new DnsReply(); }
        }
    }

    // Finds the genuine address of a name, going around a lying DNS server.
    public class Resolver
    {
        // Encrypted lookups first, then servers on unusual ports, plain DNS last.
        public static readonly string[] Upstreams = { "doh:1.1.1.1", "doh:8.8.8.8", "udp:9.9.9.9:9953", "udp:77.88.8.8:1253", "udp:208.67.222.222:5353", "udp:1.1.1.1:53", "udp:8.8.8.8:53" };
        class Entry { public List<IPAddress> A; public DateTime Until; }
        readonly Dictionary<string, Entry> _cache = new Dictionary<string, Entry>();
        int _best;
        public string Best { get { return Upstreams[_best]; } }

        // Addresses known to belong to Turkish block pages or family filters, plus anything that is not public.
        public static bool IsFake(IPAddress ip)
        {
            var b = ip.GetAddressBytes(); if (b.Length != 4) return true;
            if (b[0] == 195 && b[1] == 175 && b[2] == 254) return true;
            if (IsFamilyFilter(ip)) return true;
            return b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && (b[1] & 0xf0) == 16) || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && (b[1] & 0xc0) == 64);
        }

        public static bool IsFamilyFilter(IPAddress ip)
        {
            var b = ip.GetAddressBytes(); return b.Length == 4 && b[0] == 193 && b[1] == 192 && b[2] == 98 && b[3] >= 41 && b[3] <= 49;
        }

        public static DnsReply Ask(string up, string name, int timeoutMs)
        {
            var p = up.Split(':');
            return p[0] == "doh" ? DnsWire.Doh(name, p[1], timeoutMs) : DnsWire.Udp(name, IPAddress.Parse(p[1]), int.Parse(p[2]), timeoutMs);
        }

        public List<IPAddress> Lookup(string name)
        {
            Entry e;
            lock (_cache) { if (_cache.TryGetValue(name, out e) && e.Until > DateTime.UtcNow) return e.A; }
            int start = _best;
            for (int i = 0; i < Upstreams.Length; i++)
            {
                int u = (start + i) % Upstreams.Length;
                var r = Ask(Upstreams[u], name, 3000);
                if (!r.Answered || r.A.Exists(IsFake) || (r.Rcode != 0 && r.Rcode != 3)) continue;
                _best = u;
                var n = new Entry { A = r.A, Until = DateTime.UtcNow.AddSeconds(Math.Max(60, Math.Min(r.Ttl, 1800))) };
                lock (_cache) { if (_cache.Count > 2000) _cache.Clear(); _cache[name] = n; }
                return r.A;
            }
            // Better an old address than none when every resolver is briefly unreachable.
            return e != null ? e.A : new List<IPAddress>();
        }
    }
}
