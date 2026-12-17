using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DiscordFixer
{
    // Local helper that only ever handles Discord names:
    //  - answers Discord DNS lookups (Windows sends it nothing else, through a per-domain rule)
    //  - passes Discord connections on to the real server, sending the greeting in a shape the filter misses.
    // Encryption is untouched: it stays between the Discord app and Discord's servers.
    public class Relay : IDisposable
    {
        public static readonly IPAddress Local = IPAddress.Parse("127.77.0.1");
        public static readonly int[] MediaPorts = { 2053, 2083, 2087, 2096, 8443 };

        readonly Func<string, List<IPAddress>> _lookup;
        readonly bool _relay, _media;
        readonly List<Socket> _open = new List<Socket>();
        readonly Dictionary<string, Shape> _perHost = new Dictionary<string, Shape>();
        readonly Dictionary<string, HashSet<Shape>> _failed = new Dictionary<string, HashSet<Shape>>();
        Shape _best;
        volatile bool _stop;
        public int UpstreamPort = 0;      // tests only: force the port on the far side
        public int ReplyTimeoutMs = 5000;

        // shape == null means the filter only lies about DNS, so connections go straight to Discord.
        public Relay(Func<string, List<IPAddress>> lookup, Shape? shape, bool media)
        {
            _lookup = lookup; _relay = shape.HasValue; _best = shape.GetValueOrDefault(); _media = media;
        }

        public void Start()
        {
            StartDns(Local, 53);
            if (!_relay) return;
            Listen(Local, 443);
            if (_media) foreach (var p in MediaPorts) Listen(Local, p);
        }

        public int StartDns(IPAddress ip, int port)
        {
            var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.IOControl(unchecked((int)0x9800000C), new byte[4], null); // ignore "port unreachable" from clients that left
            s.Bind(new IPEndPoint(ip, port)); _open.Add(s);
            new Thread(() => DnsLoop(s)) { IsBackground = true }.Start();
            return ((IPEndPoint)s.LocalEndPoint).Port;
        }

        void DnsLoop(Socket s)
        {
            var buf = new byte[4096];
            while (!_stop)
            {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0); byte[] q;
                try { int n = s.ReceiveFrom(buf, ref from); q = new byte[n]; Buffer.BlockCopy(buf, 0, q, 0, n); }
                catch (ObjectDisposedException) { return; }
                catch (SocketException) { if (_stop) return; Thread.Sleep(20); continue; }
                var to = from;
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try { var a = Answer(q); if (a != null) s.SendTo(a, to); }
                    catch (SocketException) { }
                    catch (ObjectDisposedException) { }
                    catch (IndexOutOfRangeException) { }
                    catch (FormatException) { }
                    catch (ArgumentException) { }
                });
            }
        }

        public byte[] Answer(byte[] q)
        {
            if (q.Length < 17 || (q[2] & 0x80) != 0) return null;
            int type, end; var name = DnsWire.Question(q, out type, out end);
            var ips = new List<IPAddress>(); int rcode = 0; const byte ttl = 60;
            if (!Names.IsDiscord(name)) rcode = 5;
            else if (type == 1)
            {
                if (_relay && (_media || !Names.IsMedia(name))) ips.Add(Local);
                else { ips = _lookup(name); if (ips.Count == 0) rcode = 2; }
            }
            // Other types (IPv6, HTTPS hints) get an empty answer so that no path around the relay is advertised.
            var r = new List<byte> { q[0], q[1], (byte)(0x80 | (q[2] & 1)), (byte)(0x80 | rcode), 0, 1, 0, (byte)ips.Count, 0, 0, 0, 0 };
            for (int i = 12; i < end; i++) r.Add(q[i]);
            foreach (var ip in ips) { r.AddRange(new byte[] { 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, ttl, 0, 4 }); r.AddRange(ip.GetAddressBytes()); }
            return r.ToArray();
        }

        public int Listen(IPAddress ip, int port)
        {
            var l = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            l.ExclusiveAddressUse = true; l.Bind(new IPEndPoint(ip, port)); l.Listen(200); _open.Add(l);
            int actual = ((IPEndPoint)l.LocalEndPoint).Port;
            new Thread(() =>
            {
                while (!_stop)
                {
                    Socket c;
                    try { c = l.Accept(); }
                    catch (ObjectDisposedException) { return; }
                    catch (SocketException) { if (_stop) return; Thread.Sleep(20); continue; }
                    new Thread(() => Handle(c, UpstreamPort > 0 ? UpstreamPort : actual), 256 * 1024) { IsBackground = true }.Start();
                }
            }) { IsBackground = true }.Start();
            return actual;
        }

        static void ReadFull(Socket s, byte[] b, int len)
        {
            int off = 0;
            while (off < len) { int n = s.Receive(b, off, len - off, SocketFlags.None); if (n <= 0) throw new SocketException((int)SocketError.ConnectionReset); off += n; }
        }

        // Reads the client's whole greeting, which may span several TLS records.
        static byte[] ReadHello(Socket c)
        {
            var h = new List<byte>();
            while (true)
            {
                var hd = new byte[5]; ReadFull(c, hd, 5);
                int len = hd[3] << 8 | hd[4];
                if (hd[0] != 22 || len == 0 || len > 16384 || h.Count > 65536) return null;
                var b = new byte[len]; ReadFull(c, b, len); h.AddRange(b);
                if (h.Count < 4) continue;
                int need = 4 + (h[1] << 16 | h[2] << 8 | h[3]);
                if (h.Count == need) return h.ToArray();
                if (h.Count > need) return null;
            }
        }

        IEnumerable<Shape> Order(string host)
        {
            var l = new List<Shape>();
            lock (_perHost)
            {
                Shape first; if (_perHost.TryGetValue(host, out first)) l.Add(first);
                l.Add(_best); foreach (Shape s in Enum.GetValues(typeof(Shape))) l.Add(s);
                HashSet<Shape> bad; if (!_failed.TryGetValue(host, out bad)) bad = new HashSet<Shape>();
                return l.Distinct().OrderBy(s => bad.Contains(s) ? 1 : 0).ToList(); // stable: failed ones go last
            }
        }

        // The filter let the greeting pass but cut the reply. Too late for this connection, so
        // make the next one (apps retry by themselves) use another shape.
        void Demote(string host, Shape s)
        {
            lock (_perHost)
            {
                HashSet<Shape> bad; if (!_failed.TryGetValue(host, out bad)) { if (_failed.Count > 1000) _failed.Clear(); _failed[host] = bad = new HashSet<Shape>(); }
                bad.Add(s); if (bad.Count >= Enum.GetValues(typeof(Shape)).Length) bad.Clear();
                _perHost.Remove(host);
            }
        }

        void Handle(Socket client, int port)
        {
            Socket up = null;
            try
            {
                client.NoDelay = true; client.ReceiveTimeout = 15000;
                var hello = ReadHello(client); if (hello == null) return;
                int at; var host = Hello.Sni(hello, out at);
                if (host == null || !Names.IsDiscord(host)) return;
                var ips = _lookup(host); if (ips.Count == 0) return;
                var buf = new byte[16384]; int got = 0; var used = Shape.Plain;
                // The greeting is kept, so when the filter cuts one shape the next is tried on a new
                // connection and the app never notices. This keeps working if the provider changes its filter.
                foreach (var shape in Order(host))
                {
                    up = ConnectAny(ips, port); got = 0;
                    try
                    {
                        up.ReceiveTimeout = ReplyTimeoutMs; Hello.Send(up, hello, shape); got = up.Receive(buf);
                        // An alert can mean this server dislikes the shape; another one may be fine.
                        if (got > 0 && buf[0] != 21) { used = shape; break; }
                    }
                    catch (SocketException) { }
                    up.Close(); up = null;
                }
                if (up == null) return;
                client.Send(buf, 0, got, SocketFlags.None);
                client.ReceiveTimeout = 0; up.ReceiveTimeout = 0;
                var far = up; long sent = 0;
                var t = Task.Factory.StartNew(() => Pump(client, far, n => { if (Interlocked.Add(ref sent, n) == n) Remember(host, used); }), TaskCreationOptions.LongRunning);
                Pump(up, client, null);
                // A client only speaks again once it has the server's whole reply. Silence means the reply was cut.
                if (Interlocked.Read(ref sent) == 0 && !_stop) Demote(host, used);
                t.Wait(TimeSpan.FromSeconds(30));
            }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            catch (AggregateException) { }
            finally { client.Close(); if (up != null) up.Close(); }
        }

        void Remember(string host, Shape s)
        {
            lock (_perHost)
            {
                if (_perHost.Count > 1000) _perHost.Clear();
                _perHost[host] = s;
                if (host == "discord.com" || host == "gateway.discord.gg") _best = s;
            }
        }

        static Socket ConnectAny(List<IPAddress> ips, int port)
        {
            for (int i = 0; ; i++)
            {
                try { return TlsProbe.Connect(ips[i], port, 5000); }
                catch (SocketException) { if (i + 1 >= ips.Count || i >= 2) throw; }
            }
        }

        static void Pump(Socket from, Socket to, Action<int> onData)
        {
            var b = new byte[32768];
            try
            {
                while (true)
                {
                    int n = from.Receive(b); if (n <= 0) break;
                    if (onData != null) onData(n);
                    int o = 0; while (o < n) o += to.Send(b, o, n - o, SocketFlags.None);
                }
                to.Shutdown(SocketShutdown.Send);
            }
            catch (SocketException) { from.Close(); to.Close(); }
            catch (ObjectDisposedException) { }
        }

        public void Dispose() { _stop = true; foreach (var s in _open) s.Close(); }
    }
}
