using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace DiscordFixer
{
    public enum Hit { Ok, Alert, Reset, Timeout, Closed, ConnectFail, ConnectTimeout, NotTls }

    // Ways of sending the TLS greeting (ClientHello). Every one uses ordinary sockets, so the
    // technique that passes the test is the very technique the relay then uses.
    public enum Shape { Plain, Early, EarlyRecord, Oob, Record, SplitName, Disorder }

    public class TlsResult
    {
        public Hit Hit; public int ConnectMs; public int ReplyMs;
        // An alert is still an answer from the real server: the name got past the filter.
        public bool Passed { get { return Hit == Hit.Ok || Hit == Hit.Alert; } }
        public override string ToString() { return Hit + " (" + ConnectMs + "/" + ReplyMs + " ms)"; }
    }

    public static class Hello
    {
        static readonly Random Rng = new Random();

        static void U16(List<byte> b, int v) { b.Add((byte)(v >> 8)); b.Add((byte)v); }
        static void Ext(List<byte> b, int type, byte[] body) { U16(b, type); U16(b, body.Length); b.AddRange(body); }

        // Builds a TLS 1.3/1.2 ClientHello handshake message (without the record header).
        public static byte[] Build(string sni, bool tls12 = false)
        {
            var rnd = new byte[96]; lock (Rng) Rng.NextBytes(rnd);
            var ext = new List<byte>();
            if (sni != null)
            {
                var n = Encoding.ASCII.GetBytes(sni); var s = new List<byte>();
                U16(s, n.Length + 3); s.Add(0); U16(s, n.Length); s.AddRange(n);
                Ext(ext, 0, s.ToArray());
            }
            Ext(ext, 10, new byte[] { 0, 4, 0, 0x1d, 0, 0x17 });
            Ext(ext, 11, new byte[] { 1, 0 });
            Ext(ext, 13, new byte[] { 0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1 });
            Ext(ext, 16, new byte[] { 0, 9, 8, 104, 116, 116, 112, 47, 49, 46, 49 });
            if (!tls12)
            {
            Ext(ext, 43, new byte[] { 4, 3, 4, 3, 3 });
            var ks = new List<byte>(); U16(ks, 36); U16(ks, 0x1d); U16(ks, 32);
            for (int i = 64; i < 96; i++) ks.Add(rnd[i]);
            Ext(ext, 51, ks.ToArray());
            }
            var b = new List<byte>(); U16(b, 0x0303);
            for (int i = 0; i < 32; i++) b.Add(rnd[i]);
            b.Add(32); for (int i = 32; i < 64; i++) b.Add(rnd[i]);
            int[] cs = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8 };
            U16(b, cs.Length * 2); foreach (var c in cs) U16(b, c);
            b.Add(1); b.Add(0);
            U16(b, ext.Count); b.AddRange(ext);
            var hs = new List<byte>(); hs.Add(1); hs.Add(0); U16(hs, b.Count); hs.AddRange(b);
            return hs.ToArray();
        }

        // Finds the server name inside a handshake message. Returns null when there is none.
        public static string Sni(byte[] h, out int offset)
        {
            offset = -1;
            try
            {
                if (h[0] != 1) return null;
                int p = 4 + 2 + 32;
                p += 1 + h[p];
                p += 2 + (h[p] << 8 | h[p + 1]);
                p += 1 + h[p];
                int end = p + 2 + (h[p] << 8 | h[p + 1]); p += 2;
                while (p + 4 <= end)
                {
                    int type = h[p] << 8 | h[p + 1], len = h[p + 2] << 8 | h[p + 3]; p += 4;
                    if (type == 0)
                    {
                        int n = h[p + 3] << 8 | h[p + 4]; offset = p + 5;
                        return Encoding.ASCII.GetString(h, offset, n).ToLowerInvariant();
                    }
                    p += len;
                }
            }
            catch (IndexOutOfRangeException) { }
            catch (ArgumentException) { }
            offset = -1; return null;
        }

        static void Record(List<byte> o, byte[] d, int off, int len)
        {
            o.Add(22); o.Add(3); o.Add(1); o.Add((byte)(len >> 8)); o.Add((byte)len);
            for (int i = 0; i < len; i++) o.Add(d[off + i]);
        }

        // Sends the handshake message in the chosen shape.
        public static void Send(Socket s, byte[] h, Shape shape)
        {
            int at; var name = Sni(h, out at);
            int cut = name == null ? Math.Min(40, h.Length / 2) : at + name.Length / 2;
            var o = new List<byte>();
            if (shape == Shape.Record || shape == Shape.EarlyRecord) { Record(o, h, 0, cut); Record(o, h, cut, h.Length - cut); }
            else Record(o, h, 0, h.Length);
            var d = o.ToArray(); int c = cut + 5;
            s.NoDelay = true;
            switch (shape)
            {
                case Shape.Early:
                case Shape.EarlyRecord:
                    All(s, d, 0, 2); Thread.Sleep(20); All(s, d, 2, d.Length - 2); break;
                case Shape.SplitName:
                    All(s, d, 0, c); Thread.Sleep(20); All(s, d, c, d.Length - c); break;
                case Shape.Oob:
                    All(s, d, 0, c); s.Send(new byte[] { 97 }, SocketFlags.OutOfBand); All(s, d, c, d.Length - c); break;
                case Shape.Disorder:
                    // The first half expires after one hop; Windows resends it later with a normal TTL,
                    // so the filter sees the halves in the wrong order.
                    int old = (int)s.GetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive);
                    s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, 1);
                    All(s, d, 0, c); Thread.Sleep(5);
                    s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, old);
                    All(s, d, c, d.Length - c); break;
                default: All(s, d, 0, d.Length); break;
            }
        }

        static void All(Socket s, byte[] d, int off, int len)
        {
            while (len > 0) { int n = s.Send(d, off, len, SocketFlags.None); off += n; len -= n; }
        }
    }

    public static class TlsProbe
    {
        // Reads the server's entire first reply. Some filters let the greeting through and cut the reply, so
        // the first bytes alone prove nothing. TLS 1.2 is used because the server's certificate is readable
        // there, which makes it the harder case, and no session is ever resumed, as that would skip it.
        public static Hit Full(IPAddress ip, int port, string host, Shape shape, int timeoutMs)
        {
            try
            {
                using (var s = Connect(ip, port, timeoutMs))
                {
                    s.ReceiveTimeout = timeoutMs; Hello.Send(s, Hello.Build(host, true), shape);
                    var msgs = new List<byte>(); int p = 0; var hd = new byte[5];
                    while (true)
                    {
                        if (!Fill(s, hd, 5)) return Hit.Closed;
                        if (hd[0] == 21) return Hit.Alert;
                        var body = new byte[hd[3] << 8 | hd[4]];
                        if (hd[0] != 22 || body.Length > 18432) return Hit.NotTls;
                        if (!Fill(s, body, body.Length)) return Hit.Closed;
                        msgs.AddRange(body);
                        while (msgs.Count >= p + 4)
                        {
                            int len = msgs[p + 1] << 16 | msgs[p + 2] << 8 | msgs[p + 3];
                            if (msgs.Count < p + 4 + len) break;
                            if (msgs[p] == 14) return Hit.Ok; // ServerHelloDone: nothing was cut
                            p += 4 + len;
                        }
                        if (msgs.Count > 200000) return Hit.NotTls;
                    }
                }
            }
            catch (SocketException e) { return e.SocketErrorCode == SocketError.TimedOut ? Hit.Timeout : Hit.Reset; }
        }

        static bool Fill(Socket s, byte[] b, int len)
        {
            int o = 0; while (o < len) { int n = s.Receive(b, o, len - o, SocketFlags.None); if (n <= 0) return false; o += n; }
            return true;
        }
        public static Socket Connect(IPAddress ip, int port, int timeoutMs)
        {
            var s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                var ar = s.BeginConnect(new IPEndPoint(ip, port), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) throw new SocketException((int)SocketError.TimedOut);
                s.EndConnect(ar); s.NoDelay = true; return s;
            }
            catch { s.Close(); throw; }
        }

        public static TlsResult Run(IPAddress ip, int port, string sni, Shape shape, int ttl, int timeoutMs)
        {
            var res = new TlsResult(); var sw = Stopwatch.StartNew(); Socket s;
            try { s = Connect(ip, port, timeoutMs); }
            catch (SocketException e)
            {
                res.Hit = e.SocketErrorCode == SocketError.TimedOut ? Hit.ConnectTimeout : Hit.ConnectFail;
                res.ConnectMs = (int)sw.ElapsedMilliseconds; return res;
            }
            using (s)
            {
                res.ConnectMs = (int)sw.ElapsedMilliseconds;
                try
                {
                    if (ttl > 0) s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, ttl);
                    s.ReceiveTimeout = timeoutMs; sw.Restart();
                    Hello.Send(s, Hello.Build(sni), shape);
                    var buf = new byte[2048]; int n = s.Receive(buf);
                    res.Hit = n <= 0 ? Hit.Closed : buf[0] == 22 ? Hit.Ok : buf[0] == 21 ? Hit.Alert : Hit.NotTls;
                }
                catch (SocketException e) { res.Hit = e.SocketErrorCode == SocketError.TimedOut ? Hit.Timeout : Hit.Reset; }
                res.ReplyMs = (int)sw.ElapsedMilliseconds;
            }
            return res;
        }
    }
}
