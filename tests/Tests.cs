using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace DiscordFixer
{
    // Stands in for a provider's filter in front of a Discord server, on this PC only.
    class FakeFilter : IDisposable
    {
        public enum Kind { Open, WholeNameReset, WholeNameDrop, ReassembleTcp, ReassembleAll, CutsReply }
        readonly Socket _l; readonly Kind _k; public readonly int Port; public int Cut, Served;
        public FakeFilter(Kind k)
        {
            _k = k; _l = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            _l.Bind(new IPEndPoint(IPAddress.Loopback, 0)); _l.Listen(50); Port = ((IPEndPoint)_l.LocalEndPoint).Port;
            new Thread(() => { while (true) { Socket c; try { c = _l.Accept(); } catch (SocketException) { return; } catch (ObjectDisposedException) { return; } new Thread(() => Serve(c)) { IsBackground = true }.Start(); } }) { IsBackground = true }.Start();
        }
        static bool Has(IEnumerable<byte> d) { return Encoding.GetEncoding(28591).GetString(d.ToArray()).Contains("discord"); }
        void Serve(Socket c)
        {
            try
            {
                var all = new List<byte>(); var b = new byte[8192]; c.ReceiveTimeout = 400; bool seen = false;
                while (true)
                {
                    int n; try { n = c.Receive(b); } catch (SocketException) { break; }
                    if (n == 0) break;
                    var part = b.Take(n).ToArray(); all.AddRange(part);
                    if ((_k == Kind.WholeNameReset || _k == Kind.WholeNameDrop) && Has(part)) seen = true;
                }
                if (_k == Kind.ReassembleTcp && Has(all)) seen = true;
                if (_k == Kind.ReassembleAll) { var m = new List<byte>(); for (int p = 0; p + 5 <= all.Count;) { int len = all[p + 3] << 8 | all[p + 4]; m.AddRange(all.Skip(p + 5).Take(len)); p += 5 + len; } seen = Has(m); }
                if (seen) { Interlocked.Increment(ref Cut); if (_k == Kind.WholeNameDrop) Thread.Sleep(3000); else c.LingerState = new LingerOption(true, 0); return; }
                // Second stage: a record-split greeting passes, but the reply is cut after its first bytes.
                if (_k == Kind.CutsReply && all.Count > 5 && (all[3] << 8 | all[4]) < 150) { Interlocked.Increment(ref Cut); c.Send(new byte[] { 22, 3, 3, 0, 4, 2 }); Thread.Sleep(100); c.LingerState = new LingerOption(true, 0); return; }
                Interlocked.Increment(ref Served);
                c.Send(new byte[] { 22, 3, 3, 0, 4, 2, 0, 0, 0 }); c.ReceiveTimeout = 3000;
                int k = c.Receive(b); c.Send(b, k, SocketFlags.None); // then echo, to prove data passes both ways
            }
            catch (SocketException) { }
            finally { c.Close(); }
        }
        public void Dispose() { _l.Close(); }
    }

    static class Tests
    {
        static int _bad, _n;
        static void Is(string what, object got, object want) { _n++; bool ok = Equals(got, want); if (!ok) _bad++; Console.WriteLine((ok ? "ok    " : "FAIL  ") + what + (ok ? "" : "   got " + got + ", wanted " + want)); }
        static Facts F(Action<Facts> set) { var f = new Facts(); set(f); return f; }
        static void V(string what, Verdict want, Action<Facts> set) { Is("diagnosis: " + what, Brain.Decide(F(set)), want); }
        static List<IPAddress> Ips(params string[] s) { return s.Select(IPAddress.Parse).ToList(); }
        static readonly Action<Facts> Sni = f => { f.BlockedNames.Add("discord.com"); f.DiscordTls = Hit.Reset; };

        static void Main()
        {
            V("cable unplugged", Verdict.NoInternet, f => f.Internet = false);
            V("cafe Wi-Fi sign-in page", Verdict.Portal, f => { f.Internet = false; f.Portal = true; });
            V("Discord fine", Verdict.NotBlocked, f => f.WorksAlready = true);
            V("Discord down, line fine", Verdict.Outage, f => { f.WorksAlready = true; f.Outage = true; });
            V("company PC is never bypassed", Verdict.Managed, f => { f.Managed = true; f.Dns = DnsState.BlockPage; Sni(f); });
            V("all DNS routes blocked", Verdict.NoCleanDns, f => f.CleanDns = false);
            V("addresses blocked", Verdict.IpBlocked, f => f.TcpDiscord = false);
            V("DNS block only", Verdict.DnsOnly, f => f.Dns = DnsState.BlockPage);
            V("name reset, record split passes (this PC)", Verdict.Relay, f => { f.Dns = DnsState.BlockPage; Sni(f); f.Working.Add(Shape.Record); });
            V("nothing ordinary passes", Verdict.Driver, f => { Sni(f); });
            V("every name fails, so not the Discord block", Verdict.UnstableLine, f => { Sni(f); f.ControlTls = false; });
            V("antivirus opens HTTPS", Verdict.CertInspection, f => f.Inspector = "CN=Some Antivirus");

            var real = Ips("162.159.137.232", "162.159.128.233");
            Is("dns: block page", Diagnoser.ClassifyDns(Ips("195.175.254.2"), real), DnsState.BlockPage);
            Is("dns: TurkNet family filter", Diagnoser.ClassifyDns(Ips("193.192.98.45"), real), DnsState.FamilyFilter);
            Is("dns: router answers itself", Diagnoser.ClassifyDns(Ips("192.168.1.1"), real), DnsState.Fake);
            Is("dns: unknown false address", Diagnoser.ClassifyDns(Ips("8.8.4.4"), real), DnsState.Fake);
            Is("dns: other genuine address", Diagnoser.ClassifyDns(Ips("162.159.135.232"), real), DnsState.Good);
            Is("dns: nothing", Diagnoser.ClassifyDns(Ips(), real), DnsState.NoAnswer);

            Is("dns: one lying server among good ones is enough", Diagnoser.Worst(new[] { DnsState.Good, DnsState.NoAnswer, DnsState.BlockPage }), DnsState.BlockPage);
            Is("dns: a silent server does not matter if another answers", Diagnoser.Worst(new[] { DnsState.NoAnswer, DnsState.Good }), DnsState.Good);

            var p1 = Brain.DriverPlans(F(f => { f.TriggerTtl = 6; f.ServerTtl = 12; }));
            Is("plans: measured TTL goes first", p1[0].EndsWith("--set-ttl 6"), true);
            Is("plans: no decoy that would reach Discord", Brain.DriverPlans(F(f => { f.TriggerTtl = 12; f.ServerTtl = 12; })).Any(x => x.Contains("12")), false);
            foreach (var bat in new[] { "-5 --set-ttl 5", "--set-ttl 3", "-5", "-9" }) Is("plans: include the .bat setting " + bat, p1.Contains(bat), true);

            const string hosts = "127.0.0.1 localhost\r\n  0.0.0.0\tdiscord.com # x\r\n# 1.2.3.4 discord.gg\r\n1.2.3.4 example.com\r\n";
            var off = Fixer.CommentHosts(hosts);
            Is("hosts: only the active Discord line changes", off, hosts.Replace("  0.0.0.0\tdiscord", "# DiscordFixer:   0.0.0.0\tdiscord"));
            Is("hosts: running twice changes nothing more", Fixer.CommentHosts(off), off);
            Is("hosts: undo gives the original back", Fixer.RestoreHosts(off), hosts);
            Is("proxy: dead one found", Fixer.DeadProxy("127.0.0.1:9"), true);
            using (var live = new FakeFilter(FakeFilter.Kind.Open)) Is("proxy: live one left alone", Fixer.DeadProxy("http=127.0.0.1:" + live.Port), false);

            Is("names: subdomain", Names.IsDiscord("gateway-us-east1-b.discord.gg"), true);
            Is("names: lookalike refused", Names.IsDiscord("notdiscord.com"), false);

            int at; var h = Hello.Build("updates.discord.com"); Is("greeting: name is found", Hello.Sni(h, out at), "updates.discord.com");

            RelayCase("reset on the whole name", FakeFilter.Kind.WholeNameReset, Shape.Plain, true);
            RelayCase("silent drop on the whole name", FakeFilter.Kind.WholeNameDrop, Shape.Plain, true);
            RelayCase("filter that rebuilds TCP", FakeFilter.Kind.ReassembleTcp, Shape.SplitName, true);
            RelayCase("filter that rebuilds everything", FakeFilter.Kind.ReassembleAll, Shape.Record, false);
            RelayCase("no filter", FakeFilter.Kind.Open, Shape.Record, true);
            using (var srv = new FakeFilter(FakeFilter.Kind.CutsReply)) using (var r = new Relay(n => Ips("127.0.0.1"), Shape.Record, false) { UpstreamPort = srv.Port, ReplyTimeoutMs = 1200 })
            {
                int port = r.Listen(IPAddress.Loopback, 0);
                Is("relay: reply cut halfway, first try fails", Talk(port), false); Thread.Sleep(300);
                Is("relay: reply cut halfway, next try uses another shape", Talk(port), true);
            }

            using (var r = new Relay(n => real, Shape.Record, false))
            {
                int port = r.StartDns(IPAddress.Loopback, 0);
                Func<string, string> ask = n => string.Join(",", DnsWire.Udp(n, IPAddress.Loopback, port, 2000).A);
                Is("helper dns: Discord goes to the relay", ask("discord.com"), "127.77.0.1");
                Is("helper dns: voice names get the real address", ask("x.discord.media"), "162.159.137.232,162.159.128.233");
                Is("helper dns: refuses everything else", DnsWire.Udp("example.com", IPAddress.Loopback, port, 2000).Rcode, 5);
                Is("helper dns: garbage is ignored", r.Answer(new byte[] { 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1 }) != null, true);
            }
            Console.WriteLine(_n - _bad + " of " + _n + " passed"); Environment.Exit(_bad == 0 ? 0 : 1);
        }

        // One client connection: greeting, full reply, then data there and back.
        static bool Talk(int port)
        {
            try
            {
                using (var c = TlsProbe.Connect(IPAddress.Loopback, port, 2000))
                {
                    c.ReceiveTimeout = 15000; Hello.Send(c, Hello.Build("gateway.discord.gg"), Shape.Plain);
                    var b = new byte[100]; int n = 0; while (n < 9) { int k = c.Receive(b, n, 9 - n, SocketFlags.None); if (k <= 0) return false; n += k; }
                    c.Send(new byte[] { 1, 2, 3 }); return c.Receive(b) == 3 && b[2] == 3;
                }
            }
            catch (SocketException) { return false; }
        }

        // The relay starts with the given shape and must find its own way past the filter.
        static void RelayCase(string what, FakeFilter.Kind kind, Shape start, bool shouldPass)
        {
            using (var srv = new FakeFilter(kind)) using (var r = new Relay(n => Ips("127.0.0.1"), start, false) { UpstreamPort = srv.Port, ReplyTimeoutMs = 1200 })
            {
                int port = r.Listen(IPAddress.Loopback, 0); bool ok = false; int firstCuts = 0;
                for (int round = 0; round < 2; round++)
                {
                    ok = Talk(port);
                    if (round == 0) firstCuts = srv.Cut;
                }
                Is("relay: " + what, ok, shouldPass);
                if (shouldPass) Is("relay: " + what + ", remembered next time", srv.Cut, firstCuts);
            }
        }
    }
}
