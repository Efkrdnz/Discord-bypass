using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;

namespace DiscordFixer
{
    public enum DnsState { Good, BlockPage, FamilyFilter, Fake, NoAnswer }
    public enum Verdict { NoInternet, Portal, Managed, NotBlocked, Outage, NoCleanDns, IpBlocked, CertInspection, UnstableLine, DnsOnly, Relay, Driver }

    // Everything measured, with no conclusions drawn. Decide() turns it into one verdict,
    // so the reasoning can be tested without a blocked connection.
    public class Facts
    {
        public bool Internet = true, Portal, Managed, WorksAlready, Outage, CleanDns = true, TcpDiscord = true, TcpControl = true, ControlTls = true, Udp = true, MediaBlocked, Port53Hijacked;
        public DnsState Dns = DnsState.Good;
        public Hit DiscordTls = Hit.Ok;
        public List<string> BlockedNames = new List<string>();
        public List<Shape> Working = new List<Shape>();
        public string Inspector;          // who signed Discord's certificate, when it was not a public authority
        public int TriggerTtl, ServerTtl; // lowest TTL that makes the filter react / that reaches the server
    }

    public static class Brain
    {
        public static Verdict Decide(Facts f)
        {
            if (f.Portal) return Verdict.Portal;
            if (!f.Internet) return Verdict.NoInternet;
            if (f.WorksAlready) return f.Outage ? Verdict.Outage : Verdict.NotBlocked;
            if (f.Managed) return Verdict.Managed;
            if (!f.CleanDns) return Verdict.NoCleanDns;
            if (!f.TcpDiscord) return f.TcpControl ? Verdict.IpBlocked : Verdict.NoInternet;
            if (f.BlockedNames.Count == 0)
            {
                if (f.Inspector != null) return Verdict.CertInspection;
                if (f.Dns != DnsState.Good) return Verdict.DnsOnly;
                return f.Outage ? Verdict.Outage : Verdict.DnsOnly; // looks clean yet fails: verified DNS is the mildest thing to try
            }
            // Harmless names fail on the same server too, so the name is not what triggers it.
            if (!f.ControlTls) return Verdict.UnstableLine;
            return f.Working.Count > 0 ? Verdict.Relay : Verdict.Driver;
        }

        // GoodbyeDPI settings, best guess first. Covers every .bat in GoodbyeDPI-Turkey plus measured values.
        public static List<string> DriverPlans(Facts f)
        {
            var l = new List<string>();
            if (f.TriggerTtl > 0 && (f.ServerTtl == 0 || f.TriggerTtl < f.ServerTtl))
            {
                // The decoy must be seen by the filter and must die before reaching Discord.
                l.Add("-f 2 -e 2 --reverse-frag --native-frag --set-ttl " + f.TriggerTtl);
                l.Add("--set-ttl " + f.TriggerTtl);
            }
            l.AddRange(new[] { "-5", "-6", "-5 --set-ttl 5", "-9", "-3 --set-ttl 3", "--set-ttl 3", "-7", "-8", "-3 --set-ttl 4", "--set-ttl 6", "--set-ttl 8", "-2", "-1", "-4" });
            return l.Distinct().ToList();
        }
    }

    public static class Net
    {
        public static bool Tcp(string ip, int port, int ms)
        {
            try { using (TlsProbe.Connect(IPAddress.Parse(ip), port, ms)) return true; } catch (SocketException) { return false; }
        }

        public class Page { public int Status; public string Body = "", Type = "", Error; public DateTime? Date; }

        public static Page Get(string url, bool direct, int ms)
        {
            var p = new Page(); HttpWebResponse rs = null;
            try
            {
                var rq = (HttpWebRequest)WebRequest.Create(url);
                rq.Timeout = ms; rq.ReadWriteTimeout = ms; rq.AllowAutoRedirect = false; rq.KeepAlive = false; rq.UserAgent = "Mozilla/5.0 DiscordFixer";
                if (direct) rq.Proxy = null;
                try { rs = (HttpWebResponse)rq.GetResponse(); }
                catch (WebException e) { rs = e.Response as HttpWebResponse; if (rs == null) { p.Error = e.Status.ToString(); return p; } }
                p.Status = (int)rs.StatusCode; p.Type = rs.ContentType ?? "";
                DateTime d;
                if (DateTime.TryParse(rs.Headers["Date"], CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out d)) p.Date = d;
                using (var st = rs.GetResponseStream())
                {
                    var b = new byte[65536]; int n = 0, r;
                    while (n < b.Length && (r = st.Read(b, n, b.Length - n)) > 0) n += r;
                    p.Body = System.Text.Encoding.UTF8.GetString(b, 0, n);
                }
            }
            catch (IOException e) { p.Error = e.GetType().Name; }
            catch (WebException e) { p.Error = e.Status.ToString(); }
            finally { if (rs != null) rs.Close(); }
            return p;
        }

        // Real proof, through the same route the Discord app uses: a valid certificate and an answer
        // only Discord gives. A block page cannot pass this.
        public static List<string> FailedChecks(int tries)
        {
            var bad = new List<string>();
            Check(bad, tries, "discord.com", "https://discord.com/api/v10/gateway", p => p.Status == 200 && p.Body.Contains("gateway.discord.gg"));
            Check(bad, tries, "gateway.discord.gg", "https://gateway.discord.gg/", p => p.Status == 404 || p.Status == 400 || p.Status == 426);
            Check(bad, tries, "cdn.discordapp.com", "https://cdn.discordapp.com/embed/avatars/0.png", p => p.Status == 200 && p.Type.StartsWith("image/"));
            Check(bad, tries, "updates.discord.com", "https://updates.discord.com/distributions/app/manifests/latest?channel=stable&platform=win&arch=x64", p => p.Status == 200 && p.Body.Contains("host_version"));
            return bad;
        }

        static void Check(List<string> bad, int tries, string name, string url, Func<Page, bool> ok)
        {
            for (int i = 0; i < tries; i++) { if (ok(Get(url, false, 12000))) return; Thread.Sleep(400); }
            bad.Add(name);
        }

        public static bool Stun(string host, int port)
        {
            try
            {
                var ip = System.Net.Dns.GetHostAddresses(host).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
                if (ip == null) return false;
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    s.ReceiveTimeout = 1500; s.Connect(ip, port);
                    var m = Guid.NewGuid().ToByteArray().Concat(new byte[4]).ToArray(); // 8 header bytes, then a random transaction id
                    new byte[] { 0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42 }.CopyTo(m, 0);
                    var b = new byte[512];
                    for (int i = 0; i < 3; i++)
                    {
                        s.Send(m);
                        try { if (s.Receive(b) >= 20 && b[0] == 1 && b[1] == 1) return true; } catch (SocketException) { }
                    }
                }
            }
            catch (SocketException) { }
            return false;
        }

        // Returns the issuer when Discord's certificate, fetched from its genuine address, is not trusted.
        public static string UntrustedIssuer(IPAddress ip, string host)
        {
            string issuer = null;
            try
            {
                using (var s = TlsProbe.Connect(ip, 443, 5000))
                {
                    s.ReceiveTimeout = 6000;
                    using (var ns = new NetworkStream(s))
                    using (var ssl = new SslStream(ns, false, (o, cert, chain, err) => { if (err != SslPolicyErrors.None && cert != null) issuer = cert.Issuer; return false; }))
                        ssl.AuthenticateAsClient(host, null, System.Security.Authentication.SslProtocols.Tls12, false);
                }
            }
            catch (SocketException) { }
            catch (IOException) { }
            catch (System.Security.Authentication.AuthenticationException) { }
            return issuer;
        }

        public static bool HasInternet() { return Tcp("1.1.1.1", 443, 4000) || Tcp("8.8.8.8", 443, 4000); }
    }

    public class Diagnoser
    {
        readonly Action<int, string> _say; // 0 info, 1 good, 2 problem
        readonly Resolver _resolver = new Resolver();
        public Diagnoser(Action<int, string> say) { _say = say; }
        static string L(string en, string tr) { return Text.L(en, tr); }

        static bool DomainJoined()
        {
            try
            {
                using (var q = new ManagementObjectSearcher("SELECT PartOfDomain FROM Win32_ComputerSystem"))
                    foreach (ManagementObject o in q.Get()) return (bool)o["PartOfDomain"];
            }
            catch (ManagementException) { }
            return false;
        }

        public Facts Run()
        {
            var f = new Facts();

            // 1. Is there any internet at all, or a Wi-Fi sign-in page?
            var ncsi = Net.Get("http://www.msftconnecttest.com/connecttest.txt", true, 6000);
            bool ncsiOk = ncsi.Body.Contains("Microsoft Connect Test"), any = Net.HasInternet();
            f.Internet = any || ncsiOk;
            f.Portal = !any && ncsi.Status != 0 && !ncsiOk;
            if (f.Portal || !f.Internet) return f;
            _say(1, L("Internet connection works", "İnternet bağlantısı çalışıyor"));

            // 2. Does Discord already work, exactly the way the app would reach it?
            var bad = Net.FailedChecks(1);
            f.WorksAlready = bad.Count == 0;
            var st = Net.Get("https://discordstatus.com/api/v2/status.json", false, 8000);
            f.Outage = Regex.IsMatch(st.Body, "\"indicator\"\\s*:\\s*\"(major|critical)\"");
            if (f.Outage) _say(2, L("Discord itself reports a major outage", "Discord'un kendisi büyük bir kesinti bildiriyor"));
            else if (st.Status == 200) _say(1, L("No major Discord outage reported", "Discord'da bildirilen büyük bir kesinti yok"));
            f.Udp = Net.Stun("stun.cloudflare.com", 3478) || Net.Stun("stun.l.google.com", 19302);
            if (f.WorksAlready) { _say(1, L("All Discord servers answer", "Tüm Discord sunucuları yanıt veriyor")); return f; }
            _say(2, L("Not reachable: ", "Erişilemiyor: ") + string.Join(", ", bad));
            f.Managed = DomainJoined();
            if (f.Managed) return f;

            // 3. Is the DNS answer honest?
            var real = _resolver.Lookup("discord.com");
            f.CleanDns = real.Count > 0;
            CheckDns(f, real);
            if (!f.CleanDns) { _say(2, L("No honest DNS server could be reached", "Doğru yanıt veren hiçbir DNS sunucusuna ulaşılamadı")); return f; }

            // 4. Are Discord's addresses blocked, or only its name?
            var ip0 = real.FirstOrDefault(ip => Net.Tcp(ip.ToString(), 443, 4000));
            f.TcpDiscord = ip0 != null;
            f.TcpControl = Net.Tcp("104.16.124.96", 443, 4000) || Net.HasInternet();
            if (!f.TcpDiscord) { _say(2, L("Discord's addresses do not accept connections", "Discord'un adresleri bağlantı kabul etmiyor")); return f; }
            _say(1, L("Discord's real addresses can be reached", "Discord'un gerçek adreslerine ulaşılabiliyor"));

            // 5. Does saying Discord's name get the connection cut? Two tries each, as some filters are patchy.
            foreach (var n in new[] { "discord.com", "gateway.discord.gg", "cdn.discordapp.com", "updates.discord.com" })
                for (int i = 0; i < 2; i++)
                {
                    var r = TlsProbe.Full(ip0, 443, n, Shape.Plain, 5000);
                    if (r == Hit.Ok) continue;
                    if (TlsProbe.Full(ip0, 443, n, Shape.Plain, 5000) == Hit.Ok && TlsProbe.Full(ip0, 443, n, Shape.Plain, 5000) == Hit.Ok) continue;
                    f.BlockedNames.Add(n); f.DiscordTls = r; break;
                }
            f.MediaBlocked = !TlsProbe.Run(ip0, 443, "latency.discord.media", Shape.Plain, 0, 4000).Passed && !TlsProbe.Run(ip0, 8443, "latency.discord.media", Shape.Plain, 0, 4000).Passed;
            if (f.BlockedNames.Count == 0)
            {
                _say(1, L("Connections that mention Discord are not cut", "Discord adı geçen bağlantılar kesilmiyor"));
                f.Inspector = Net.UntrustedIssuer(ip0, "discord.com");
                return f;
            }
            var ctl = TlsProbe.Full(ip0, 443, "www.cloudflare.com", Shape.Plain, 5000);
            f.ControlTls = ctl == Hit.Ok;
            _say(2, string.Format(L("Connections that mention Discord are cut ({0}). Same server, harmless name: {1}", "Discord adı geçen bağlantılar kesiliyor ({0}). Aynı sunucu, zararsız ad: {1}"), f.DiscordTls, ctl));
            if (!f.ControlTls) return f;

            // 6. Which way of sending the greeting does the filter miss?
            foreach (Shape s in Enum.GetValues(typeof(Shape)))
            {
                if (s == Shape.Plain) continue;
                int ok = 0; for (int i = 0; i < 3 && ok == i; i++) if (TlsProbe.Full(ip0, 443, f.BlockedNames[i % f.BlockedNames.Count], s, 4000) == Hit.Ok) ok++;
                _say(ok == 3 ? 1 : 0, string.Format(L("Technique '{0}': {1}", "Yöntem '{0}': {1}"), s, ok == 3 ? L("gets through", "geçiyor") : L("blocked", "engelleniyor")));
                if (ok == 3) f.Working.Add(s);
            }
            if (f.Working.Count == 0) Sweep(f, ip0);
            return f;
        }

        void CheckDns(Facts f, List<IPAddress> real)
        {
            // Ask every configured server directly (IPv4 and IPv6): Windows may repeat a remembered answer,
            // and one lying server among several is enough to break Discord some of the time.
            var sys = new List<IPAddress>(); var states = new List<DnsState>();
            foreach (var srv in DnsServers())
            {
                var a = DnsWire.Udp("discord.com", srv, 53, 2500).A; var one = ClassifyDns(a, real); states.Add(one);
                if (one != DnsState.Good && one != DnsState.NoAnswer) sys.InsertRange(0, a); else sys.AddRange(a);
            }
            if (states.Count == 0 || states.All(s => s == DnsState.NoAnswer))
            {
                try { sys = System.Net.Dns.GetHostAddresses("discord.com").Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList(); } catch (SocketException) { }
                states.Add(ClassifyDns(sys, real));
            }
            f.Port53Hijacked = DnsWire.Udp("discord.com", IPAddress.Parse("192.0.2.1"), 53, 1200).Answered; // no server lives there
            if (f.Port53Hijacked) _say(2, L("DNS lookups are being intercepted on the way", "DNS sorguları yolda ele geçiriliyor"));
            f.Dns = Worst(states);
            if (f.Dns == DnsState.BlockPage || f.Dns == DnsState.Fake)
            {
                var page = Net.Get("http://discord.com/", true, 5000);
                if (Regex.IsMatch(page.Body, "Aile Profili|Çocuk Profili|Güvenli İnternet", RegexOptions.IgnoreCase)) f.Dns = DnsState.FamilyFilter;
            }
            var shown = string.Join(", ", sys.Distinct().Take(2));
            switch (f.Dns)
            {
                case DnsState.Good: _say(1, L("DNS gives Discord's real address", "DNS, Discord'un gerçek adresini veriyor")); break;
                case DnsState.NoAnswer: _say(2, L("DNS gives no address for Discord", "DNS, Discord için adres vermiyor")); break;
                case DnsState.FamilyFilter: _say(2, L("DNS sends Discord to a family filter (the line's owner can turn it off at the provider): ", "DNS, Discord'u aile filtresine yönlendiriyor (hat sahibi sağlayıcıdan kapatabilir): ") + shown); break;
                case DnsState.BlockPage: _say(2, L("DNS sends Discord to the block page: ", "DNS, Discord'u engel sayfasına yönlendiriyor: ") + shown); break;
                default: _say(2, L("DNS gives a false address for Discord: ", "DNS, Discord için sahte adres veriyor: ") + shown); break;
            }
        }

        static IEnumerable<IPAddress> DnsServers()
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.GetIPProperties().GatewayAddresses.Count > 0)
                .SelectMany(n => n.GetIPProperties().DnsAddresses).Where(a => !a.ToString().StartsWith("fec0:")).Distinct().Take(6).ToList();
        }

        public static DnsState Worst(IEnumerable<DnsState> all)
        {
            foreach (var s in new[] { DnsState.FamilyFilter, DnsState.BlockPage, DnsState.Fake, DnsState.Good }) if (all.Contains(s)) return s;
            return DnsState.NoAnswer;
        }

        public static DnsState ClassifyDns(List<IPAddress> sys, List<IPAddress> real)
        {
            if (sys.Count == 0) return DnsState.NoAnswer;
            if (sys.Any(Resolver.IsFamilyFilter)) return DnsState.FamilyFilter;
            if (sys.Any(a => a.ToString().StartsWith("195.175.254."))) return DnsState.BlockPage;
            if (sys.Any(Resolver.IsFake)) return DnsState.Fake;
            // Discord uses several addresses in one range, so compare the range and not the exact address.
            return real.Count == 0 || sys.All(a => real.Any(r => r.GetAddressBytes()[0] == a.GetAddressBytes()[0] && r.GetAddressBytes()[1] == a.GetAddressBytes()[1])) ? DnsState.Good : DnsState.Fake;
        }

        // Finds the lowest packet lifetime that still makes the filter react, for GoodbyeDPI's --set-ttl.
        void Sweep(Facts f, IPAddress ip)
        {
            _say(0, L("Measuring how the filter reacts to decoy packets...", "Filtrenin sahte paketlere tepkisi ölçülüyor..."));
            var n = f.BlockedNames[0];
            for (int t = 2; t <= 32; t++)
            {
                if (f.TriggerTtl == 0 && TlsProbe.Run(ip, 443, n, Shape.Plain, t, 700).Hit == Hit.Reset && TlsProbe.Run(ip, 443, n, Shape.Plain, t, 700).Hit == Hit.Reset) f.TriggerTtl = t;
                if (TlsProbe.Run(ip, 443, "www.cloudflare.com", Shape.Plain, t, 700).Hit == Hit.Ok) { f.ServerTtl = t; break; }
            }
        }
    }
}
