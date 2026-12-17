using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace DiscordFixer
{
    public static class Sys
    {
        public static string Run(string exe, string args, int ms)
        {
            var p = new Process { StartInfo = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true } };
            var sb = new StringBuilder(); DataReceivedEventHandler h = (o, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
            p.OutputDataReceived += h; p.ErrorDataReceived += h; p.Start(); p.BeginOutputReadLine(); p.BeginErrorReadLine();
            if (!p.WaitForExit(ms)) { try { p.Kill(); } catch (InvalidOperationException) { } return "timeout"; }
            p.WaitForExit(); lock (sb) return sb.ToString();
        }
        public static string Tool(string n) { return Path.Combine(Environment.SystemDirectory, n); }
        public static string Ps(string cmd)
        {
            return Run(Tool(@"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -NonInteractive -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes("$ProgressPreference='SilentlyContinue';" + cmd)), 60000);
        }
        public static void Sc(string args) { Run(Tool("sc.exe"), args, 20000); }

        public static ServiceController Svc(string n) { return ServiceController.GetServices().FirstOrDefault(s => s.ServiceName.Equals(n, StringComparison.OrdinalIgnoreCase)); }
        public static bool Running(string n) { var s = Svc(n); return s != null && s.Status == ServiceControllerStatus.Running; }
        public static void StopSvc(string n)
        {
            var s = Svc(n); if (s == null) return;
            try { if (s.Status != ServiceControllerStatus.Stopped) { s.Stop(); s.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20)); } }
            catch (InvalidOperationException) { }
            catch (System.ServiceProcess.TimeoutException) { }
        }
        public static bool StartSvc(string n)
        {
            var s = Svc(n); if (s == null) return false;
            try { if (s.Status != ServiceControllerStatus.Running) { s.Start(); s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); } return true; }
            catch (InvalidOperationException) { return false; }
            catch (System.ServiceProcess.TimeoutException) { return false; }
        }
        public static int StartType(string n)
        {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + n)) return k == null ? 3 : Convert.ToInt32(k.GetValue("Start", 3));
        }

        [DllImport("dnsapi.dll")] static extern bool DnsFlushResolverCache();
        [DllImport("wininet.dll")] static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);
        public static void FlushDns() { DnsFlushResolverCache(); Run(Tool("ipconfig.exe"), "/flushdns", 10000); }
        public static void ProxyChanged() { InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); }
    }

    // Every change to existing settings is written here before it is made, so Undo can put it back.
    public class Journal
    {
        readonly string _f;
        public Journal(string f) { _f = f; }
        public void Add(string kind, string data)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_f));
            File.AppendAllText(_f, kind + "\t" + data.Replace("\r", " ").Replace("\n", " ") + "\r\n", Encoding.UTF8);
        }
        public List<string[]> Read()
        {
            return File.Exists(_f) ? File.ReadAllLines(_f, Encoding.UTF8).Select(l => l.Split(new[] { '\t' }, 2)).Where(p => p.Length == 2).ToList() : new List<string[]>();
        }
        public void Clear() { if (File.Exists(_f)) File.Delete(_f); }
    }

    public class Fixer
    {
        public const string Svc = "DiscordFixer", DriverSvc = "DiscordFixerDriver", Tag = "DiscordFixer";
        public static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "DiscordFixer");
        static readonly string Exe = Path.Combine(Dir, "DiscordFixer.exe"), Config = Path.Combine(Dir, "config.txt");
        public static readonly string Report = Path.Combine(Dir, "last-report.txt");
        static readonly string Hosts = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
        const string ProxyKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        const string ZipUrl = "https://github.com/cagritaskn/GoodbyeDPI-Turkey/releases/download/release-0.2.3rc3-turkey/goodbyedpi-0.2.3rc3-turkey.zip";
        const string ZipHash = "B1F93B2E9434D93C5321275C4A3D0A87F3B822C552ECEABDBEB1610C879E1863";
        // Other bypass tools. They hide the real problem from the tests and fight over the same traffic.
        static readonly string[] Others = { "GoodbyeDPI", "zapret", "zapret1", "zapret2", "winws1", "winws2", "discordfix_zapret", "ByeDPI", "SplitCordDpiService" };

        readonly Action<int, string> _say;
        public bool ForceDriver, KeepDiscordRunning; // --driver and --no-restart, for testing
        readonly Journal _log = new Journal(Path.Combine(Dir, "changes.txt"));
        public Fixer(Action<int, string> say) { _say = say; }
        static string L(string en, string tr) { return Text.L(en, tr); }

        static void WriteConfig(Shape? s, bool media) { File.WriteAllText(Config, (s.HasValue ? s.ToString() : "none") + "\r\n" + (media ? "media" : "nomedia")); }
        public static Relay FromConfig()
        {
            var l = File.ReadAllLines(Config); Shape s; Shape? shape = null;
            if (l[0] != "none") shape = Enum.TryParse(l[0], out s) ? s : Shape.Record;
            return new Relay(new Resolver().Lookup, shape, l.Length > 1 && l[1] == "media");
        }

        // ---- the whole job ----
        public bool Fix()
        {
            _say(0, L("Looking at this PC", "Bu bilgisayar inceleniyor"));
            if (Sys.Running(Svc))
            {
                // Never take away a fix that works, or one that only looks broken because the internet is down.
                if (Net.FailedChecks(2).Count == 0) { _say(1, L("Already fixed, and Discord's servers answer", "Zaten düzeltilmiş, Discord sunucuları yanıt veriyor")); return true; }
                if (!Net.HasInternet()) { _say(2, Explain(Verdict.NoInternet, null)); return false; }
            }
            var paused = new List<string>(); bool done = false;
            try
            {
                foreach (var n in Others) if (Sys.Running(n))
                {
                    _say(0, L("Pausing another bypass tool to see the real problem: ", "Gerçek sorunu görmek için diğer araç duraklatılıyor: ") + n);
                    paused.Add(n); Sys.StopSvc(n);
                }
                RemoveOwn(); Sys.FlushDns();
                NoteConflicts(); RepairPc();

                _say(0, L("Looking at the connection", "Bağlantı inceleniyor"));
                var f = new Diagnoser(_say).Run(); if (ForceDriver) f.Working.Clear(); var v = Brain.Decide(f);
                _say(0, L("Diagnosis: ", "Teşhis: ") + Explain(v, f));
                done = Apply(v, f);
                if (done && v != Verdict.NotBlocked)
                {
                    foreach (var n in paused)
                    {
                        _log.Add("service", n + "|" + Sys.StartType(n)); Sys.Sc("config " + n + " start= disabled");
                        _say(0, string.Format(L("{0} is no longer needed and stays off (Undo turns it back on)", "{0} artık gerekmiyor, kapalı kalacak (Geri Al yeniden açar)"), n));
                    }
                    paused.Clear();
                }
                if (done)
                {
                    if (!f.Udp) _say(2, L("Voice may fail: this network blocks the kind of traffic calls use (UDP). Try another network or check the router's firewall.", "Ses çalışmayabilir: bu ağ, aramaların kullandığı trafiği (UDP) engelliyor. Başka bir ağ deneyin veya modemin güvenlik duvarına bakın."));
                    if (!KeepDiscordRunning && (v != Verdict.NotBlocked || paused.Count == 0)) RestartDiscord();
                }
                return done;
            }
            finally
            {
                foreach (var n in paused) Sys.StartSvc(n);
                Sys.FlushDns();
            }
        }

        static string Explain(Verdict v, Facts f)
        {
            switch (v)
            {
                case Verdict.NoInternet: return L("this PC has no working internet. Check the router, cable or bill first.", "bu bilgisayarda çalışan internet yok. Önce modemi, kabloyu veya faturayı kontrol edin.");
                case Verdict.Portal: return L("this network wants you to sign in first. Open a browser, sign in and run this again.", "bu ağ önce giriş yapmanızı istiyor. Tarayıcıyı açıp giriş yapın ve yeniden çalıştırın.");
                case Verdict.Managed: return L("this PC is managed by a school or company. Ask its administrator; nothing was bypassed.", "bu bilgisayar bir okul veya şirket tarafından yönetiliyor. Yöneticiye sorun; hiçbir engel aşılmadı.");
                case Verdict.NotBlocked: return L("the connection to Discord is fine. No bypass is needed.", "Discord bağlantısı sorunsuz. Herhangi bir aşma yöntemi gerekmiyor.");
                case Verdict.Outage: return L("Discord itself is down. Wait; nothing on this PC can fix it.", "Discord'un kendisi çökmüş. Bekleyin; bu bilgisayarda yapılacak bir şey yok.");
                case Verdict.NoCleanDns: return L("every route to an honest DNS server is blocked. A VPN is needed.", "doğru yanıt veren tüm DNS yolları kapalı. VPN gerekiyor.");
                case Verdict.IpBlocked: return L("Discord's addresses themselves are blocked. Only a VPN can get around that.", "Discord'un adresleri tamamen engelli. Bunu yalnızca bir VPN aşabilir.");
                case Verdict.CertInspection: return L("a program is opening encrypted traffic and Discord rejects it. Turn off HTTPS scanning for Discord in: ", "bir program şifreli trafiği açıyor ve Discord bunu reddediyor. Şu programda Discord için HTTPS taramasını kapatın: ") + f.Inspector;
                case Verdict.UnstableLine: return L("secure connections fail even without Discord's name, so this is not the Discord block. Restart the router and try again.", "güvenli bağlantılar Discord adı olmadan da kopuyor, yani sorun Discord engeli değil. Modemi yeniden başlatıp tekrar deneyin.");
                case Verdict.DnsOnly: return L("only DNS is blocked. Discord's lookups need an honest DNS server.", "yalnızca DNS engelli. Discord sorguları için doğru bir DNS sunucusu yeterli.");
                case Verdict.Relay: return string.Format(L("{0}the provider filters Discord's name. Technique '{1}' gets past it.", "{0}sağlayıcı Discord adını filtreliyor. '{1}' yöntemi bunu aşıyor."), f.Dns != DnsState.Good ? L("DNS is blocked and ", "DNS engelli ve ") : "", f.Working[0]);
                default: return L("a strong filter that ordinary connections cannot pass. Trying GoodbyeDPI, best match first.", "sıradan bağlantıların geçemediği güçlü bir filtre. GoodbyeDPI, en uygun ayardan başlanarak deneniyor.");
            }
        }

        bool Apply(Verdict v, Facts f)
        {
            switch (v)
            {
                case Verdict.NotBlocked: return true;
                case Verdict.DnsOnly:
                    if (UseRelay(null, f)) return true;
                    // DNS looked like the whole problem but was not: the filter may be patchy. The relay tries every shape itself.
                    return UseRelay(Shape.Record, f);
                case Verdict.Relay:
                    foreach (var s in f.Working) if (UseRelay(s, f)) return true;
                    return UseDriver(f);
                case Verdict.Driver: return UseDriver(f);
                default: return false;
            }
        }

        // ---- fix A: own relay, no driver ----
        bool UseRelay(Shape? s, Facts f)
        {
            _say(0, s.HasValue ? L("Applying the fix: Discord relay, technique ", "Çözüm uygulanıyor: Discord aktarıcısı, yöntem ") + s : L("Applying the fix: honest DNS for Discord only", "Çözüm uygulanıyor: yalnızca Discord için doğru DNS"));
            if (InstallRelay(s, f.MediaBlocked)) { if (Verify()) return true; }
            else _say(2, L("The helper service could not start", "Yardımcı hizmet başlatılamadı"));
            RemoveOwn(); return false;
        }

        bool InstallRelay(Shape? s, bool media)
        {
            RemoveOwn(); Directory.CreateDirectory(Dir); WriteConfig(s, media);
            var me = System.Reflection.Assembly.GetExecutingAssembly().Location;
            if (!me.Equals(Exe, StringComparison.OrdinalIgnoreCase)) File.Copy(me, Exe, true);
            Sys.Sc("create " + Svc + " binPath= \"\\\"" + Exe + "\\\" --service\" start= auto obj= \"NT AUTHORITY\\LocalService\" DisplayName= \"Discord Fixer\"");
            Sys.Sc("description " + Svc + " \"Keeps Discord reachable. Handles Discord traffic only.\"");
            Sys.Sc("failure " + Svc + " reset= 86400 actions= restart/5000/restart/5000/restart/30000");
            if (!Sys.StartSvc(Svc)) return false;
            // Ask the helper directly before pointing Windows at it.
            bool up = false; for (int i = 0; i < 20 && !up; i++) { up = DnsWire.Udp("discord.com", Relay.Local, 53, 1500).A.Count > 0; if (!up) Thread.Sleep(300); }
            if (!up) return false;
            var ns = string.Join(",", Names.Domains.SelectMany(d => new[] { "'" + d + "'", "'." + d + "'" }));
            Sys.Ps("Add-DnsClientNrptRule -Namespace " + ns + " -NameServers '" + Relay.Local + "' -Comment '" + Tag + "'");
            Sys.FlushDns(); return true;
        }

        // ---- fix B: GoodbyeDPI, only when ordinary sockets cannot pass ----
        bool UseDriver(Facts f)
        {
            bool ok = InstallRelay(null, false) && TryDriver(f);
            if (!ok) { _say(2, L("No technique got through. A VPN is the remaining option.", "Hiçbir yöntem işe yaramadı. Kalan seçenek VPN.")); RemoveOwn(); }
            return ok;
        }

        bool TryDriver(Facts f)
        {
            var exe = Engine(); if (exe == null) return false;
            var list = Path.Combine(Dir, "discord-names.txt"); File.WriteAllText(list, string.Join("\r\n", Names.Domains) + "\r\n", new UTF8Encoding(false));
            var ip = new Resolver().Lookup("discord.com").FirstOrDefault(); if (ip == null) return false;
            // Opens the driver and quits: tells "driver refused" apart from "wrong setting".
            try
            {
                using (var t = Process.Start(new ProcessStartInfo(exe, "-5 --debug-exit") { UseShellExecute = false, CreateNoWindow = true }))
                    if (!t.WaitForExit(30000) || t.ExitCode != 0)
                    {
                        _say(2, L("GoodbyeDPI's driver cannot load: Windows or an antivirus refuses it", "GoodbyeDPI sürücüsü yüklenemiyor: Windows veya bir antivirüs reddediyor"));
                        if (!t.HasExited) t.Kill(); return false;
                    }
            }
            catch (System.ComponentModel.Win32Exception) { _say(2, L("GoodbyeDPI was blocked from starting, most likely by antivirus", "GoodbyeDPI'ın başlaması engellendi, büyük olasılıkla antivirüs tarafından")); return false; }
            var names = f.BlockedNames.Count > 0 ? f.BlockedNames : new List<string> { "discord.com" };
            foreach (var plan in Brain.DriverPlans(f))
            {
                int ok = 0;
                using (var p = Process.Start(new ProcessStartInfo(exe, plan + " --blacklist \"" + list + "\"") { UseShellExecute = false, CreateNoWindow = true }))
                {
                    Thread.Sleep(2000);
                    foreach (var n in names) if (TlsProbe.Full(ip, 443, n, Shape.Plain, 4000) == Hit.Ok) ok++;
                    try { p.Kill(); p.WaitForExit(5000); } catch (InvalidOperationException) { }
                }
                _say(ok == names.Count ? 1 : 0, "GoodbyeDPI " + plan + ": " + ok + "/" + names.Count);
                if (ok != names.Count) continue;
                Sys.Sc("create " + DriverSvc + " binPath= \"\\\"" + exe + "\\\" " + plan + " --blacklist \\\"" + list + "\\\"\" start= auto DisplayName= \"Discord Fixer (GoodbyeDPI)\"");
                Sys.StartSvc(DriverSvc); Thread.Sleep(2500);
                if (Verify()) return true;
                Sys.StopSvc(DriverSvc); Sys.Sc("delete " + DriverSvc); Thread.Sleep(1000);
            }
            return false;
        }

        // Unpacks GoodbyeDPI from the ZIP next to this program, or downloads it. Either way the checksum must match.
        string Engine()
        {
            var dst = Path.Combine(Dir, "engine", "x86_64"); var exe = Path.Combine(dst, "goodbyedpi.exe");
            if (Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE") != "AMD64") { _say(2, L("GoodbyeDPI does not support this processor", "GoodbyeDPI bu işlemciyi desteklemiyor")); return null; }
            byte[] zip = null; var local = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fallback", "goodbyedpi-0.2.3rc3-turkey.zip");
            if (File.Exists(local)) zip = File.ReadAllBytes(local);
            if (zip == null || Hash(zip) != ZipHash)
            {
                _say(0, L("Downloading GoodbyeDPI from GitHub", "GoodbyeDPI GitHub'dan indiriliyor"));
                try { using (var w = new WebClient()) zip = w.DownloadData(ZipUrl); } catch (WebException) { _say(2, L("Download failed", "İndirilemedi")); return null; }
                if (Hash(zip) != ZipHash) { _say(2, L("The download is not the expected file, so it was not used", "İndirilen dosya beklenen dosya değil, kullanılmadı")); return null; }
            }
            Directory.CreateDirectory(dst);
            using (var z = new ZipArchive(new MemoryStream(zip)))
                foreach (var n in new[] { "goodbyedpi.exe", "WinDivert.dll", "WinDivert64.sys" })
                {
                    var target = Path.Combine(dst, n); if (File.Exists(target)) continue; // the driver file stays locked while loaded
                    var e = z.Entries.First(x => x.FullName.Replace('\\', '/').EndsWith("x86_64/" + n));
                    using (var i = e.Open()) using (var o = File.Create(target)) i.CopyTo(o);
                }
            return exe;
        }
        public static string Hash(byte[] b) { using (var h = SHA256.Create()) return BitConverter.ToString(h.ComputeHash(b)).Replace("-", ""); }

        bool Verify()
        {
            var bad = Net.FailedChecks(2);
            if (bad.Count == 0) bad = Net.FailedChecks(1); // twice, so one lucky connection is not enough
            if (bad.Count == 0) { _say(1, L("Verified: Discord's real servers answer, including the updater", "Doğrulandı: güncelleyici dahil Discord'un gerçek sunucuları yanıt veriyor")); return true; }
            _say(2, L("Still failing: ", "Hâlâ çalışmıyor: ") + string.Join(", ", bad)); return false;
        }

        // ---- problems on the PC itself ----
        void NoteConflicts()
        {
            var l = new List<string>();
            foreach (var p in new[] { "avp|Kaspersky", "ekrn|ESET", "goodbyedpi|GoodbyeDPI", "winws|zapret", "winws2|zapret2", "ciadpi|ByeDPI", "warp-svc|Cloudflare WARP" })
                if (Process.GetProcessesByName(p.Split('|')[0]).Length > 0) l.Add(p.Split('|')[1]);
            if (l.Count > 0) _say(2, L("These programs can affect the result: ", "Bu programlar sonucu etkileyebilir: ") + string.Join(", ", l));
        }

        void RepairPc()
        {
            // Clock: a wrong date makes every secure site fail.
            var p = Net.Get("http://www.msftconnecttest.com/connecttest.txt", true, 6000);
            if (p.Date.HasValue && Math.Abs((DateTime.UtcNow - p.Date.Value).TotalMinutes) > 10)
            {
                _say(2, L("The PC clock is wrong; correcting it", "Bilgisayarın saati yanlış; düzeltiliyor"));
                Sys.StartSvc("w32time"); Sys.Run(Sys.Tool("w32tm.exe"), "/resync /force", 20000);
            }
            // Hosts file entries that redirect Discord.
            if (File.Exists(Hosts))
            {
                var t = Latin.GetString(File.ReadAllBytes(Hosts)); var n = CommentHosts(t);
                if (n != t)
                {
                    _say(2, L("The hosts file redirects Discord; turning those lines off", "Hosts dosyası Discord'u yönlendiriyor; o satırlar kapatılıyor"));
                    _log.Add("hosts", "1"); File.WriteAllBytes(Hosts, Latin.GetBytes(n));
                }
            }
            // A proxy that no longer exists.
            using (var k = Registry.CurrentUser.OpenSubKey(ProxyKey, true))
                if (k != null && Convert.ToInt32(k.GetValue("ProxyEnable", 0)) == 1 && DeadProxy(Convert.ToString(k.GetValue("ProxyServer", ""))))
                {
                    _say(2, L("Windows points to a proxy that does not answer; turning it off", "Windows yanıt vermeyen bir vekil sunucuya yönlendirilmiş; kapatılıyor"));
                    _log.Add("proxy", "1"); k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord); Sys.ProxyChanged();
                }
            // Outgoing firewall rules that block Discord.
            EachDiscordRule(r =>
            {
                if (!(bool)r.Enabled) return;
                _say(2, L("A firewall rule blocks Discord; turning it off: ", "Bir güvenlik duvarı kuralı Discord'u engelliyor; kapatılıyor: ") + (string)r.Name);
                _log.Add("firewall", (string)r.Name); r.Enabled = false;
            });
        }

        void EachDiscordRule(Action<dynamic> act)
        {
            try
            {
                dynamic fw = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
                foreach (dynamic r in fw.Rules)
                {
                    string app = r.ApplicationName as string;
                    if (app != null && app.IndexOf(@"\discord", StringComparison.OrdinalIgnoreCase) >= 0 && (int)r.Action == 0 && (int)r.Direction == 2) act(r);
                }
            }
            catch (COMException) { _say(0, L("Firewall rules could not be read", "Güvenlik duvarı kuralları okunamadı")); }
        }

        static readonly Encoding Latin = Encoding.GetEncoding(28591); // keeps every byte of the hosts file as it was
        const string Mark = "# DiscordFixer: ";
        public static string CommentHosts(string t) { return Regex.Replace(t, @"^(?=[ \t]*[0-9a-fA-F:.]+[ \t]+[^#\r\n]*discord)", Mark, RegexOptions.Multiline | RegexOptions.IgnoreCase); }
        public static string RestoreHosts(string t) { return t.Replace(Mark, ""); }

        public static bool DeadProxy(string v)
        {
            var m = Regex.Match(v ?? "", @"(?:https?=)?(?:https?://)?([^:;=/\s]+):(\d+)"); if (!m.Success) return false;
            try { using (TlsProbe.Connect(Dns.GetHostAddresses(m.Groups[1].Value).First(a => a.AddressFamily == AddressFamily.InterNetwork), int.Parse(m.Groups[2].Value), 3000)) return false; }
            catch (SocketException) { return true; }
            catch (InvalidOperationException) { return false; }
        }

        // ---- the Discord app ----
        static string DiscordDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Discord"); } }

        void RestartDiscord()
        {
            var exe = Path.Combine(DiscordDir, "Discord.exe");
            if (!File.Exists(exe) && Directory.Exists(DiscordDir)) exe = Directory.GetDirectories(DiscordDir, "app-*").Select(d => Path.Combine(d, "Discord.exe")).LastOrDefault(File.Exists);
            if (exe == null || !File.Exists(exe)) { _say(0, L("The Discord app is not installed; get it from discord.com", "Discord uygulaması kurulu değil; discord.com adresinden indirin")); return; }
            _say(0, L("Restarting Discord", "Discord yeniden başlatılıyor")); StopDiscord(); Thread.Sleep(1000);
            // Started through Explorer, so Discord does not run as administrator.
            Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + exe + "\"");
        }

        static void StopDiscord()
        {
            foreach (var p in Process.GetProcessesByName("Discord"))
                try { if (p.MainModule.FileName.StartsWith(DiscordDir, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(5000); } }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
        }

        // For a blank or stuck window. Only moves caches aside; the login is stored elsewhere and is not touched.
        public void RepairClient()
        {
            StopDiscord(); Thread.Sleep(1000);
            var d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "discord");
            foreach (var n in new[] { "Cache", "Code Cache", "GPUCache" })
            {
                var a = Path.Combine(d, n); var b = a + ".old"; if (!Directory.Exists(a)) continue;
                try { if (Directory.Exists(b)) Directory.Delete(b, true); Directory.Move(a, b); }
                catch (IOException) { _say(2, L("In use: ", "Kullanımda: ") + n); }
                catch (UnauthorizedAccessException) { _say(2, L("In use: ", "Kullanımda: ") + n); }
            }
            _say(1, L("Discord's temporary files were reset; your login is kept", "Discord'un geçici dosyaları sıfırlandı; oturumunuz korunuyor")); RestartDiscord();
        }

        // ---- undo ----
        void RemoveOwn()
        {
            if (Sys.Svc(DriverSvc) != null) { Sys.StopSvc(DriverSvc); Sys.Sc("delete " + DriverSvc); }
            if (Sys.Svc(Svc) == null) return;
            Sys.Ps("Get-DnsClientNrptRule | Where-Object Comment -eq '" + Tag + "' | Remove-DnsClientNrptRule -Force");
            Sys.StopSvc(Svc); Sys.Sc("delete " + Svc);
            for (int i = 0; i < 20 && Sys.Svc(Svc) != null; i++) Thread.Sleep(250);
            Sys.FlushDns();
        }

        public void Undo()
        {
            RemoveOwn();
            foreach (var e in _log.Read())
            {
                var what = e[1];
                if (e[0] == "hosts") { what = ""; File.WriteAllBytes(Hosts, Latin.GetBytes(RestoreHosts(Latin.GetString(File.ReadAllBytes(Hosts))))); }
                else if (e[0] == "proxy") { what = ""; using (var k = Registry.CurrentUser.OpenSubKey(ProxyKey, true)) k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord); Sys.ProxyChanged(); }
                else if (e[0] == "firewall") EachDiscordRule(r => { if ((string)r.Name == e[1]) r.Enabled = true; });
                else if (e[0] == "service")
                {
                    var p = e[1].Split('|'); if (p.Length != 2 || !Others.Contains(p[0])) continue;
                    what = p[0]; Sys.Sc("config " + p[0] + " start= " + (p[1] == "2" ? "auto" : p[1] == "4" ? "disabled" : "demand")); Sys.StartSvc(p[0]);
                }
                _say(0, L("Restored: ", "Geri yüklendi: ") + e[0] + " " + what);
            }
            _log.Clear(); Sys.FlushDns();
            foreach (var n in new[] { "config.txt", "discord-names.txt" }) { var p = Path.Combine(Dir, n); if (File.Exists(p)) File.Delete(p); }
            _say(1, L("Everything this program changed is back as it was", "Bu programın değiştirdiği her şey eski haline döndü"));
        }
    }
}
