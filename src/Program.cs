using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("Discord Fixer")]
[assembly: AssemblyVersion("1.0.0.0")]

namespace DiscordFixer
{
    public static class Text
    {
        public static bool Turkish = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName == "tr";
        public static string L(string en, string tr) { return Turkish ? tr : en; }
    }

    class RelayService : ServiceBase
    {
        Relay _r;
        public RelayService() { ServiceName = Fixer.Svc; }
        protected override void OnStart(string[] a) { _r = Fixer.FromConfig(); _r.Start(); }
        protected override void OnStop() { if (_r != null) _r.Dispose(); }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] a)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            ServicePointManager.DefaultConnectionLimit = 50; ServicePointManager.DnsRefreshTimeout = 0; ServicePointManager.Expect100Continue = false;
            var cmd = a.Length > 0 ? a[0] : "";
            if (cmd == "--service") { ServiceBase.Run(new RelayService()); return 0; }
            if (Array.IndexOf(a, "--en") >= 0) Text.Turkish = false;
            if (Array.IndexOf(a, "--tr") >= 0) Text.Turkish = true;

            if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            {
                try
                {
                    var p = Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, string.Join(" ", a)) { Verb = "runas" });
                    if (!cmd.StartsWith("--")) return 0;
                    p.WaitForExit(); return p.ExitCode;
                }
                catch (System.ComponentModel.Win32Exception)
                {
                    MessageBox.Show(Text.L("Administrator approval is needed to repair the connection.", "Bağlantıyı onarmak için yönetici onayı gerekiyor."), "Discord Fixer"); return 5;
                }
            }
            if (cmd == "--fix" || cmd == "--undo" || cmd == "--repair")
            {
                var f = new Fixer(Log.Write) { ForceDriver = Array.IndexOf(a, "--driver") >= 0, KeepDiscordRunning = Array.IndexOf(a, "--no-restart") >= 0 }; Log.Start(); bool ok = true;
                try { if (cmd == "--fix") ok = f.Fix(); else if (cmd == "--undo") f.Undo(); else f.RepairClient(); }
                catch (Exception e) { Log.Write(2, e.ToString()); ok = false; }
                Log.Write(0, "result " + (ok ? "OK" : "NOT FIXED")); return ok ? 0 : 1;
            }
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            bool first; using (new Mutex(true, "DiscordFixerWindow", out first)) { if (first) Application.Run(new MainForm()); }
            return 0;
        }
    }

    static class Log
    {
        public static void Start() { Directory.CreateDirectory(Fixer.Dir); File.WriteAllText(Fixer.Report, "Discord Fixer 1.0  " + DateTime.Now.ToString("yyyy-MM-dd HH:mm") + "\r\n", Encoding.UTF8); }
        public static void Write(int k, string m) { File.AppendAllText(Fixer.Report, DateTime.Now.ToString("HH:mm:ss ") + (k == 1 ? "[ok] " : k == 2 ? "[!]  " : "     ") + m + "\r\n", Encoding.UTF8); }
    }

    class MainForm : Form
    {
        static readonly Color Ink = Color.FromArgb(50, 50, 60), Good = Color.FromArgb(20, 120, 60), Warn = Color.FromArgb(180, 70, 0);
        readonly Label _head = new Label { Dock = DockStyle.Top, Height = 64, Font = new Font("Segoe UI Semibold", 16f), Padding = new Padding(18, 16, 18, 0), AutoEllipsis = true };
        readonly ProgressBar _bar = new ProgressBar { Dock = DockStyle.Top, Height = 4, Style = ProgressBarStyle.Marquee };
        readonly RichTextBox _box = new RichTextBox { Dock = DockStyle.Fill, ReadOnly = true, BorderStyle = BorderStyle.None, Font = new Font("Segoe UI", 10f), BackColor = Color.White, TabStop = false };
        readonly FlowLayoutPanel _row = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 60, Padding = new Padding(14, 11, 14, 8) };
        readonly Button _fix = B(), _undo = B(), _repair = B(), _lang = B();
        bool _busy;

        static Button B() { return new Button { AutoSize = true, Height = 34, Padding = new Padding(8, 3, 8, 3), Font = new Font("Segoe UI", 9.5f) }; }
        static string L(string en, string tr) { return DiscordFixer.Text.L(en, tr); }

        public MainForm()
        {
            base.Text = "Discord Fixer"; ClientSize = new Size(780, 560); MinimumSize = new Size(640, 420); StartPosition = FormStartPosition.CenterScreen; BackColor = Color.White;
            var pad = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20, 10, 14, 4) }; pad.Controls.Add(_box);
            _row.Controls.AddRange(new Control[] { _fix, _undo, _repair, _lang });
            Controls.Add(pad); Controls.Add(_bar); Controls.Add(_head); Controls.Add(_row);
            _fix.Click += (o, e) => Work(f => f.Fix(), true);
            _undo.Click += (o, e) =>
            {
                if (MessageBox.Show(L("Undo every change? Discord will probably be blocked again.", "Tüm değişiklikler geri alınsın mı? Discord büyük olasılıkla yeniden engellenecek."), "Discord Fixer", MessageBoxButtons.YesNo) == DialogResult.Yes)
                    Work(f => { f.Undo(); return true; }, false);
            };
            _repair.Click += (o, e) => Work(f => { f.RepairClient(); return true; }, false);
            _lang.Click += (o, e) => { DiscordFixer.Text.Turkish = !DiscordFixer.Text.Turkish; Labels(); };
            FormClosing += (o, e) => { if (_busy && e.CloseReason == CloseReason.UserClosing) e.Cancel = true; }; // never stop halfway through a change
            Labels(); Shown += (o, e) => Work(f => f.Fix(), true);
        }

        void Labels()
        {
            _fix.Text = L("Fix Discord", "Discord'u Düzelt"); _undo.Text = L("Undo everything", "Her Şeyi Geri Al");
            _repair.Text = L("Discord window is blank or stuck", "Discord penceresi boş veya takılı"); _lang.Text = L("Türkçe", "English");
        }

        void Line(int kind, string m)
        {
            Log.Write(kind, m);
            BeginInvoke((Action)(() =>
            {
                _box.SelectionStart = _box.TextLength; _box.SelectionColor = kind == 1 ? Good : kind == 2 ? Warn : Ink;
                _box.AppendText((kind == 1 ? "✓  " : kind == 2 ? "!   " : "") + m + "\n"); _box.ScrollToCaret();
            }));
        }

        void Work(Func<Fixer, bool> job, bool fixing)
        {
            if (_busy) return;
            _busy = true; _box.Clear(); _bar.Visible = true; _fix.Enabled = _undo.Enabled = _repair.Enabled = false;
            _head.ForeColor = Ink; _head.Text = fixing ? L("Finding the problem...", "Sorun aranıyor...") : L("Working...", "Çalışıyor...");
            new Thread(() =>
            {
                bool ok = false;
                try { Log.Start(); ok = job(new Fixer(Line)); } catch (Exception e) { Line(2, e.GetType().Name + ": " + e.Message); }
                BeginInvoke((Action)(() =>
                {
                    _busy = false; _bar.Visible = false; _fix.Enabled = _undo.Enabled = _repair.Enabled = true;
                    _head.ForeColor = ok ? Good : Warn;
                    _head.Text = !fixing ? (ok ? L("Done", "Tamamlandı") : L("Something went wrong", "Bir sorun oluştu")) : ok ? L("Discord is reachable", "Discord'a erişilebiliyor") : L("Not fixed - see the diagnosis below", "Düzeltilemedi - aşağıdaki teşhise bakın");
                }));
            }) { IsBackground = true }.Start();
        }
    }
}
