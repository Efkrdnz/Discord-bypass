# Discord Fixer

Double-click `DiscordFixer.exe` and approve the Windows prompt. It finds out why Discord is unreachable,
applies the fix that matches, checks it against Discord's real servers and restarts Discord.

Windows may warn about an unknown publisher, because the program is not signed. The full source is in `src`;
`build.bat` rebuilds the program with the compiler that comes with Windows.

## What it checks, and what it does about it

| Finding | What happens |
|---|---|
| No internet, or a Wi-Fi sign-in page | Tells you. Changes nothing |
| Discord itself is down | Tells you. Changes nothing |
| Wrong PC clock, `hosts` entries, dead proxy, firewall rule against Discord | Repairs it |
| Other bypass tools running (GoodbyeDPI, zapret...) | Pauses them while testing; turns them off only if its own fix works |
| PC managed by a school or company | Tells you. Never bypasses it |
| Only DNS is blocked | Sends Discord lookups, and nothing else, to an honest DNS server |
| The provider cuts connections that mention Discord | Tests six ways of sending the greeting and uses one that completes a real connection |
| None of those pass | Measures how the filter reacts and tries GoodbyeDPI, best match first, including every `.bat` setting from GoodbyeDPI-Turkey |
| Discord's addresses are blocked | Tells you that only a VPN will help |
| Antivirus opens encrypted traffic | Names it, so you can exclude Discord |
| UDP is blocked | Warns that voice may not work |

## How the usual fix works

A small Windows service (`Discord Fixer`) passes Discord connections on to Discord and splits the first
message so the provider's filter does not recognise it. It uses no driver and changes no other traffic.
Messages stay encrypted between Discord and you; the service cannot read them. If the provider changes its
filter, the service tries its other techniques by itself. If Discord stops working anyway, run the program again.

Discord lookups go to Cloudflare (encrypted), then Google, then other servers if those are blocked.

## Good to know

- **Voice cannot be tested automatically.** Join a voice channel to check it.
- **Browsers** with their own "secure DNS" setting turned on skip the fix. Turn that setting off if only the browser fails.
- **The GoodbyeDPI fallback uses a driver** (WinDivert) that some antivirus and anti-cheat programs object to. The usual fix does not.
- **Undo everything** in the window reverses every change except a corrected clock. Afterwards you can delete `C:\Program Files\DiscordFixer`.
- The last report is in `C:\Program Files\DiscordFixer\last-report.txt`.
- To use it on another PC, copy `DiscordFixer.exe` and the `fallback` folder together.

Command line: `--fix`, `--undo`, `--repair`, with `--en` or `--tr`.

`fallback` contains the unmodified GoodbyeDPI-Turkey 0.2.3rc3 release (Apache 2.0; WinDivert is LGPLv3/GPLv2).
Its licences are inside the ZIP, and its checksum is verified before use.
