using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Threading.Tasks;
using Windows.Foundation;

namespace VlessVpnTask
{
    // Настоящий пинг («real delay», как URL-тест в Happ и v2rayN): полное соединение через
    // профиль — транспорт, TLS/REALITY, протокол — и HTTP-запрос generate_204; результат —
    // время до первых байтов ответа. Вызывается из процесса ПРИЛОЖЕНИЯ для любого профиля,
    // при VPN включённом и выключенном: сокеты привязаны к физическому интерфейсу, адрес
    // сервера резолвится DNS мимо туннеля (системный при поднятом VPN отвечает 11.17.x).
    // Прежний «пинг» мерил лишь TCP-рукопожатие с портом сервера и не годился для QUIC.
    public sealed class RealDelayProbe
    {
        // Компонент WinRT не может отдавать публичные поля и константы — только свойства.
        public static int NoAnswer => -1;      // соединение не поднялось или ответ не HTTP
        public static int Timeout => -2;
        public static int Unsupported => -3;   // AmneziaWG: проба по UDP WireGuard не делается

        private static readonly byte[] Request = Encoding.ASCII.GetBytes(
            "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n");
        private const string TargetHost = "www.gstatic.com";
        private const int TargetPort = 80;

        // ≥ 0 — миллисекунды; иначе NoAnswer / Timeout / Unsupported.
        public static IAsyncOperation<int> MeasureAsync(IDictionary<string, object> settings, int timeoutMs)
        {
            return MeasureCoreAsync(settings, timeoutMs).AsAsyncOperation();
        }

        // После пачки проб: закрыть общие H2-туннели, которые пробы xhttp/gRPC оставили в процессе приложения.
        public static void Cleanup()
        {
            try { H2MuxRegistry.Reset(); } catch { }
        }

        private static readonly object PrepLock = new object();
        private static bool _prepared;

        // Процесс приложения — не туннель: свой журнал (vpnlog.txt принадлежит VPN), сбои проб
        // не публикуются как ошибка туннеля.
        private static void PrepareProcess()
        {
            lock (PrepLock)
            {
                if (_prepared) return;
                _prepared = true;
                FileLog.FileBase = "probelog";
                NetDiag.Muted = true;
                RealityTls13Stream.GateOff = true;
                ProtoBackendWinRt.Install();
            }
        }

        private sealed class Holder
        {
            public IDirectConn Conn;
            public IDirectConn Outer;
            public Hy2Client Hy2;
            public UdpTransportWinRt Udp;
            public readonly List<VlessConfig> Configs = new List<VlessConfig>();
            public void CloseAll()
            {
                foreach (var c in Configs) c.Abandoned = true;
                try { Conn?.Close(); } catch { }
                try { Outer?.Close(); } catch { }
                try { Hy2?.Conn?.Close("проба окончена"); } catch { }
                try { Udp?.Close(); } catch { }
            }
        }

        private static async Task<int> MeasureCoreAsync(IDictionary<string, object> settings, int timeoutMs)
        {
            PrepareProcess();
            object awg;
            if (settings.TryGetValue("v_AwgConfig", out awg) && !string.IsNullOrEmpty(awg as string)) return Unsupported;
            var cfg = VlessConfig.FromSettings(settings);
            if (string.IsNullOrEmpty(cfg.Address) || cfg.Port <= 0) return NoAnswer;

            try
            {
                var phys = VlessVpnPlugin.GetPhysicalIpHostName(VlessVpnPlugin.PhysicalIp);
                if (phys != null)
                {
                    VlessVpnPlugin.PhysicalIp = phys;
                    VlessVpnPlugin.PhysicalAdapter = phys.IPInformation?.NetworkAdapter;
                }
            }
            catch { }

            System.Net.IPAddress parsed;
            if (!System.Net.IPAddress.TryParse(cfg.Address, out parsed))
            {
                string ip = await ResolveAsync(cfg.Address);
                if (ip == null) { FileLog.Important($"[PROBE] {cfg.Address}: адрес сервера не нашёлся в DNS."); return NoAnswer; }
                cfg.ResolvedIp = ip;
            }

            var h = new Holder();
            h.Configs.Add(cfg);
            var sw = Stopwatch.StartNew();
            Task<bool> work = cfg.IsHysteria2 ? ProbeHy2Async(cfg, h, timeoutMs) : ProbeTcpAsync(cfg, h);
            if (await Task.WhenAny(work, Task.Delay(timeoutMs)) != work)
            {
                h.CloseAll();
                var _ = work.ContinueWith(t => { var e = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                FileLog.Important($"[PROBE] {cfg.ProtocolLabel} {cfg.Type}/{cfg.Security} {cfg.Address}:{cfg.Port}: нет ответа за {timeoutMs} мс.");
                return Timeout;
            }
            bool ok;
            try { ok = await work; }
            catch (Exception ex) { FileLog.Important($"[PROBE] {cfg.Address}:{cfg.Port}: {ex.GetType().Name}: {ex.Message}"); ok = false; }
            long ms = sw.ElapsedMilliseconds;
            h.CloseAll();
            FileLog.Important($"[PROBE] {cfg.ProtocolLabel} {cfg.Address}:{cfg.Port}: " + (ok ? ms + " мс" : "ответа нет"));
            return ok ? (int)ms : NoAnswer;
        }

        // DNS мимо туннеля, а если он недоступен — системный, без наших адресов 11.16/11.17.
        private static async Task<string> ResolveAsync(string host)
        {
            string ip = await PhysicalDns.ResolveAsync(host);
            if (ip != null) return ip;
            try
            {
                foreach (var a in await System.Net.Dns.GetHostAddressesAsync(host))
                {
                    if (a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                    string s = a.ToString();
                    if (s.StartsWith("11.16.") || s.StartsWith("11.17.")) continue;
                    return s;
                }
            }
            catch { }
            return null;
        }

        // TCP-протоколы: VLESS (все транспорты, Vision, шифрование VLESS), Trojan, VMess,
        // Shadowsocks и цепочки Amnezia — тем же кодом, что и туннель.
        private static async Task<bool> ProbeTcpAsync(VlessConfig cfg, Holder h)
        {
            IDirectConn conn;
            byte[] exitIp;
            if (!cfg.IsShadowsocks && !string.IsNullOrEmpty(cfg.ChainExitHost) && cfg.ChainExitPort > 0 &&
                VlessConnection.TryParseIpv4Public(cfg.ChainExitHost, out exitIp))
            {
                var outer = new VlessConnection(cfg, null);
                h.Outer = outer;
                outer.ConfigureDirectIp(exitIp, false, (ushort)cfg.ChainExitPort);
                if (!await outer.StartAsync()) return false;
                var innerCfg = cfg.CloneForChainExit();
                h.Configs.Add(innerCfg);
                var inner = new VlessConnection(innerCfg, null);
                inner.UseChainTransport(outer);
                conn = inner;
            }
            else conn = cfg.IsShadowsocks ? (IDirectConn)new SsConnection(cfg) : new VlessConnection(cfg, null);
            h.Conn = conn;

            conn.ConfigureDirectDomain(TargetHost, TargetPort);
            if (!await conn.StartAsync()) return false;
            await conn.WriteUnderlyingAsync(Request);
            while (true)
            {
                byte[] d = await conn.ReadPayloadAsync();
                if (d == null) return false;
                if (d.Length > 0) return LooksLikeHttp(d);
            }
        }

        // Hysteria 2: своё QUIC-соединение на пробу — общий пул туннеля держит одно соединение
        // и при другом сервере закрыл бы соседнюю пробу.
        private static async Task<bool> ProbeHy2Async(VlessConfig cfg, Holder h, int timeoutMs)
        {
            h.Udp = await UdpTransportWinRt.OpenAsync(cfg.ConnectHost, cfg.Port);
            System.Net.IPAddress ip;
            string sni = !string.IsNullOrEmpty(cfg.Sni) ? cfg.Sni
                       : System.Net.IPAddress.TryParse(cfg.Address, out ip) ? "" : cfg.Address;
            var c = await Hy2Client.ConnectAsync(new Hy2Options
            {
                Password = cfg.Password,
                Sni = sni,
                ObfsPassword = cfg.ObfsPassword,
                ConnectTimeoutMs = timeoutMs
            }, h.Udp, s => FileLog.W(s));
            h.Hy2 = c;
            if (!c.IsAlive) { FileLog.Important($"[PROBE] Hysteria2 {cfg.Address}: {c.Error}"); return false; }
            var st = await c.OpenTcpAsync(TargetHost + ":" + TargetPort);
            if (st == null) return false;
            await st.WriteAsync(Request);
            while (true)
            {
                byte[] d = await st.ReadAsync();
                if (d == null) return false;
                if (d.Length > 0) return LooksLikeHttp(d);
            }
        }

        private static bool LooksLikeHttp(byte[] d)
        {
            return d.Length >= 5 && d[0] == 'H' && d[1] == 'T' && d[2] == 'T' && d[3] == 'P' && d[4] == '/';
        }
    }
}
