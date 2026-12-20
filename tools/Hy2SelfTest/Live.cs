using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using VlessVpnTask;

// Живая проверка Hysteria 2 нашим клиентом (тот же QUIC/HTTP3/Hysteria2, что в MetroBox):
// ссылка hysteria2:// читается из файла, пароль на экран не выводится. Одно UDP-соединение
// из этой программы — системный VPN не включается и сеть ПК не трогается.
//   dotnet run --project tools/Hy2SelfTest -- live <файл со ссылкой>

namespace Hy2SelfTest
{
    internal static partial class Program
    {
        private static async Task LiveTest(string linkFile)
        {
            string line = File.ReadAllLines(linkFile).First(l => l.StartsWith("hysteria2://") || l.StartsWith("hy2://"));
            var u = new Uri(line.Replace("hy2://", "hysteria2://"));
            var q = u.Query.TrimStart('?').Split('&').Where(kv => kv.Contains('='))
                     .ToDictionary(kv => kv.Substring(0, kv.IndexOf('=')), kv => Uri.UnescapeDataString(kv.Substring(kv.IndexOf('=') + 1)));
            string sni = q.TryGetValue("sni", out var v) ? v : u.Host;
            string obfs = q.TryGetValue("obfs-password", out var ob) ? ob : null;
            IPAddress ip = IPAddress.TryParse(u.Host, out var parsed) ? parsed : (await Dns.GetHostAddressesAsync(u.Host))[0];
            Console.WriteLine($"== {ip}:{u.Port}, SNI {sni}, ALPN h3{(obfs != null ? ", Salamander" : "")} ==");

            var sw = Stopwatch.StartNew();
            var udp = new UdpClientTransport(new IPEndPoint(ip, u.Port), 0, ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any);
            var opts = new Hy2Options { Password = Uri.UnescapeDataString(u.UserInfo), Sni = sni, ObfsPassword = obfs, ConnectTimeoutMs = 10000,
                RxBytesPerSec = long.TryParse(Environment.GetEnvironmentVariable("HY2_RX"), out var rxv) ? rxv : 0 };
            if (opts.RxBytesPerSec > 0) Console.WriteLine($"  (сообщаю серверу приём {opts.RxBytesPerSec * 8 / 1e6:F0} Мбит/с — Brutal)");
            var log = new StringBuilder();
            var c = await Hy2Client.ConnectAsync(opts, udp, s => { lock (log) log.AppendLine("    " + s); });
            if (c.Error != null)
            {
                Check("QUIC + авторизация: " + c.Error, false);
                Console.Write(log);
                udp.Close();
                return;
            }
            Check($"QUIC + TLS 1.3 + HTTP/3 авторизация → 233 за {sw.ElapsedMilliseconds} мс " +
                  $"(UDP-прокси у сервера: {(c.UdpSupported ? "да" : "нет")}, hysteria-cc-rx: {c.ServerCcRx ?? "—"})", true);

            // 1) HTTP через туннель
            sw.Restart();
            var s1 = await c.OpenTcpAsync("www.gstatic.com:80");
            await s1.WriteAsync(Encoding.ASCII.GetBytes("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n"));
            var r1 = await ReadWithTimeout(s1, 15000);
            string first = r1 == null ? "(нет ответа: " + (s1.Error ?? "тишина") + ")" : Encoding.ASCII.GetString(r1).Split('\r')[0];
            Check($"TCP через туннель → www.gstatic.com:80: «{first}» за {sw.ElapsedMilliseconds} мс", first.Contains(" 204"));
            s1.Abort();

            // 2) HTTPS-загрузки по 10 МБ (TLS сайта поверх потоков Hysteria): одна, затем две разом —
            // если вдвоём выходит вдвое больше, упираемся в окно одного потока, а не в путь.
            foreach (int parallel in new[] { 1, 2 })
            {
                const int size = 10_000_000;
                sw.Restart();
                var results = await Task.WhenAll(Enumerable.Range(0, parallel).Select(_ => Download(c, size)));
                double secs = sw.Elapsed.TotalSeconds;
                long got = results.Sum(r => Math.Max(r.Item1, 0));
                string err = results.Select(r => r.Item2).FirstOrDefault(e => e != null);
                bool ok = results.All(r => r.Item1 >= size);
                Check(ok ? $"HTTPS-загрузка {parallel}×10 МБ через туннель: {secs:F1} с, ≈{got * 8 / secs / 1e6:F1} Мбит/с всего"
                         : $"HTTPS-загрузка {parallel}×10 МБ: получено {got} б за {secs:F1} с{(err != null ? " — " + err : "")}", ok);
            }
            Console.WriteLine("    QUIC: " + c.Conn.Stats());
            c.Conn.Close("тест окончен");
            udp.Close();
        }

        private static async Task<Tuple<long, string>> Download(Hy2Client c, int size)
        {
            try
            {
                var s2 = await c.OpenTcpAsync("speed.cloudflare.com:443");
                using (var ns = new Hy2NetStream(s2))
                using (var tls = new SslStream(ns, false))
                {
                    await tls.AuthenticateAsClientAsync("speed.cloudflare.com");
                    await tls.WriteAsync(Encoding.ASCII.GetBytes($"GET /__down?bytes={size} HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"));
                    var buf = new byte[65536];
                    long total = 0; int headerEnd = -1; var head = new MemoryStream();
                    using (var cts = new CancellationTokenSource(90000))
                    {
                        while (total < size)
                        {
                            int n = await tls.ReadAsync(buf, 0, buf.Length, cts.Token);
                            if (n <= 0) break;
                            if (headerEnd < 0)
                            {
                                head.Write(buf, 0, n);
                                byte[] h = head.ToArray();
                                for (int i = 3; i < h.Length; i++)
                                    if (h[i - 3] == '\r' && h[i - 2] == '\n' && h[i - 1] == '\r' && h[i] == '\n') { headerEnd = i + 1; break; }
                                if (headerEnd >= 0) total = h.Length - headerEnd;
                            }
                            else total += n;
                        }
                    }
                    return Tuple.Create(total, (string)null);
                }
            }
            catch (Exception ex) { return Tuple.Create(-1L, ex.GetType().Name + ": " + ex.Message); }
        }

        private static async Task<byte[]> ReadWithTimeout(Hy2TcpStream s, int ms)
        {
            var t = s.ReadAsync();
            return await Task.WhenAny(t, Task.Delay(ms)) == t ? t.Result : null;
        }
    }

    // Поток Hysteria как System.IO.Stream — чтобы поверх него шёл обычный SslStream.
    internal sealed class Hy2NetStream : Stream
    {
        private readonly Hy2TcpStream _s;
        private byte[] _pend;
        private int _off;

        public Hy2NetStream(Hy2TcpStream s) { _s = s; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (_pend == null || _off >= _pend.Length)
            {
                _pend = await _s.ReadAsync();
                _off = 0;
                if (_pend == null) return 0;
            }
            int n = Math.Min(buffer.Length, _pend.Length - _off);
            _pend.AsMemory(_off, n).CopyTo(buffer);
            _off += n;
            return n;
        }

        public override Task<int> ReadAsync(byte[] b, int o, int c, CancellationToken ct) => ReadAsync(b.AsMemory(o, c), ct).AsTask();
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default) => await _s.WriteAsync(data.ToArray());
        public override Task WriteAsync(byte[] b, int o, int c, CancellationToken ct) => _s.WriteAsync(b.AsSpan(o, c).ToArray());
        public override int Read(byte[] b, int o, int c) => ReadAsync(b, o, c, default).GetAwaiter().GetResult();
        public override void Write(byte[] b, int o, int c) => WriteAsync(b, o, c, default).GetAwaiter().GetResult();
        public override void Flush() { }
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long o, SeekOrigin so) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) _s.Abort(); base.Dispose(disposing); }
    }
}
