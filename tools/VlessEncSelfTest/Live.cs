using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using VlessVpnTask;

// Живая проверка на настоящем сервере xray: ссылка vless:// (ws+tls, encryption=mlkem768…)
// читается из файла, UUID и ключ на экран не выводятся. По соединению: WS-апгрейд, рукопожатие
// шифрования VLESS, запрос VLESS к www.gstatic.com:80 и GET /generate_204 — ждём «204».
// Это одиночные соединения с ПК, системный VPN не включается.

namespace VlessEncSelfTest
{
    internal static partial class Program
    {
        private static async Task LiveTest(string linkFile, int count)
        {
            foreach (string line in File.ReadAllLines(linkFile).Where(l => l.StartsWith("vless://")))
            {
                var u = new Uri(line);
                var q = ParseQuery(u.Query);
                string sni = Get(q, "sni") ?? u.Host, host = Get(q, "host") ?? sni, path = Get(q, "path") ?? "/";
                int qi = path.IndexOf('?'); if (qi >= 0) path = path.Substring(0, qi);   // ?ed= уходит в заголовок, как у xray
                Guid uuid = Guid.Parse(Uri.UnescapeDataString(u.UserInfo));
                string enc = Get(q, "encryption");
                var cli = VlessEncClient.Get(u.Host + ":" + u.Port, enc);
                Console.WriteLine($"== {u.Host}:{u.Port} ws+tls, шифрование {cli.ModeLabel}, ключей {cli.KeyBytes.Length} ==");
                for (int i = 0; i < count; i++)
                {
                    bool aes = i != 2;           // третье соединение — ChaCha20-Poly1305 (сервер должен переключиться сам)
                    var sw = Stopwatch.StartNew();
                    string stage = "TCP+TLS+WS";
                    try
                    {
                        using (var ws = await MiniWs.ConnectAsync(u.Host, u.Port, sni, host, path))
                        {
                            long tWs = sw.ElapsedMilliseconds;
                            stage = "рукопожатие шифрования";
                            var conn = new VlessEncConn(cli, aes);
                            await conn.HandshakeAsync(d => ws.SendAsync(d), () => ws.ReceiveAsync());
                            long tHs = sw.ElapsedMilliseconds;
                            stage = "запрос VLESS";
                            byte[] header = VlessHeader(uuid, "www.gstatic.com", 80);
                            byte[] http = Encoding.ASCII.GetBytes("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n");
                            await ws.SendAsync(conn.Seal(VlessEncCrypto.Concat(header, http)));
                            var got = new List<byte>();
                            while (got.Count < 40)
                            {
                                byte[] chunk = await ws.ReceiveAsync();
                                if (chunk == null) break;
                                got.AddRange(conn.Open(chunk));
                            }
                            string resp = got.Count > 2 ? Encoding.ASCII.GetString(got.Skip(2 + got[1]).ToArray()) : "";
                            string first = resp.Split('\r')[0];
                            bool ok = got.Count > 2 && got[0] == 0 && first.Contains(" 204");
                            Check($"#{i + 1} {(conn.UsedZeroRtt ? "0-RTT" : "1-RTT")} {conn.CipherName}: «{first}» " +
                                  $"(WS {tWs} мс, рукопожатие +{tHs - tWs} мс, ответ +{sw.ElapsedMilliseconds - tHs} мс" +
                                  (conn.UsedZeroRtt ? "" : $", билет {conn.TicketSeconds} с") + ")", ok);
                        }
                    }
                    catch (Exception ex)
                    {
                        Check($"#{i + 1}: сбой на этапе «{stage}»: {ex.GetType().Name}: {ex.Message}", false);
                    }
                }
                return;   // один сервер достаточно; остальные строки — запасные
            }
        }

        private static byte[] VlessHeader(Guid uuid, string domain, int port)
        {
            var ms = new MemoryStream();
            ms.WriteByte(0);
            byte[] u = Convert.FromHexString(uuid.ToString("N"));
            ms.Write(u, 0, 16);
            ms.WriteByte(0);                       // addons
            ms.WriteByte(1);                       // TCP
            ms.WriteByte((byte)(port >> 8)); ms.WriteByte((byte)port);
            ms.WriteByte(2);
            byte[] d = Encoding.ASCII.GetBytes(domain);
            ms.WriteByte((byte)d.Length); ms.Write(d, 0, d.Length);
            return ms.ToArray();
        }

        private static Dictionary<string, string> ParseQuery(string query)
        {
            var r = new Dictionary<string, string>();
            foreach (var kv in query.TrimStart('?').Split('&'))
            {
                int e = kv.IndexOf('=');
                if (e > 0) r[kv.Substring(0, e)] = Uri.UnescapeDataString(kv.Substring(e + 1));
            }
            return r;
        }

        private static string Get(Dictionary<string, string> q, string k) { return q.TryGetValue(k, out var v) && v.Length > 0 ? v : null; }
    }

    // Минимальный клиент WebSocket поверх TLS: свой SNI, Host и путь, без системного прокси.
    internal sealed class MiniWs : IDisposable
    {
        private readonly TcpClient _tcp;
        private readonly SslStream _s;

        private MiniWs(TcpClient tcp, SslStream s) { _tcp = tcp; _s = s; }

        public static async Task<MiniWs> ConnectAsync(string addr, int port, string sni, string host, string path)
        {
            var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(addr, port);
            var ssl = new SslStream(tcp.GetStream(), false);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = sni,
                ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                RemoteCertificateValidationCallback = (a, b, c, d) => true
            });
            string key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
            string req = $"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0\r\n" +
                         $"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n";
            await ssl.WriteAsync(Encoding.ASCII.GetBytes(req));
            var head = new List<byte>();
            var one = new byte[1];
            while (head.Count < 8192)
            {
                if (await ssl.ReadAsync(one, 0, 1) != 1) throw new IOException("сервер закрыл соединение до ответа на WS-апгрейд");
                head.Add(one[0]);
                int n = head.Count;
                if (n >= 4 && head[n - 4] == '\r' && head[n - 3] == '\n' && head[n - 2] == '\r' && head[n - 1] == '\n') break;
            }
            string status = Encoding.ASCII.GetString(head.ToArray()).Split('\r')[0];
            if (!status.Contains(" 101")) throw new IOException("WS-апгрейд отклонён: " + status);
            return new MiniWs(tcp, ssl);
        }

        public async Task SendAsync(byte[] data)
        {
            var f = new List<byte> { 0x82 };
            if (data.Length < 126) f.Add((byte)(0x80 | data.Length));
            else if (data.Length < 65536) { f.Add(0x80 | 126); f.Add((byte)(data.Length >> 8)); f.Add((byte)data.Length); }
            else { f.Add(0x80 | 127); for (int i = 7; i >= 0; i--) f.Add((byte)((long)data.Length >> (8 * i))); }
            byte[] mask = RandomNumberGenerator.GetBytes(4);
            f.AddRange(mask);
            for (int i = 0; i < data.Length; i++) f.Add((byte)(data[i] ^ mask[i & 3]));
            await _s.WriteAsync(f.ToArray());
        }

        // null — закрытие (кадр close или обрыв)
        public async Task<byte[]> ReceiveAsync()
        {
            while (true)
            {
                byte[] h = await ReadExact(2);
                if (h == null) return null;
                int op = h[0] & 0x0F;
                long len = h[1] & 0x7F;
                if (len == 126) { var e = await ReadExact(2); len = (e[0] << 8) | e[1]; }
                else if (len == 127) { var e = await ReadExact(8); len = 0; foreach (var b in e) len = (len << 8) | b; }
                byte[] mask = (h[1] & 0x80) != 0 ? await ReadExact(4) : null;
                byte[] p = len > 0 ? await ReadExact((int)len) : new byte[0];
                if (p == null) return null;
                if (mask != null) for (int i = 0; i < p.Length; i++) p[i] ^= mask[i & 3];
                if (op == 8) return null;
                if (op == 9) continue;   // ping: для короткой проверки не отвечаем
                if (op == 10) continue;
                return p;
            }
        }

        private async Task<byte[]> ReadExact(int n)
        {
            var b = new byte[n];
            int o = 0;
            while (o < n)
            {
                int k = await _s.ReadAsync(b, o, n - o);
                if (k <= 0) return null;
                o += k;
            }
            return b;
        }

        public void Dispose() { try { _s.Dispose(); _tcp.Dispose(); } catch { } }
    }
}
