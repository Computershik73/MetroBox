using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using VlessVpnTask;
using MsQuicConnection = System.Net.Quic.QuicConnection;
using MsQuicStream = System.Net.Quic.QuicStream;

// Самотест Hysteria 2. Часть 1 — эталонные векторы RFC. Часть 2 — наш клиент против
// макета сервера Hysteria 2 на MsQuic: QUIC и TLS 1.3 у сервера чужие (Microsoft), поэтому
// это настоящая проверка совместимости, а не разговор кода с самим собой.

namespace Hy2SelfTest
{
    internal static partial class Program
    {
        private static int _pass, _fail;
        private const string Password = "секрет-hy2";      // не ASCII: проверяем путь UTF-8
        private const string AsciiPassword = "ascii-pass";

        private static async Task<int> Main(string[] args)
        {
            InstallBackend();
            if (args.Length >= 2 && args[0] == "live")
            {
                await LiveTest(args[1]);
                Console.WriteLine();
                Console.WriteLine("ИТОГ: прошло " + _pass + ", упало " + _fail + ".");
                return _fail == 0 ? 0 : 1;
            }
            Console.WriteLine("== Векторы ==");
            TestVectors();
            Console.WriteLine("== Совместимость с MsQuic ==");
            if (!QuicListener.IsSupported) { Console.WriteLine("  MsQuic недоступен — пропуск"); }
            else await TestInterop();
            Console.WriteLine();
            Console.WriteLine("ИТОГ: прошло " + _pass + ", упало " + _fail + ".");
            return _fail == 0 ? 0 : 1;
        }

        // ================= векторы =================

        private static void TestVectors()
        {
            // AES-128 (FIPS-197 прил. C.1) и сверка с .NET на случайных блоках.
            var aes = new AesBlock(H("000102030405060708090a0b0c0d0e0f"));
            Check("AES-128 FIPS-197", Hex(aes.Encrypt(H("00112233445566778899aabbccddeeff"), 0)) == "69c4e0d86a7b0430d8cdb78070b4c55a");
            var rnd = new Random(5); bool aesOk = true;
            for (int i = 0; i < 200 && aesOk; i++)
            {
                var k = new byte[16]; var b = new byte[16]; rnd.NextBytes(k); rnd.NextBytes(b);
                using (var a = Aes.Create()) { a.Key = k; aesOk = Hex(new AesBlock(k).Encrypt(b, 0)) == Hex(a.EncryptEcb(b, PaddingMode.None)); }
            }
            Check("AES-128 = .NET AES (200 случайных)", aesOk);

            // HKDF-SHA256 (RFC 5869, тест 1).
            byte[] prk = Hkdf.Extract(H("000102030405060708090a0b0c"), H("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"));
            Check("HKDF-Extract RFC 5869", Hex(prk) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
            Check("HKDF-Expand RFC 5869", Hex(Hkdf.Expand(prk, H("f0f1f2f3f4f5f6f7f8f9"), 42)) ==
                  "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
            using (var hm = new HMACSHA256(H("0102030405"))) Check("HMAC-SHA256 = .NET", Hex(Hkdf.Hmac(H("0102030405"), A("data"))) == Hex(hm.ComputeHash(A("data"))));

            // BLAKE2b-512 (RFC 7693 прил. A).
            Check("BLAKE2b-512('abc') RFC 7693", Hex(Blake2b.Hash(A("abc"), 64)) ==
                  "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

            // BLAKE2b-256 — им Salamander считает маску (hysteria: blake2b.Sum256(psk || salt)).
            // Эталоны из Python hashlib.blake2b(digest_size=32).
            Check("BLAKE2b-256('abc') = hashlib", Hex(Blake2b.Hash(A("abc"), 32)) == "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
            Check("Salamander: маска = BLAKE2b-256(psk||salt)", Hex(Blake2b.Hash(H("6f62667300010203040506" + "07"), 32)) == "171a7167fadefd6203a794b402688ef32730fe983a2641261649890ca71be2db");

            // RFC 9001 прил. A.1: ключи Initial из DCID 8394c8f03e515708.
            byte[] cs, ss;
            QuicKeys.InitialSecrets(H("8394c8f03e515708"), out cs, out ss);
            Check("RFC 9001 client_initial_secret", Hex(cs) == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
            Check("RFC 9001 server_initial_secret", Hex(ss) == "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b");
            Check("RFC 9001 client key/iv/hp",
                  Hex(Hkdf.ExpandLabel(cs, "quic key", null, 16)) == "1f369613dd76d5467730efcbe3b1a22d" &&
                  Hex(Hkdf.ExpandLabel(cs, "quic iv", null, 12)) == "fa044b2f42a3fd3b46fb255c" &&
                  Hex(Hkdf.ExpandLabel(cs, "quic hp", null, 16)) == "9f50449e04a0e810283a1e9933adedd2");
            Check("RFC 9001 server key/iv/hp",
                  Hex(Hkdf.ExpandLabel(ss, "quic key", null, 16)) == "cf3a5331653c364c88f0f379b6067e37" &&
                  Hex(Hkdf.ExpandLabel(ss, "quic iv", null, 12)) == "0ac1493ca1905853b0bba03e" &&
                  Hex(Hkdf.ExpandLabel(ss, "quic hp", null, 16)) == "c206b8d9b9f0f37644430b490eeaa314");
            // Маски защиты заголовка (A.2 клиент, A.3 сервер).
            var ck = new QuicKeys(cs); var sk = new QuicKeys(ss);
            Check("RFC 9001 A.2 маска заголовка", Hex(ck.HpMask(H("d1b1c98dd7689fb8ec11d242b123dc9b"), 0)).StartsWith("437b9aec36"));
            Check("RFC 9001 A.3 маска заголовка", Hex(sk.HpMask(H("2cd0991cd25b0aac406a5816b6394100"), 0)).StartsWith("2ec0d8356a"));

            // RFC 9000 прил. A.1 (varint) и A.3 (номер пакета).
            Func<string, ulong> vi = h => { int p = 0; return QuicVarInt.Read(H(h), ref p); };
            Check("varint RFC 9000 A.1", vi("c2197c5eff14e88c") == 151288809941952652UL && vi("9d7f3e7d") == 494878333 &&
                  vi("7bbd") == 15293 && vi("25") == 37 && vi("4025") == 37);
            Check("varint запись/чтение", Hex(QuicVarInt.Encode(151288809941952652UL)) == "c2197c5eff14e88c" && Hex(QuicVarInt.Encode(15293)) == "7bbd");
            Check("номер пакета RFC 9000 A.3", QuicKeys.DecodePn(0xa82f30ea, true, 0x9b32, 2) == 0xa82f9b32);
            Check("RFC 9001 A.5: секрет следующего поколения (quic ku)",
                  Hex(Hkdf.ExpandLabel(H("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"), "quic ku", null, 32)) ==
                  "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9");

            // QPACK: таблица, кодирование/разбор, Huffman (RFC 7541 C.6.1: "302" = 64 02).
            Check("QPACK: статическая таблица 99 записей", Qpack.StaticCount == 99);
            Check("Huffman RFC 7541 '302'", Qpack.HuffmanDecode(H("6402"), 0, 2) == "302");
            Check("Huffman 'true'", Qpack.HuffmanDecode(H("4d9697"), 0, 3) == "true");
            // RFC 7541, прил. C.4 и C.6: строки с кодами длиннее 6 бит (w, x, y, k, M, G, …).
            var rfc = new[]
            {
                ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"), ("no-cache", "a8eb10649cbf"),
                ("custom-key", "25a849e95ba97d7f"), ("custom-value", "25a849e95bb8e8b4bf"),
                ("private", "aec3771a4b"), ("gzip", "9bd9ab"),
                ("Mon, 21 Oct 2013 20:13:21 GMT", "d07abe941054d444a8200595040b8166e082a62d1bff"),
                ("https://www.example.com", "9d29ad171863c78f0b97c8e9ae82ae43d3"),
                ("foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                 "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007")
            };
            int rfcOk = 0;
            foreach (var (text, hex) in rfc) { var e = H(hex); if (Qpack.HuffmanDecode(e, 0, e.Length) == text) rfcOk++; else Console.WriteLine("    не сошлось: " + text); }
            Check($"Huffman RFC 7541 C.4/C.6: {rfcOk}/{rfc.Length} строк", rfcOk == rfc.Length);
            var hr = new Random(3); bool huffOk = true;
            for (int i = 0; i < 2000 && huffOk; i++)
            {
                var raw = new byte[hr.Next(0, 60)]; hr.NextBytes(raw);
                var enc = HuffmanEncode(raw);
                string hgot = Qpack.HuffmanDecode(enc, 0, enc.Length);
                huffOk = hgot != null && Hex(Encoding.UTF8.GetBytes(hgot)) == Hex(Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(raw)));
            }
            Check("Huffman: 2000 случайных строк из всех 256 байтов — туда и обратно", huffOk);
            Check("Huffman: хвост из нулей / длиннее 7 бит / EOS отвергнуты",
                  Qpack.HuffmanDecode(H("1f00"), 0, 2) == null && Qpack.HuffmanDecode(H("1fff"), 0, 2) == null
                  && Qpack.HuffmanDecode(H("fffffffc"), 0, 4) == null);
            {
                // Ответ, как его шлёт quic-go: имя заголовка сжато Хаффманом целиком.
                var o = new List<byte> { 0x00, 0x00 };
                var nm = HuffmanEncode(Encoding.ASCII.GetBytes("hysteria-cc-rx"));
                Qpack.WriteInt(o, 0x28, 3, (ulong)nm.Length); o.AddRange(nm);
                var vl = HuffmanEncode(Encoding.ASCII.GetBytes("auto"));
                Qpack.WriteInt(o, 0x80, 7, (ulong)vl.Length); o.AddRange(vl);
                var d = Qpack.Decode(o.ToArray());
                Check("QPACK: имя заголовка в Huffman (hysteria-cc-rx: auto, как у quic-go)",
                      d.Count == 1 && d[0].Key == "hysteria-cc-rx" && d[0].Value == "auto");
            }
            var hs = new List<KeyValuePair<string, string>> { KV(":method", "POST"), KV(":path", "/auth"), KV(":authority", "hysteria"),
                KV(":status", "233"), KV("hysteria-auth", "п@роль"), KV("x-long", new string('z', 300)) };
            var back = Qpack.Decode(Qpack.Encode(hs));
            bool same = back.Count == hs.Count;
            for (int i = 0; same && i < hs.Count; i++) same = back[i].Key == hs[i].Key && back[i].Value == hs[i].Value;
            Check("QPACK кодирование → разбор", same);

            // Salamander: туда и обратно через петлю.
            var loop = new LoopTransport();
            var s1 = new SalamanderTransport(loop, "obfs"); byte[] got = null;
            s1.SetReceiver(x => got = x);
            var payload = new byte[1200]; rnd.NextBytes(payload);
            s1.Send(payload);
            Check("Salamander туда-обратно, +8 байт соли", got != null && Hex(got) == Hex(payload) && loop.Last.Length == 1208 && Hex(loop.Last).IndexOf(Hex(payload)) < 0);
        }

        private sealed class LoopTransport : IUdpTransport
        {
            private Action<byte[]> _cb; public byte[] Last;
            public void Send(byte[] d) { Last = d; _cb?.Invoke(d); }
            public void SetReceiver(Action<byte[]> cb) { _cb = cb; }
            public void Close() { }
        }

        // ================= взаимодействие с MsQuic =================

        private static async Task TestInterop()
        {
            var cert = MakeCert();
            var echo = new TcpListener(IPAddress.Loopback, 0);
            echo.Start();
            _ = Task.Run(() => EchoLoop(echo));
            int echoPort = ((IPEndPoint)echo.LocalEndpoint).Port;

            await using var server = await FakeHy2Server.StartAsync(cert, Password);
            var ep = server.EndPoint;
            Console.WriteLine("  сервер MsQuic на " + ep + ", эхо на 127.0.0.1:" + echoPort);

            // 1) Авторизация.
            var client = await Connect(ep, Password, 0);
            Check("QUIC+TLS с MsQuic, авторизация 233", client.IsAlive, client.Error);
            Check("сервер сообщил Hysteria-UDP: true (через Huffman)", client.UdpSupported);
            if (!client.IsAlive) return;

            // 2) Один поток: 1 МБ туда и обратно.
            Check("TCP-поток: 1 МБ эхо", await EchoTest(client, echoPort, 1 << 20, 1), "");

            // 3) 8 параллельных потоков по 512 КБ.
            Check("8 потоков параллельно по 512 КБ", await EchoTest(client, echoPort, 512 << 10, 8), "");

            // 3a) Обновление ключей 1-RTT по нашей инициативе: MsQuic обязан ответить пакетами
            //     новой фазы, а мы — перейти на них приёмом. Дважды подряд, с передачей между.
            bool ku1 = client.Conn.ForceKeyUpdate();
            bool kuData1 = await EchoTest(client, echoPort, 1 << 20, 2);
            bool ku2 = client.Conn.ForceKeyUpdate();
            bool kuData2 = await EchoTest(client, echoPort, 1 << 20, 2);
            Check("обновление ключей ×2 против MsQuic, данные целы", ku1 && ku2 && kuData1 && kuData2 && client.Conn.KeyUpdates >= 2,
                  "ku1=" + ku1 + " ku2=" + ku2 + " данные=" + kuData1 + "/" + kuData2 + " обновлений=" + client.Conn.KeyUpdates);

            // 4) Ошибка подключения к адресу (TCPResponse с ошибкой).
            var bad = await client.OpenTcpAsync("127.0.0.1:1");
            byte[] r = await bad.ReadAsync();
            Check("TCPResponse ошибка → поток закрыт с причиной", r == null && bad.Error != null && bad.Error.Contains("не подключился"), bad.Error);
            Console.WriteLine("  статистика: " + client.Conn.Stats());
            client.Conn.Close("тест окончен");

            // 5) Потери 3% в обе стороны.
            var lossy = await Connect(ep, Password, 0.03);
            Check("подключение при потерях 3%", lossy.IsAlive, lossy.Error);
            if (lossy.IsAlive)
            {
                Check("4 потока по 512 КБ при потерях 3%", await EchoTest(lossy, echoPort, 512 << 10, 4), "");
                Console.WriteLine("  статистика с потерями: " + lossy.Conn.Stats());
                lossy.Conn.Close("тест окончен");
            }

            // 6) Неверный пароль.
            var wrong = await Connect(ep, "не тот", 0);
            Check("неверный пароль → отказ с причиной", !wrong.IsAlive && wrong.Error != null && wrong.Error.Contains("отклонена"), wrong.Error);

            // 7) Независимый HTTP/3-клиент (.NET HttpClient) против нашего разбора QPACK на сервере.
            //    HttpClient шлёт заголовки только в ASCII — отдельный сервер с ASCII-паролем.
            await using (var asciiServer = await FakeHy2Server.StartAsync(cert, AsciiPassword))
                Check("HttpClient HTTP/3 → наш разбор QPACK → 233", await HttpClientAuth(asciiServer.EndPoint), asciiServer.LastAuthNote);

            echo.Stop();
        }

        private static async Task<Hy2Client> Connect(IPEndPoint ep, string password, double loss)
        {
            var udp = new UdpClientTransport(ep, loss);
            var opts = new Hy2Options { Password = password, Sni = "localhost", ConnectTimeoutMs = 8000 };
            return await Hy2Client.ConnectAsync(opts, udp, s => { if (Environment.GetEnvironmentVariable("HY2_VERBOSE") == "1") Console.WriteLine("    " + s); });
        }

        private static async Task<bool> EchoTest(Hy2Client c, int echoPort, int size, int streams)
        {
            var sw = Stopwatch.StartNew();
            var tasks = new List<Task<bool>>();
            for (int i = 0; i < streams; i++)
            {
                int seed = i;
                tasks.Add(Task.Run(async () =>
                {
                    var s = await c.OpenTcpAsync("127.0.0.1:" + echoPort);
                    var data = new byte[size]; new Random(seed).NextBytes(data);
                    var writer = Task.Run(async () =>
                    {
                        for (int off = 0; off < size; off += 16384)
                        {
                            int n = Math.Min(16384, size - off);
                            var piece = new byte[n]; Buffer.BlockCopy(data, off, piece, 0, n);
                            await s.WriteAsync(piece);
                        }
                    });
                    var got = new MemoryStream();
                    while (got.Length < size)
                    {
                        var rt = s.ReadAsync();
                        if (await Task.WhenAny(rt, Task.Delay(30000)) != rt) { Console.WriteLine("    поток " + seed + ": тишина 30 с на " + got.Length); return false; }
                        if (rt.Result == null) { Console.WriteLine("    поток " + seed + ": закрыт на " + got.Length + " (" + s.Error + ")"); return false; }
                        got.Write(rt.Result, 0, rt.Result.Length);
                    }
                    await writer;
                    s.Abort();
                    return Hex(got.ToArray()) == Hex(data);
                }));
            }
            bool[] res = await Task.WhenAll(tasks);
            sw.Stop();
            double mb = (double)size * streams * 2 / (1 << 20);
            Console.WriteLine($"    {streams}×{size >> 10} КБ: {sw.ElapsedMilliseconds} мс, ~{mb / sw.Elapsed.TotalSeconds:F1} МБ/с (туда+обратно)");
            foreach (var b in res) if (!b) return false;
            return true;
        }

        private static async Task<bool> HttpClientAuth(IPEndPoint ep)
        {
            try
            {
                using var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
                using var http = new HttpClient(h) { DefaultRequestVersion = HttpVersion.Version30, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };
                var req = new HttpRequestMessage(HttpMethod.Post, "https://127.0.0.1:" + ep.Port + "/auth") { Version = HttpVersion.Version30, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
                req.Headers.Host = "hysteria";
                req.Headers.TryAddWithoutValidation("Hysteria-Auth", AsciiPassword);
                req.Headers.TryAddWithoutValidation("Hysteria-CC-RX", "0");
                var resp = await http.SendAsync(req);
                return (int)resp.StatusCode == 233;
            }
            catch (Exception ex) { Console.WriteLine("    HttpClient: " + ex.GetBaseException().Message); return false; }
        }

        private static async Task EchoLoop(TcpListener l)
        {
            while (true)
            {
                TcpClient c;
                try { c = await l.AcceptTcpClientAsync(); } catch { return; }
                _ = Task.Run(async () =>
                {
                    using (c)
                    {
                        var ns = c.GetStream(); var buf = new byte[65536];
                        try { int n; while ((n = await ns.ReadAsync(buf)) > 0) await ns.WriteAsync(buf.AsMemory(0, n)); } catch { }
                    }
                });
            }
        }

        private static X509Certificate2 MakeCert()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost"); san.AddIpAddress(IPAddress.Loopback);
            req.CertificateExtensions.Add(san.Build());
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            using var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            // Schannel/MsQuic не берёт эфемерный ключ — переимпортируем через PFX.
            return new X509Certificate2(c.Export(X509ContentType.Pfx), (string)null, X509KeyStorageFlags.Exportable);
        }

        // ================= мелочи =================

        private static void InstallBackend()
        {
            ProtoBackend.AesGcm = k => new NetAesGcm(k);
            ProtoBackend.AesEcbEncryptBlock = (k, b) => { using var a = Aes.Create(); a.Key = k; return a.EncryptEcb(b, PaddingMode.None); };
            ProtoBackend.Md5 = d => MD5.HashData(d);
            ProtoBackend.FillRandom = b => RandomNumberGenerator.Fill(b);
        }

        private sealed class NetAesGcm : IAeadCipher
        {
            private readonly AesGcm _g;
            public NetAesGcm(byte[] key) { _g = new AesGcm(key, 16); }
            public byte[] Seal(byte[] nonce, byte[] aad, byte[] plain)
            {
                var o = new byte[plain.Length + 16];
                _g.Encrypt(nonce, plain, o.AsSpan(0, plain.Length), o.AsSpan(plain.Length), aad);
                return o;
            }
            public byte[] Open(byte[] nonce, byte[] aad, byte[] ct)
            {
                if (ct.Length < 16) return null;
                var pt = new byte[ct.Length - 16];
                try { _g.Decrypt(nonce, ct.AsSpan(0, pt.Length), ct.AsSpan(pt.Length), pt, aad); return pt; }
                catch (CryptographicException) { return null; }
            }
        }

        internal static void Check(string name, bool ok, string detail = "")
        {
            if (ok) _pass++; else _fail++;
            Console.WriteLine((ok ? "  ok    " : "  FAIL  ") + name + (ok || string.IsNullOrEmpty(detail) ? "" : "  → " + detail));
        }

        private static KeyValuePair<string, string> KV(string k, string v) => new KeyValuePair<string, string>(k, v);
        internal static byte[] A(string s) => Encoding.UTF8.GetBytes(s);
        internal static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

        // Кодировщик Хаффмана по той же таблице RFC 7541 (в клиенте он не нужен — только для тестов).
        internal static byte[] HuffmanEncode(byte[] s)
        {
            var o = new List<byte>();
            ulong acc = 0; int bits = 0;
            foreach (byte c in s)
            {
                acc = (acc << Qpack.HuffLens[c]) | Qpack.HuffCodes[c];
                bits += Qpack.HuffLens[c];
                while (bits >= 8) { o.Add((byte)(acc >> (bits - 8))); bits -= 8; }
            }
            if (bits > 0) o.Add((byte)((acc << (8 - bits)) | (0xFFu >> bits)));
            return o.ToArray();
        }
        internal static byte[] H(string h) => Convert.FromHexString(h);
    }

    // UDP через System.Net.Sockets с искусственными потерями в обе стороны.
    internal sealed class UdpClientTransport : IUdpTransport
    {
        private readonly UdpClient _u;
        private readonly IPEndPoint _remote;
        private readonly double _loss;
        private readonly Random _r = new Random(11);
        private Action<byte[]> _cb;
        private volatile bool _closed;

        public UdpClientTransport(IPEndPoint remote, double loss, IPAddress bind = null)
        {
            _u = new UdpClient(new IPEndPoint(bind ?? IPAddress.Loopback, 0));
            _remote = remote; _loss = loss;
            _u.Client.ReceiveBufferSize = 4 << 20;
            _ = Task.Run(ReceiveLoop);
        }

        private bool Drop() { lock (_r) return _loss > 0 && _r.NextDouble() < _loss; }

        private async Task ReceiveLoop()
        {
            while (!_closed)
            {
                UdpReceiveResult res;
                try { res = await _u.ReceiveAsync(); } catch { return; }
                if (Drop()) continue;
                _cb?.Invoke(res.Buffer);
            }
        }

        public void Send(byte[] d) { if (_closed || Drop()) return; try { _u.Send(d, d.Length, _remote); } catch { } }
        public void SetReceiver(Action<byte[]> cb) { _cb = cb; }
        public void Close() { _closed = true; _u.Dispose(); }
    }

    // Макет сервера Hysteria 2 на MsQuic: HTTP/3 POST /auth → 233, затем TCPRequest → TCP-прокси.
    internal sealed class FakeHy2Server : IAsyncDisposable
    {
        private QuicListener _l;
        private string _password;
        public IPEndPoint EndPoint => _l.LocalEndPoint;
        public string LastAuthNote = "";

        public static async Task<FakeHy2Server> StartAsync(X509Certificate2 cert, string password)
        {
            var s = new FakeHy2Server { _password = password };
            var alpn = new List<SslApplicationProtocol> { SslApplicationProtocol.Http3 };
            s._l = await QuicListener.ListenAsync(new QuicListenerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                ApplicationProtocols = alpn,
                ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
                {
                    DefaultStreamErrorCode = 0x10c,
                    DefaultCloseErrorCode = 0x100,
                    MaxInboundBidirectionalStreams = 200,
                    MaxInboundUnidirectionalStreams = 10,
                    IdleTimeout = TimeSpan.FromSeconds(30),
                    ServerAuthenticationOptions = new SslServerAuthenticationOptions { ApplicationProtocols = alpn, ServerCertificate = cert }
                })
            });
            _ = Task.Run(s.AcceptLoop);
            return s;
        }

        private async Task AcceptLoop()
        {
            while (true)
            {
                MsQuicConnection c;
                try { c = await _l.AcceptConnectionAsync(); } catch { return; }
                _ = Task.Run(() => Serve(c));
            }
        }

        private async Task Serve(MsQuicConnection c)
        {
            try
            {
                // Свой управляющий поток HTTP/3 с SETTINGS — как у настоящего сервера.
                var ctrl = await c.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
                await ctrl.WriteAsync(VlessVpnTask.Http3.ControlStreamPreamble());
                bool authed = false;
                while (true)
                {
                    var st = await c.AcceptInboundStreamAsync();
                    if (st.Type == QuicStreamType.Unidirectional) { _ = Drain(st); continue; }
                    if (!authed) authed = await HandleAuth(st);
                    else _ = Task.Run(() => HandleTcp(st));
                }
            }
            catch { }
        }

        private static async Task Drain(MsQuicStream s) { var b = new byte[4096]; try { while (await s.ReadAsync(b) > 0) { } } catch { } }

        private async Task<bool> HandleAuth(MsQuicStream st)
        {
            var buf = new List<byte>(); var tmp = new byte[8192];
            List<KeyValuePair<string, string>> req = null;
            while (req == null)
            {
                int n = await st.ReadAsync(tmp);
                if (n == 0) break;
                for (int i = 0; i < n; i++) buf.Add(tmp[i]);
                ulong type; byte[] payload;
                while (req == null && VlessVpnTask.Http3.TryReadFrame(buf, out type, out payload))
                    if (type == VlessVpnTask.Http3.FrameHeaders) req = Qpack.Decode(payload);
            }
            string Get(string k) { foreach (var kv in req ?? new()) if (kv.Key == k) return kv.Value; return null; }
            bool ok = req != null && Get(":method") == "POST" && Get(":path") == "/auth" &&
                      (Get(":authority") == "hysteria" || Get("host") == "hysteria") && Get("hysteria-auth") == _password;
            LastAuthNote = req == null ? "нет заголовков" : string.Join("; ", req.ConvertAll(kv => kv.Key + "=" + (kv.Key == "hysteria-padding" ? "<" + kv.Value.Length + ">" : kv.Value)));

            // Ответ: :status 233 литералом со ссылкой на имя (как quic-go) и hysteria-udp: true в Huffman.
            var o = new List<byte> { 0x00, 0x00 };
            Qpack.WriteInt(o, 0x50, 4, 24); var st233 = Encoding.ASCII.GetBytes(ok ? "233" : "404"); Qpack.WriteInt(o, 0, 7, (ulong)st233.Length); o.AddRange(st233);
            if (ok)
            {
                // Как quic-go: и имя, и значение сжаты Хаффманом («y» — 7-битный код).
                var name = Program.HuffmanEncode(Encoding.ASCII.GetBytes("hysteria-udp"));
                Qpack.WriteInt(o, 0x28, 3, (ulong)name.Length); o.AddRange(name);
                Qpack.WriteInt(o, 0x80, 7, 3); o.AddRange(Convert.FromHexString("4d9697")); // "true" в Huffman
            }
            await st.WriteAsync(VlessVpnTask.Http3.Frame(VlessVpnTask.Http3.FrameHeaders, o.ToArray()), true);
            return ok;
        }

        private static async Task HandleTcp(MsQuicStream st)
        {
            try
            {
                var head = new List<byte>(); var tmp = new byte[65536];
                string addr = null; int consumed = 0;
                while (addr == null)
                {
                    int n = await st.ReadAsync(tmp);
                    if (n == 0) return;
                    for (int i = 0; i < n; i++) head.Add(tmp[i]);
                    var b = head.ToArray(); int p = 0; ulong id, al, pl;
                    if (!QuicVarInt.TryRead(b, b.Length, ref p, out id) || !QuicVarInt.TryRead(b, b.Length, ref p, out al) || (ulong)(b.Length - p) < al) continue;
                    string a = Encoding.UTF8.GetString(b, p, (int)al); p += (int)al;
                    if (!QuicVarInt.TryRead(b, b.Length, ref p, out pl) || (ulong)(b.Length - p) < pl) continue;
                    p += (int)pl;
                    if (id != 0x401) return;
                    addr = a; consumed = p;
                }
                var colon = addr.LastIndexOf(':');
                var tcp = new TcpClient();
                try { await tcp.ConnectAsync(addr.Substring(0, colon), int.Parse(addr.Substring(colon + 1))); }
                catch (Exception ex)
                {
                    var err = new List<byte> { 0x01 }; var m = Encoding.UTF8.GetBytes(ex.Message.Split('.')[0]);
                    QuicVarInt.Write(err, (ulong)m.Length); err.AddRange(m); QuicVarInt.Write(err, 0);
                    await st.WriteAsync(err.ToArray(), true);
                    return;
                }
                var ok = new List<byte> { 0x00 }; QuicVarInt.Write(ok, 0); QuicVarInt.Write(ok, 4); ok.AddRange(new byte[4]);
                await st.WriteAsync(ok.ToArray());
                var ns = tcp.GetStream();
                if (head.Count > consumed) await ns.WriteAsync(head.ToArray(), consumed, head.Count - consumed);
                var up = Task.Run(async () => { int n; try { while ((n = await st.ReadAsync(tmp)) > 0) await ns.WriteAsync(tmp, 0, n); } catch { } tcp.Client.Shutdown(SocketShutdown.Send); });
                var buf2 = new byte[65536];
                try { int n; while ((n = await ns.ReadAsync(buf2)) > 0) await st.WriteAsync(buf2.AsMemory(0, n)); } catch { }
                st.CompleteWrites();
                await up;
            }
            catch { }
        }

        public async ValueTask DisposeAsync() { await _l.DisposeAsync(); }
    }
}
