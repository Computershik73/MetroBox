using System;
using System.Linq;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using VlessVpnTask;

// Самотест протокольного слоя (ProtoCrypto.cs + ProtoCodecs.cs) на ПК.
// Эталоны: стандартные векторы хешей; векторы чанков VMess из CS-Ray, сверенные там с
// Xray 25.8.3; KDF — против независимого вложенного HMAC на HMACSHA256; полный обмен
// VMess — против независимой «серверной» стороны, написанной здесь же на .NET-крипто.

namespace ProtoSelfTest
{
    internal static class Program
    {
        private static int _pass, _fail;

        private static int Main()
        {
            InstallBackend();

            TestHashes();
            TestShake();
            TestKdf();
            TestTrojan();
            TestVmessChunkVectors();
            TestVmessServerChunkVector();
            TestVmessRoundTrip(fixedRandom: true);
            for (int i = 0; i < 20; i++) TestVmessRoundTrip(fixedRandom: false);
            TestTlsFragment();
            TestBypass();

            Console.WriteLine();
            Console.WriteLine("ИТОГ: прошло " + _pass + ", упало " + _fail + ".");
            return _fail == 0 ? 0 : 1;
        }

        // ---------- нарезка ClientHello (порт FragmentWriter из xray) ----------

        private static void TestTlsFragment()
        {
            var rnd = new Random(42);
            var body = new byte[517]; rnd.NextBytes(body);
            var record = new byte[5 + body.Length];
            record[0] = 22; record[1] = 3; record[2] = 1; record[3] = (byte)(body.Length >> 8); record[4] = (byte)body.Length;
            Buffer.BlockCopy(body, 0, record, 5, body.Length);

            var one = TlsFragmentPlan.Parse("tlshello", "10-20", "0", "тест");
            var chunks = one.Split(record);
            bool okRecords = chunks.Count == 1;
            var payload = new List<byte>(); int recs = 0; bool lens = true;
            byte[] all = chunks[0];
            for (int p = 0; p < all.Length;)
            {
                okRecords &= all[p] == 22 && all[p + 1] == 3 && all[p + 2] == 1;
                int l = (all[p + 3] << 8) | all[p + 4];
                bool last = p + 5 + l == all.Length;
                lens &= l >= 1 && (l >= 10 && l < 20 || last);
                for (int i = 0; i < l; i++) payload.Add(all[p + 5 + i]);
                p += 5 + l; recs++;
            }
            Check("нарезка tlshello 10-20, interval 0: одна отправка, записи 10–19 б, сообщение цело (" + recs + " записей)",
                  okRecords && lens && recs > 25 && Hex(payload.ToArray()) == Hex(body));

            var spaced = TlsFragmentPlan.Parse("tlshello", "30", "5-10", "тест").Split(record);
            bool sep = spaced.Count == (body.Length + 29) / 30;
            var back = new List<byte>();
            foreach (var c in spaced) { sep &= c[0] == 22 && ((c[3] << 8) | c[4]) == c.Length - 5; for (int i = 5; i < c.Length; i++) back.Add(c[i]); }
            Check("нарезка tlshello с паузой: по отправке на запись (" + spaced.Count + ")", sep && Hex(back.ToArray()) == Hex(body));

            var tail = new byte[record.Length + 7]; Buffer.BlockCopy(record, 0, tail, 0, record.Length);
            var withTail = one.Split(tail);
            Check("нарезка: байты после записи уходят следом без изменений", withTail.Count == 2 && withTail[1].Length == 7);

            var raw = TlsFragmentPlan.Parse("1-3", "10-20", "1", "тест").Split(record);
            var rawBack = new List<byte>(); bool rawLens = true;
            for (int i = 0; i < raw.Count; i++) { rawLens &= raw[i].Length >= 10 && raw[i].Length < 20 || i == raw.Count - 1; rawBack.AddRange(raw[i]); }
            Check("нарезка packets 1-3: сырые куски 10–19 б, поток цел", rawLens && raw.Count > 25 && Hex(rawBack.ToArray()) == Hex(record));

            Check("нарезка: packets 2-5 не трогает ClientHello, мусор отвергается",
                  TlsFragmentPlan.Parse("2-5", "10-20", "0", "") == null && TlsFragmentPlan.Parse("tlshello", "x", "0", "") == null
                  && TlsFragmentPlan.Parse("tlshello", "0", "0", "") == null);
            var notTls = new byte[] { 0x17, 3, 3, 0, 2, 1, 2 };
            Check("нарезка: не-handshake запись уходит как есть", one.Split(notTls).Count == 1 && one.Split(notTls)[0].Length == 7);
        }

        // ---------- мимо VPN: правила и DNS ----------

        private static void TestBypass()
        {
            var def = BypassRules.Build(true, null);
            string[] yes = { "gosuslugi.ru", "esia.gosuslugi.ru", "lk.nalog.ru", "www.kinopoisk.ru", "zakupki.gov.ru", "online.sberbank.ru", "WWW.OZON.RU." };
            string[] no = { "notgosuslugi.ru", "gov.ru.example.com", "google.com", "youtube.com", "telegram.org", "" };
            Check("мимо VPN: встроенный список — свои домены и поддомены да, похожие и чужие нет",
                  yes.All(def.Matches) && !no.Any(def.Matches));

            var sub = BypassRules.Build(false, "keyword:yandex\nfull:exact.ru\ndomain:gov.ru\nkinopoisk\ngeosite:category-ru\nregexp:.*");
            Check("мимо VPN: правила подписки keyword/full/domain/голая строка, geosite и regexp пропущены",
                  sub.Matches("music.yandex.by") && sub.Matches("exact.ru") && !sub.Matches("a.exact.ru")
                  && sub.Matches("mos.gov.ru") && sub.Matches("hd.kinopoisk.ru") && !sub.Matches("gosuslugi.ru") && sub.Count == 4);

            bool fromSub;
            var withSub = BypassRules.ForSession("keyword:ozon.ru\nkeyword:avito.ru", out fromSub);
            bool a = fromSub && withSub.Matches("www.ozon.ru") && !withSub.Matches("gosuslugi.ru") && !withSub.Matches("cdn1.ozonusercontent.com");
            var noRules = BypassRules.ForSession("", out fromSub);
            bool b = !fromSub && noRules.Matches("gosuslugi.ru") && noRules.Matches("cdn1.ozonusercontent.com");
            var geo = BypassRules.ForSession("geosite:category-ru\nregexp:.*\\.ru$", out fromSub);
            bool c = !fromSub && geo.Matches("gosuslugi.ru");
            Check("мимо VPN: правила подписки заменяют встроенный список; без правил (или только geosite) — встроенный", a && b && c);

            byte[] q = DnsWire.BuildQueryA(0x1234, "esia.gosuslugi.ru");
            Check("DNS: запрос A", Hex(q) == "123401000001000000000000" + "0465736961" + "09676f7375736c756769" + "027275" + "00" + "00010001");

            // Ответ: CNAME → A, A; имена через указатели сжатия.
            var r = new List<byte>(q); r[2] = 0x81; r[3] = 0x80; r[7] = 3;
            r.AddRange(H("c00c" + "0005" + "0001" + "0000012c" + "0006" + "03616263c011"));
            r.AddRange(H("c02f" + "0001" + "0001" + "00000e10" + "0004" + "c0a80001"));
            r.AddRange(H("c02f" + "0001" + "0001" + "0000003c" + "0004" + "0a000002"));
            var ips = DnsWire.ParseA(r.ToArray(), 0x1234, out int ttl, out int rcode);
            Check("DNS: CNAME пропущен, два A, наименьший TTL", ips != null && ips.Count == 2 && ips[0][0] == 192 && ips[1][0] == 10 && ttl == 60 && rcode == 0);
            Check("DNS: чужой id отвергнут", DnsWire.ParseA(r.ToArray(), 0x4321, out ttl, out rcode) == null);
            var nx = new List<byte>(q); nx[2] = 0x81; nx[3] = 0x83;
            var none = DnsWire.ParseA(nx.ToArray(), 0x1234, out ttl, out rcode);
            Check("DNS: NXDOMAIN — пусто и rcode 3", none != null && none.Count == 0 && rcode == 3);

            try
            {
                using (var u = new System.Net.Sockets.UdpClient())
                {
                    u.Client.ReceiveTimeout = 4000;
                    var ep = new System.Net.IPEndPoint(System.Net.IPAddress.Parse("77.88.8.8"), 53);
                    var lq = DnsWire.BuildQueryA(0x0bad, "gosuslugi.ru");
                    u.Send(lq, lq.Length, ep);
                    var resp = u.Receive(ref ep);
                    var live = DnsWire.ParseA(resp, 0x0bad, out ttl, out rcode);
                    Check("DNS вживую: 77.88.8.8 → gosuslugi.ru = " + (live != null && live.Count > 0 ? string.Join(".", live[0]) : "—"),
                          live != null && live.Count > 0);
                }
            }
            catch (Exception ex) { Console.WriteLine("  (живой DNS-запрос не прошёл: " + ex.Message + ")"); }
        }

        // ---------- мост к .NET вместо WinRT ----------

        private sealed class NetAesGcm : IAeadCipher
        {
            private readonly AesGcm _g;
            public NetAesGcm(byte[] key) { _g = new AesGcm(key, 16); }
            public byte[] Seal(byte[] nonce, byte[] aad, byte[] plain)
            {
                var ct = new byte[plain.Length];
                var tag = new byte[16];
                _g.Encrypt(nonce, plain, ct, tag, aad);
                var o = new byte[ct.Length + 16];
                Buffer.BlockCopy(ct, 0, o, 0, ct.Length);
                Buffer.BlockCopy(tag, 0, o, ct.Length, 16);
                return o;
            }
            public byte[] Open(byte[] nonce, byte[] aad, byte[] cipherAndTag)
            {
                if (cipherAndTag.Length < 16) return null;
                var ct = new byte[cipherAndTag.Length - 16];
                var tag = new byte[16];
                Buffer.BlockCopy(cipherAndTag, 0, ct, 0, ct.Length);
                Buffer.BlockCopy(cipherAndTag, ct.Length, tag, 0, 16);
                var pt = new byte[ct.Length];
                try { _g.Decrypt(nonce, ct, tag, pt, aad); return pt; }
                catch (CryptographicException) { return null; }
            }
        }

        private static void InstallBackend()
        {
            ProtoBackend.AesGcm = k => new NetAesGcm(k);
            ProtoBackend.AesEcbEncryptBlock = (k, b) => { using (var a = Aes.Create()) { a.Key = k; return a.EncryptEcb(b, PaddingMode.None); } };
            ProtoBackend.Md5 = d => MD5.HashData(d);
            ProtoBackend.FillRandom = b => RandomNumberGenerator.Fill(b);
        }

        // ---------- хеши ----------

        private static void TestHashes()
        {
            Check("SHA-256('')", Hex(Sha2.Sha256(new byte[0])) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
            Check("SHA-256('abc')", Hex(Sha2.Sha256(A("abc"))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
            Check("SHA-224('')", Hex(Sha2.Sha224(new byte[0])) == "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f");
            Check("SHA-224('abc')", Hex(Sha2.Sha224(A("abc"))) == "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");

            // Все длины 0..300: границы дополнения 55/56/63/64/119/120…
            var rnd = new Random(1);
            bool ok = true; int bad = -1;
            for (int n = 0; n <= 300 && ok; n++)
            {
                var d = new byte[n]; rnd.NextBytes(d);
                if (Hex(Sha2.Sha256(d)) != Hex(SHA256.HashData(d))) { ok = false; bad = n; }
            }
            Check("SHA-256 = .NET SHA256 на длинах 0..300", ok, bad >= 0 ? "расхождение на длине " + bad : "");

            Check("CRC32('123456789') = CBF43926", ProtoHash.Crc32(A("123456789"), 0, 9) == 0xCBF43926);
            Check("FNV1a32('foobar') = BF9CF968", ProtoHash.Fnv1a32(A("foobar"), 0, 6) == 0xBF9CF968);
        }

        private static void TestShake()
        {
            var x = new VlessVpnTask.Shake128(); var o = new byte[32]; x.Squeeze(o, 0, 32);
            Check("SHAKE128('') 32 б", Hex(o) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", Hex(o));

            var p = new ShakeSizeParser(H("101112131415161718191a1b1c1d1e1f"));
            var sb = new StringBuilder(); for (int i = 0; i < 6; i++) sb.Append(p.Next().ToString("x4"));
            Check("ShakeSizeParser(101112..1f) — вектор CS-Ray/xray", sb.ToString() == "fc918e43ecc4b6aea436a3be", sb.ToString());

            if (System.Security.Cryptography.Shake128.IsSupported)
            {
                var rnd = new Random(2); bool ok = true; string why = "";
                int[] ins = { 0, 1, 167, 168, 169, 335, 336, 500 };
                int[] outs = { 1, 32, 167, 168, 169, 400 };
                foreach (int ni in ins) foreach (int no in outs)
                {
                    var d = new byte[ni]; rnd.NextBytes(d);
                    var mine = new VlessVpnTask.Shake128(); mine.Absorb(d);
                    var a = new byte[no]; mine.Squeeze(a, 0, no);
                    var b = System.Security.Cryptography.Shake128.HashData(d, no);
                    if (Hex(a) != Hex(b)) { ok = false; why = "вход " + ni + ", выход " + no; }
                }
                Check("SHAKE128 = .NET Shake128 (длины на границах блока)", ok, why);
            }
            else Console.WriteLine("  (пропуск: .NET Shake128 в этой ОС недоступен — сверка только по векторам)");
        }

        // ---------- KDF VMess ----------

        private static void TestKdf()
        {
            byte[] root = A("VMess AEAD KDF");
            byte[] x = A("some key material");
            byte[] leaf;
            using (var h = new HMACSHA256(root)) leaf = h.ComputeHash(x);
            Check("KDF без меток = HMACSHA256('VMess AEAD KDF', X)", Hex(VmessKdf.Kdf(x)) == Hex(leaf));

            // Независимая вложенность: H1 = HMACSHA256(root,·); H2 = HMAC над H1 с ключом label1; …
            Func<byte[], byte[]> h1 = m => { using (var h = new HMACSHA256(root)) return h.ComputeHash(m); };
            byte[] l1 = A("AES Auth ID Encryption"), l2 = H("00112233445566778899aabbccddeeff"), l3 = H("0102030405060708");
            Func<byte[], byte[]> h2 = m => GenericHmac(h1, l1, m);
            Func<byte[], byte[]> h3 = m => GenericHmac(h2, l2, m);
            Func<byte[], byte[]> h4 = m => GenericHmac(h3, l3, m);
            Check("KDF с 1 меткой = независимый вложенный HMAC", Hex(VmessKdf.Kdf(x, l1)) == Hex(h2(x)));
            Check("KDF с 3 метками = независимый вложенный HMAC", Hex(VmessKdf.Kdf(x, l1, l2, l3)) == Hex(h4(x)));
            Check("Kdf16/Kdf12 — префиксы Kdf", Hex(VmessKdf.Kdf16(x, l1)) == Hex(VmessKdf.Kdf(x, l1)).Substring(0, 32)
                                              && Hex(VmessKdf.Kdf12(x, l1)) == Hex(VmessKdf.Kdf(x, l1)).Substring(0, 24));
        }

        private static byte[] GenericHmac(Func<byte[], byte[]> hash, byte[] key, byte[] msg)
        {
            const int B = 64;
            if (key.Length > B) key = hash(key);
            var k = new byte[B]; Buffer.BlockCopy(key, 0, k, 0, key.Length);
            var ipad = new byte[B + msg.Length]; var opad = new byte[B];
            for (int i = 0; i < B; i++) { ipad[i] = (byte)(k[i] ^ 0x36); opad[i] = (byte)(k[i] ^ 0x5c); }
            Buffer.BlockCopy(msg, 0, ipad, B, msg.Length);
            var inner = hash(ipad);
            var outer = new byte[B + inner.Length];
            Buffer.BlockCopy(opad, 0, outer, 0, B); Buffer.BlockCopy(inner, 0, outer, B, inner.Length);
            return hash(outer);
        }

        // ---------- Trojan ----------

        private static void TestTrojan()
        {
            var t = new ProtoTarget { AddrType = 2, Domain = "example.com", Port = 443 };
            var c = new TrojanCodec("пароль-123", t);
            byte[] wire = c.EncodeUp(A("GET /"));
            string hex = Hex(Sha2.Sha224(Encoding.UTF8.GetBytes("пароль-123")));
            var exp = new MemoryStream();
            W(exp, A(hex)); W(exp, H("0d0a")); W(exp, H("0103")); exp.WriteByte(11); W(exp, A("example.com"));
            W(exp, H("01bb")); W(exp, H("0d0a")); W(exp, A("GET /"));
            Check("Trojan: заголовок домен + данные", Hex(wire) == Hex(exp.ToArray()));
            Check("Trojan: второй вызов — без заголовка", Hex(c.EncodeUp(A("more"))) == Hex(A("more")));
            Check("Trojan: ответ без изменений", Hex(c.DecodeDown(A("resp"))) == Hex(A("resp")));

            var c4 = new TrojanCodec("p", new ProtoTarget { AddrType = 1, Addr = new byte[] { 1, 2, 3, 4 }, Port = 80 });
            byte[] w4 = c4.EncodeUp(new byte[0]);
            Check("Trojan: IPv4, только заголовок", Hex(w4).EndsWith("0d0a" + "0101" + "01020304" + "0050" + "0d0a") && w4.Length == 56 + 2 + 2 + 4 + 2 + 2);

            var v6 = new byte[16]; v6[15] = 1;
            byte[] w6 = new TrojanCodec("p", new ProtoTarget { AddrType = 3, Addr = v6, Port = 443 }).EncodeUp(new byte[0]);
            Check("Trojan: IPv6 → ATYP 04", Hex(w6).EndsWith("0104" + Hex(v6) + "01bb0d0a"));
        }

        // ---------- VMess: векторы чанков (CS-Ray, сверено с Xray 25.8.3) ----------

        private static void TestVmessChunkVectors()
        {
            var fx = new VmessCodec.Fixed { ReqKey = H("000102030405060708090a0b0c0d0e0f"), ReqIv = H("101112131415161718191a1b1c1d1e1f") };
            var c = new VmessCodec(new byte[16], null, fx); // без заголовка — только чанки
            byte[] a = c.EncodeUp(A("hello"));
            byte[] b = c.EncodeUp(A("world"));
            byte[] e = c.EncodeEnd();
            Check("VMess чанк 'hello' (добавка 17)", a.Length == 40 && Hex(a).Substring(0, 46) == "8e65a316c4d586054e854b4a74fc9040de5bd5eb74d177", a.Length + " " + Hex(a));
            Check("VMess чанк 'world' (добавка 4)", b.Length == 27 && Hex(b).Substring(0, 46) == "b6b740387f89434ee97dd99074bd1202a99f22eba9ce8c", b.Length + " " + Hex(b));
            Check("VMess завершающий чанк (добавка 54)", e.Length == 72 && Hex(e).Substring(0, 36) == "a3f8841527decc4faf420d9a660346dd1a99", e.Length + " " + Hex(e));
            Check("VMess: пустые данные без заголовка → ничего", c.EncodeUp(new byte[0]).Length == 0);
        }

        private static void TestVmessServerChunkVector()
        {
            var stream = new MemoryStream();
            W(stream, H("c2377ae9414f5ec4bb64b4ba72a776673ca2cc04974f")); W(stream, new byte[28]);
            W(stream, H("deaaf75b631b09778035360a05d18570160c")); W(stream, new byte[59]);
            byte[] all = stream.ToArray();

            var fx = new VmessCodec.Fixed { ReqKey = H("000102030405060708090a0b0c0d0e0f"), ReqIv = H("101112131415161718191a1b1c1d1e1f"), SkipResponseHeader = true };
            var c = new VmessCodec(new byte[16], null, fx);
            byte[] got = c.DecodeDown(all);
            Check("VMess: серверный чанк 'pong' целиком", got != null && Encoding.ASCII.GetString(got) == "pong");
            Check("VMess: после завершающего чанка — конец потока", c.DecodeDown(new byte[0]) == null);

            // Тот же поток по одному байту: состояние чанка не должно теряться между кусками.
            var c2 = new VmessCodec(new byte[16], null, fx);
            var acc = new MemoryStream(); bool ended = false;
            for (int i = 0; i < all.Length && !ended; i++)
            {
                byte[] r = c2.DecodeDown(new[] { all[i] });
                if (r == null) ended = true; else W(acc, r);
            }
            if (!ended) ended = c2.DecodeDown(new byte[0]) == null;
            Check("VMess: тот же ответ по 1 байту", Encoding.ASCII.GetString(acc.ToArray()) == "pong" && ended);
        }

        // ---------- VMess: полный обмен против независимого «сервера» ----------

        private static void TestVmessRoundTrip(bool fixedRandom)
        {
            var rnd = fixedRandom ? new Random(7) : new Random();
            string uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
            var target = new ProtoTarget { AddrType = 2, Domain = "www.google.com", Port = 443 };
            VmessCodec.Fixed fx = null;
            if (fixedRandom)
                fx = new VmessCodec.Fixed { ReqKey = H("0f0e0d0c0b0a09080706050403020100"), ReqIv = H("1f1e1d1c1b1a19181716151413121110"),
                    V = 0xA5, Time = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), AuthRandom = H("deadbeef"), ConnNonce = H("0102030405060708"), HeaderPadLen = 7 };
            var client = fx != null ? new VmessCodec(VmessCodec.ParseUuid(uuid), target, fx) : new VmessCodec(uuid, target);

            // Клиент → сервер: заголовок + несколько записей разного размера (в т.ч. > 8110).
            var sent = new MemoryStream(); var up = new MemoryStream();
            int[] sizes = { 1, 517, 8110, 8111, 20000, 3 };
            for (int i = 0; i < sizes.Length; i++)
            {
                var d = new byte[sizes[i]]; rnd.NextBytes(d);
                W(sent, d); W(up, client.EncodeUp(d));
            }
            string tag = fixedRandom ? " (фикс.)" : "";
            var server = new FakeVmessServer(VmessCodec.ParseUuid(uuid));
            string err;
            byte[] recv = server.ReadRequest(up.ToArray(), out err);
            Check("VMess обмен: сервер разобрал заголовок и тело" + tag, recv != null && Hex(recv) == Hex(sent.ToArray()), err);
            if (recv == null) return;
            Check("VMess обмен: назначение в заголовке" + tag, server.TargetDomain == "www.google.com" && server.TargetPort == 443,
                  server.TargetDomain + ":" + server.TargetPort);

            // Сервер → клиент: заголовок ответа + данные + завершающий чанк, кусками случайной длины.
            var payload = new byte[30000]; rnd.NextBytes(payload);
            byte[] down = server.BuildResponse(payload);
            var got = new MemoryStream(); bool ended = false;
            for (int off = 0; off < down.Length && !ended;)
            {
                int n = Math.Min(down.Length - off, 1 + rnd.Next(4000));
                var piece = new byte[n]; Buffer.BlockCopy(down, off, piece, 0, n); off += n;
                byte[] r = client.DecodeDown(piece);
                if (r == null) ended = true; else W(got, r);
            }
            if (!ended) ended = client.DecodeDown(new byte[0]) == null;
            Check("VMess обмен: ответ расшифрован и завершён" + tag, ended && Hex(got.ToArray()) == Hex(payload),
                  "получено " + got.Length + " из " + payload.Length + (ended ? "" : ", конца нет"));

            // Подмена байта V сервером должна давать ошибку протокола, а не мусор.
            if (fixedRandom)
            {
                var c2 = new VmessCodec(VmessCodec.ParseUuid(uuid), target, fx);
                var s2 = new FakeVmessServer(VmessCodec.ParseUuid(uuid));
                s2.ReadRequest(c2.EncodeUp(A("x")), out err);
                s2.ForceWrongV = true;
                bool threw = false;
                try { c2.DecodeDown(s2.BuildResponse(A("y"))); } catch (ProtoException) { threw = true; }
                Check("VMess: чужой V в ответе → ProtoException", threw);
            }
        }

        // Независимая серверная сторона VMess AEAD (по спецификации xray), только для теста.
        private sealed class FakeVmessServer
        {
            private readonly byte[] _cmdKey;
            private byte[] _reqKey, _reqIv, _respKey, _respIv;
            private byte _v;
            public string TargetDomain; public int TargetPort;
            public bool ForceWrongV;

            public FakeVmessServer(byte[] uuid16)
            {
                var b = new byte[16 + 36];
                Buffer.BlockCopy(uuid16, 0, b, 0, 16);
                Buffer.BlockCopy(Encoding.ASCII.GetBytes("c48619fe-8f02-49e0-b9e9-edf763e17e21"), 0, b, 16, 36);
                _cmdKey = MD5.HashData(b);
            }

            public byte[] ReadRequest(byte[] wire, out string err)
            {
                err = "";
                try
                {
                    byte[] authId = Slice(wire, 0, 16);
                    byte[] plainAuth;
                    using (var a = Aes.Create()) { a.Key = VmessKdf.Kdf16(_cmdKey, A("AES Auth ID Encryption")); plainAuth = a.DecryptEcb(authId, PaddingMode.None); }
                    uint crc = (uint)(plainAuth[12] << 24 | plainAuth[13] << 16 | plainAuth[14] << 8 | plainAuth[15]);
                    if (crc != ProtoHash.Crc32(plainAuth, 0, 12)) { err = "CRC AuthID"; return null; }
                    long t = 0; for (int i = 0; i < 8; i++) t = (t << 8) | plainAuth[i];
                    if (Math.Abs(t - DateTimeOffset.UtcNow.ToUnixTimeSeconds()) > 120) { err = "время AuthID"; return null; }

                    byte[] nonce = Slice(wire, 34, 8);
                    byte[] lenPlain = GcmOpen(VmessKdf.Kdf16(_cmdKey, A("VMess Header AEAD Key_Length"), authId, nonce),
                                              VmessKdf.Kdf12(_cmdKey, A("VMess Header AEAD Nonce_Length"), authId, nonce), Slice(wire, 16, 18), authId);
                    int hlen = lenPlain[0] << 8 | lenPlain[1];
                    byte[] hdr = GcmOpen(VmessKdf.Kdf16(_cmdKey, A("VMess Header AEAD Key"), authId, nonce),
                                         VmessKdf.Kdf12(_cmdKey, A("VMess Header AEAD Nonce"), authId, nonce), Slice(wire, 42, hlen + 16), authId);
                    uint fnv = (uint)(hdr[hlen - 4] << 24 | hdr[hlen - 3] << 16 | hdr[hlen - 2] << 8 | hdr[hlen - 1]);
                    if (fnv != ProtoHash.Fnv1a32(hdr, 0, hlen - 4)) { err = "FNV заголовка"; return null; }
                    if (hdr[0] != 1) { err = "версия"; return null; }
                    _reqIv = Slice(hdr, 1, 16); _reqKey = Slice(hdr, 17, 16); _v = hdr[33];
                    byte opt = hdr[34]; int padLen = hdr[35] >> 4; int sec = hdr[35] & 0x0F;
                    if (opt != 0x0D || sec != 3 || hdr[37] != 1) { err = "опции/шифр/команда " + opt + "/" + sec + "/" + hdr[37]; return null; }
                    TargetPort = hdr[38] << 8 | hdr[39];
                    if (hdr[40] != 2) { err = "ATYP " + hdr[40]; return null; }
                    int dl = hdr[41];
                    TargetDomain = Encoding.UTF8.GetString(hdr, 42, dl);
                    if (42 + dl + padLen + 4 != hlen) { err = "длина заголовка"; return null; }

                    _respKey = Slice(SHA256.HashData(_reqKey), 0, 16);
                    _respIv = Slice(SHA256.HashData(_reqIv), 0, 16);

                    // Тело: чанки с маской/добавкой из SHAKE128(reqIV).
                    var shake = new ShakeSizeParser(_reqIv);
                    var outMs = new MemoryStream();
                    int pos = 42 + hlen + 16; ushort ctr = 0;
                    using (var g = new AesGcm(_reqKey, 16))
                    {
                        while (pos < wire.Length)
                        {
                            int pad = shake.Next() % 64;
                            int size = ((wire[pos] << 8 | wire[pos + 1]) ^ shake.Next()) & 0xFFFF;
                            pos += 2;
                            int clen = size - pad - 16;
                            var pt = new byte[clen];
                            g.Decrypt(Nonce(_reqIv, ctr++), Slice(wire, pos, clen), Slice(wire, pos + clen, 16), pt);
                            outMs.Write(pt, 0, pt.Length);
                            pos += size;
                        }
                    }
                    return outMs.ToArray();
                }
                catch (Exception ex) { err = ex.GetType().Name + ": " + ex.Message; return null; }
            }

            public byte[] BuildResponse(byte[] payload)
            {
                var o = new MemoryStream();
                byte[] header = { (byte)(ForceWrongV ? _v ^ 0xFF : _v), 0x00, 0x00, 0x00 }; // V, опция, команда, длина команды
                W(o, GcmSeal(VmessKdf.Kdf16(_respKey, A("AEAD Resp Header Len Key")), VmessKdf.Kdf12(_respIv, A("AEAD Resp Header Len IV")),
                             new byte[] { 0, (byte)header.Length }, null));
                W(o, GcmSeal(VmessKdf.Kdf16(_respKey, A("AEAD Resp Header Key")), VmessKdf.Kdf12(_respIv, A("AEAD Resp Header IV")), header, null));

                var shake = new ShakeSizeParser(_respIv); ushort ctr = 0; var rnd = new Random(3);
                int pos = 0;
                while (true)
                {
                    int n = Math.Min(8000, payload.Length - pos);   // n = 0 → завершающий пустой чанк
                    var chunk = new byte[n]; Buffer.BlockCopy(payload, pos, chunk, 0, n);
                    int pad = shake.Next() % 64, mask = shake.Next();
                    byte[] sealedChunk = GcmSeal(_respKey, Nonce(_respIv, ctr++), chunk, null);
                    int size = (sealedChunk.Length + pad) ^ mask;
                    o.WriteByte((byte)(size >> 8)); o.WriteByte((byte)size);
                    W(o, sealedChunk);
                    var p = new byte[pad]; rnd.NextBytes(p); W(o, p);
                    if (n == 0) break;
                    pos += n;
                }
                return o.ToArray();
            }

            private static byte[] Nonce(byte[] iv, ushort c)
            {
                var n = new byte[12]; n[0] = (byte)(c >> 8); n[1] = (byte)c; Buffer.BlockCopy(iv, 2, n, 2, 10); return n;
            }
        }

        // ---------- мелочи ----------

        private static byte[] GcmSeal(byte[] key, byte[] nonce, byte[] pt, byte[] aad)
        {
            using (var g = new AesGcm(key, 16))
            {
                var ct = new byte[pt.Length]; var tag = new byte[16];
                g.Encrypt(nonce, pt, ct, tag, aad);
                var o = new byte[ct.Length + 16]; Buffer.BlockCopy(ct, 0, o, 0, ct.Length); Buffer.BlockCopy(tag, 0, o, ct.Length, 16);
                return o;
            }
        }

        private static byte[] GcmOpen(byte[] key, byte[] nonce, byte[] ctTag, byte[] aad)
        {
            using (var g = new AesGcm(key, 16))
            {
                var pt = new byte[ctTag.Length - 16];
                g.Decrypt(nonce, Slice(ctTag, 0, pt.Length), Slice(ctTag, pt.Length, 16), pt, aad);
                return pt;
            }
        }

        private static void Check(string name, bool ok, string detail = "")
        {
            if (ok) _pass++; else _fail++;
            Console.WriteLine((ok ? "  ok    " : "  FAIL  ") + name + (ok || detail == "" ? "" : "  → " + detail));
        }

        private static byte[] A(string s) { return Encoding.UTF8.GetBytes(s); }
        private static void W(Stream s, byte[] b) { s.Write(b, 0, b.Length); }
        private static byte[] Slice(byte[] b, int o, int n) { var r = new byte[n]; Buffer.BlockCopy(b, o, r, 0, n); return r; }
        private static string Hex(byte[] b) { return ProtoHash.HexLower(b); }
        private static byte[] H(string h)
        {
            var b = new byte[h.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(h.Substring(2 * i, 2), 16);
            return b;
        }
    }
}
