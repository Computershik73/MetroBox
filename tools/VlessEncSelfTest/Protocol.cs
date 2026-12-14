using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Channels;
using System.Threading.Tasks;
using VlessVpnTask;

namespace VlessEncSelfTest
{
    // Порт серверной стороны xray proxy/vless/encryption/server.go (ServerInstance.Handshake +
    // запись/чтение CommonConn) — отдельная реализация, не переиспользует клиентский Seal/Open.
    internal sealed class XrayServer
    {
        private readonly object[] _sKeys;          // byte[] (X25519 закрытый) или MlKem768DecapsulationKey
        private readonly byte[][] _pKeys;
        private readonly byte[][] _hash32s;
        private readonly int _relaysLength;
        private readonly int _xorMode;
        private readonly int _secondsFrom, _secondsTo;
        private readonly Dictionary<string, byte[]> _sessions = new Dictionary<string, byte[]>();
        private readonly HashSet<string> _seenNfs = new HashSet<string>();
        public int OneRtt, ZeroRtt;

        // kinds: 'x' — X25519, 'm' — ML-KEM-768. Строка для клиента — как печатает xray.
        public XrayServer(string kinds, int xorMode, int secondsFrom, int secondsTo, out string clientEncryption, string padding = "")
        {
            _xorMode = xorMode; _secondsFrom = secondsFrom; _secondsTo = secondsTo;
            _sKeys = new object[kinds.Length]; _pKeys = new byte[kinds.Length][]; _hash32s = new byte[kinds.Length][];
            var pub = new List<string>();
            for (int j = 0; j < kinds.Length; j++)
            {
                if (kinds[j] == 'x')
                {
                    byte[] priv = ProtoBackend.Random(32);
                    _sKeys[j] = priv; _pKeys[j] = Curve25519.GetPublicKey(priv); _relaysLength += 64;
                }
                else
                {
                    var dk = MlKem768DecapsulationKey.Generate();
                    _sKeys[j] = dk; _pKeys[j] = dk.EncapsulationKey; _relaysLength += 1088 + 32;
                }
                _hash32s[j] = Blake3.Hash(_pKeys[j]);
                pub.Add(Convert.ToBase64String(_pKeys[j]).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
            }
            _relaysLength -= 32;
            string mode = xorMode == 0 ? "native" : xorMode == 1 ? "xorpub" : "random";
            clientEncryption = "mlkem768x25519plus." + mode + "." + (secondsFrom > 0 ? "0rtt" : "1rtt") + "."
                               + (padding.Length > 0 ? padding + "." : "") + string.Join(".", pub);
        }

        public void ForgetSessions() { lock (_sessions) _sessions.Clear(); }

        public async Task<ServerConn> HandshakeAsync(Pipe inp, Pipe outp)
        {
            var c = new ServerConn { UseAes = true, Out = outp, In = inp };
            byte[] ivAndRelays = await inp.ReadExactAsync(16 + _relaysLength);
            byte[] iv = ivAndRelays.Take(16).ToArray();
            byte[] relays = ivAndRelays.Skip(16).ToArray();
            byte[] nfsKey = null;
            AesCtrStream lastCtr = null;
            int pos = 0;
            for (int j = 0; j < _sKeys.Length; j++)
            {
                if (lastCtr != null) lastCtr.Xor(relays, pos, 32);
                int index = _sKeys[j] is MlKem768DecapsulationKey ? 1088 : 32;
                if (_xorMode > 0) VlessEncCrypto.NewCtr(_pKeys[j], iv).Xor(relays, pos, index);
                if (_sKeys[j] is byte[] priv)
                {
                    byte[] peer = relays.Skip(pos).Take(32).ToArray();
                    if (peer[31] > 127) throw new Exception("the highest bit of the last byte of the peer-sent X25519 public key is not 0");
                    nfsKey = Curve25519.GetSharedSecret(priv, peer);
                }
                else nfsKey = ((MlKem768DecapsulationKey)_sKeys[j]).Decapsulate(relays.Skip(pos).Take(1088).ToArray());
                if (j == _sKeys.Length - 1) break;
                pos += index;
                lastCtr = VlessEncCrypto.NewCtr(nfsKey, iv);
                lastCtr.Xor(relays, pos, 32);
                if (!relays.Skip(pos).Take(32).SequenceEqual(_hash32s[j + 1])) throw new Exception("unexpected hash32");
                pos += 32;
            }
            var nfsAead = new VlessEncAead(iv, nfsKey, true);
            byte[] encLen = await inp.ReadExactAsync(18);
            byte[] lenPlain = nfsAead.Open(encLen, null);
            if (lenPlain == null)
            {
                c.UseAes = false;
                nfsAead = new VlessEncAead(iv, nfsKey, false);
                lenPlain = nfsAead.Open(encLen, null);
                if (lenPlain == null) throw new Exception("nfs AEAD open failed");
            }
            int length = VlessEncCrypto.DecodeLength(lenPlain, 0);

            if (length == 32)
            {
                if (_secondsFrom == 0 && _secondsTo == 0) throw new Exception("0-RTT is not allowed");
                byte[] encTicket = await inp.ReadExactAsync(32);
                byte[] ticket = nfsAead.Open(encTicket, null) ?? throw new Exception("ticket open failed");
                byte[] pfs;
                lock (_sessions) _sessions.TryGetValue(Hex(ticket), out pfs);
                if (pfs == null)
                {
                    var rnd = new Random();
                    byte[] noise;
                    do { noise = ProtoBackend.Random(rnd.Next(1279, 2279)); }
                    while (noise[0] == 23 && noise[1] == 3 && noise[2] == 3);
                    await outp.WriteAsync(noise);
                    throw new Exception("expired ticket");
                }
                lock (_seenNfs) if (!_seenNfs.Add(Hex(nfsKey))) throw new Exception("replay detected");
                c.UnitedKey = VlessEncCrypto.Concat(pfs, nfsKey);
                c.PreWrite = ProtoBackend.Random(16);
                c.Aead = new VlessEncAead(c.PreWrite, c.UnitedKey, c.UseAes);
                c.PeerAead = new VlessEncAead(encTicket, c.UnitedKey, c.UseAes);
                if (_xorMode == 2) { c.OutCtr = VlessEncCrypto.NewCtr(c.UnitedKey, c.PreWrite); c.InCtr = VlessEncCrypto.NewCtr(c.UnitedKey, iv); }
                ZeroRtt++;
                return c;
            }

            if (length < 1184 + 32 + 16) throw new Exception("too short length");
            byte[] pfsPub = nfsAead.Open(await inp.ReadExactAsync(length), null) ?? throw new Exception("pfs open failed");
            byte[] ek = pfsPub.Take(1184).ToArray();
            MlKem768.Encapsulate(ek, out byte[] mlkemKey, out byte[] ct);
            byte[] xPriv = ProtoBackend.Random(32);
            byte[] x25519Key = Curve25519.GetSharedSecret(xPriv, pfsPub.Skip(1184).Take(32).ToArray());
            byte[] pfsKey = VlessEncCrypto.Concat(mlkemKey, x25519Key);
            byte[] serverPfsPublic = VlessEncCrypto.Concat(ct, Curve25519.GetPublicKey(xPriv));
            c.UnitedKey = VlessEncCrypto.Concat(pfsKey, nfsKey);
            c.Aead = new VlessEncAead(serverPfsPublic, c.UnitedKey, c.UseAes);
            c.PeerAead = new VlessEncAead(pfsPub.Take(1216).ToArray(), c.UnitedKey, c.UseAes);

            var ticketNew = ProtoBackend.Random(16);
            int seconds = _secondsTo == 0 ? _secondsFrom * VlessEncCrypto.RandBetween(50, 100) / 100 : VlessEncCrypto.RandBetween(_secondsFrom, _secondsTo);
            ticketNew[0] = (byte)(seconds >> 8); ticketNew[1] = (byte)seconds;
            if (seconds > 0) lock (_sessions) _sessions[Hex(ticketNew)] = pfsKey;

            int paddingLength = VlessEncCrypto.RandBetween(111, 1111) + VlessEncCrypto.RandBetween(0, 3333);
            byte[] hello = VlessEncCrypto.Concat(
                nfsAead.SealWith(VlessEncCrypto.MaxNonce, serverPfsPublic, null),
                c.Aead.Seal(ticketNew, null),
                c.Aead.Seal(VlessEncCrypto.EncodeLength(paddingLength - 18), null),
                c.Aead.Seal(new byte[paddingLength - 34], null));
            int cut = 1136 + 32 + 50;
            await outp.WriteAsync(hello.Take(cut).ToArray());
            await Task.Delay(5);
            await outp.WriteAsync(hello.Skip(cut).ToArray());

            byte[] padLen = nfsAead.Open(await inp.ReadExactAsync(18), null) ?? throw new Exception("client padding length open failed");
            if (nfsAead.Open(await inp.ReadExactAsync(VlessEncCrypto.DecodeLength(padLen, 0)), null) == null)
                throw new Exception("client padding open failed");
            if (_xorMode == 2) { c.OutCtr = VlessEncCrypto.NewCtr(c.UnitedKey, ticketNew); c.InCtr = VlessEncCrypto.NewCtr(c.UnitedKey, iv); }
            OneRtt++;
            return c;
        }

        private static string Hex(byte[] b) { return Convert.ToHexString(b); }
    }

    internal sealed class ServerConn
    {
        public bool UseAes;
        public byte[] UnitedKey, PreWrite;
        public VlessEncAead Aead, PeerAead;
        public AesCtrStream OutCtr, InCtr;
        public Pipe In, Out;

        public async Task WriteAsync(byte[] b)
        {
            var all = new List<byte>();
            if (PreWrite != null) { all.AddRange(PreWrite); PreWrite = null; }
            for (int n = 0; n < b.Length;)
            {
                int len = Math.Min(8192, b.Length - n);
                byte[] hdr = { 23, 3, 3, (byte)((len + 16) >> 8), (byte)(len + 16) };
                byte[] ct = Aead.Seal(b.Skip(n).Take(len).ToArray(), hdr);
                if (OutCtr != null) OutCtr.Xor(hdr, 0, 5);
                all.AddRange(hdr); all.AddRange(ct);
                n += len;
            }
            await Out.WriteAsync(all.ToArray());
        }

        public async Task<byte[]> ReadAsync(int want)
        {
            var got = new List<byte>();
            while (got.Count < want)
            {
                byte[] h = await In.ReadExactAsync(5);
                if (InCtr != null) InCtr.Xor(h, 0, 5);
                int l = (h[3] << 8) | h[4];
                if (h[0] != 23 || h[1] != 3 || h[2] != 3 || l < 17 || l > 16640) throw new Exception("invalid header: " + Convert.ToHexString(h));
                byte[] p = PeerAead.Open(await In.ReadExactAsync(l), h) ?? throw new Exception("record open failed");
                got.AddRange(p);
            }
            return got.ToArray();
        }
    }

    // Одно направление «провода»: запись режется на случайные куски, чтобы клиент
    // собирал записи и рукопожатие из обрывков, как с настоящего транспорта.
    internal sealed class Pipe
    {
        private readonly Channel<byte[]> _ch = Channel.CreateUnbounded<byte[]>();
        private readonly Random _rnd;
        private byte[] _cur = new byte[0];
        private int _curOff;

        public Pipe(int seed) { _rnd = new Random(seed); }

        public Task WriteAsync(byte[] d)
        {
            for (int o = 0; o < d.Length;)
            {
                int n = Math.Min(d.Length - o, 1 + _rnd.Next(3000));
                _ch.Writer.TryWrite(d.Skip(o).Take(n).ToArray());
                o += n;
            }
            return Task.CompletedTask;
        }

        public void Close() { _ch.Writer.TryComplete(); }

        public async Task<byte[]> ReadChunkAsync()
        {
            if (_curOff < _cur.Length) { var r = _cur.Skip(_curOff).ToArray(); _curOff = _cur.Length; return r; }
            if (await _ch.Reader.WaitToReadAsync() && _ch.Reader.TryRead(out var d)) return d;
            return null;
        }

        public async Task<byte[]> ReadExactAsync(int n)
        {
            var r = new byte[n];
            int o = 0;
            while (o < n)
            {
                if (_curOff == _cur.Length)
                {
                    if (!await _ch.Reader.WaitToReadAsync() || !_ch.Reader.TryRead(out _cur)) throw new Exception("pipe closed");
                    _curOff = 0;
                }
                int k = Math.Min(n - o, _cur.Length - _curOff);
                Buffer.BlockCopy(_cur, _curOff, r, o, k);
                o += k; _curOff += k;
            }
            return r;
        }
    }

    internal static partial class Program
    {
        private static int _seed = 1;

        private sealed class ConnResult
        {
            public bool Ok; public bool ZeroRtt; public bool Waited; public string ClientError; public string ServerError;
        }

        // Одно соединение: рукопожатие, запрос up байт, ответ down байт.
        private static async Task<ConnResult> RunConn(XrayServer srv, VlessEncClient cli, bool useAes, int up, int down)
        {
            var c2s = new Pipe(_seed++); var s2c = new Pipe(_seed++);
            var res = new ConnResult();
            var conn = new VlessEncConn(cli, useAes);
            var rnd = new Random(_seed++);
            byte[] req = new byte[up]; rnd.NextBytes(req);
            byte[] resp = new byte[down]; rnd.NextBytes(resp);

            var serverTask = Task.Run(async () =>
            {
                try
                {
                    var sc = await srv.HandshakeAsync(c2s, s2c);
                    byte[] got = await sc.ReadAsync(up);
                    if (!got.SequenceEqual(req)) throw new Exception("запрос пришёл искажённым");
                    await sc.WriteAsync(resp);
                }
                catch (Exception ex) { res.ServerError = ex.Message; }
                finally { s2c.Close(); }
            });

            try
            {
                await conn.HandshakeAsync(d => c2s.WriteAsync(d), () => s2c.ReadChunkAsync());
                await c2s.WriteAsync(conn.Seal(req));
                var got = new List<byte>();
                while (got.Count < down)
                {
                    byte[] chunk = await s2c.ReadChunkAsync();
                    if (chunk == null) throw new VlessEncException("поток закрыт после " + got.Count + " б");
                    got.AddRange(conn.Open(chunk));
                }
                res.Ok = got.SequenceEqual(resp);
            }
            catch (VlessEncException ex) { res.ClientError = ex.Message; }
            await serverTask;
            res.ZeroRtt = conn.UsedZeroRtt;
            res.Waited = conn.WaitedForTicket;
            if (res.ServerError != null) res.Ok = false;
            return res;
        }

        private static async Task TestProtocol()
        {
            TestParse();

            // 1) xorpub + 0rtt, X25519 — как в подписке пользователя
            foreach (bool aes in new[] { true, false })
            {
                var srv = new XrayServer("x", 1, 600, 0, out string enc);
                var cli = VlessEncClient.Parse(enc);
                var a = await RunConn(srv, cli, aes, 700, 100_000);
                var b = await RunConn(srv, cli, aes, 60_000, 1);
                var c = await RunConn(srv, cli, aes, 1, 20_000);
                string name = aes ? "AES-256-GCM" : "ChaCha20-Poly1305";
                Check($"xorpub.0rtt X25519, {name}: 1-RTT, потом 0-RTT ×2, данные до 100 КБ в обе стороны",
                      a.Ok && !a.ZeroRtt && b.Ok && b.ZeroRtt && c.Ok && c.ZeroRtt && srv.OneRtt == 1 && srv.ZeroRtt == 2
                      && cli.TicketSecondsLeft > 250);
                Report(a, b, c);
            }

            // 2) режимы native и random, 1rtt и 0rtt
            foreach (int mode in new[] { 0, 2 })
            {
                var srv = new XrayServer("x", mode, 300, 600, out string enc);
                var cli = VlessEncClient.Parse(enc);
                var a = await RunConn(srv, cli, true, 5000, 40_000);
                var b = await RunConn(srv, cli, true, 20_000, 30_000);
                Check($"{(mode == 0 ? "native" : "random")}.0rtt: 1-RTT + 0-RTT", a.Ok && !a.ZeroRtt && b.Ok && b.ZeroRtt);
                Report(a, b);
            }
            {
                var srv = new XrayServer("x", 1, 0, 0, out string enc);
                var cli = VlessEncClient.Parse(enc);
                var a = await RunConn(srv, cli, true, 100, 100);
                var b = await RunConn(srv, cli, true, 100, 100);
                Check("xorpub.1rtt: каждое соединение — полное рукопожатие", a.Ok && b.Ok && !a.ZeroRtt && !b.ZeroRtt && srv.OneRtt == 2);
                Report(a, b);
            }

            // 3) ключ ML-KEM-768 и цепочка ключей (relays)
            foreach (string kinds in new[] { "m", "xmx", "mm" })
            {
                var srv = new XrayServer(kinds, 1, 600, 0, out string enc);
                var cli = VlessEncClient.Parse(enc);
                var a = await RunConn(srv, cli, kinds != "mm", 3000, 3000);
                var b = await RunConn(srv, cli, kinds != "mm", 3000, 3000);
                Check($"ключи сервера '{kinds}' (x — X25519, m — ML-KEM-768): 1-RTT + 0-RTT", a.Ok && b.Ok && b.ZeroRtt);
                Report(a, b);
            }

            // 4) свой padding в строке
            {
                var srv = new XrayServer("x", 1, 600, 0, out string enc, "100-200-300.50-1-5.100-0-50");
                var cli = VlessEncClient.Parse(enc);
                var a = await RunConn(srv, cli, true, 10, 10);
                Check("свой padding (100-200-300.50-1-5.100-0-50)", a.Ok);
                Report(a);
            }

            // 5) сервер забыл билет → шум → клиент гасит билет → следующее — 1-RTT
            {
                var srv = new XrayServer("x", 1, 600, 0, out string enc);
                var cli = VlessEncClient.Parse(enc);
                var a = await RunConn(srv, cli, true, 100, 100);
                srv.ForgetSessions();
                var b = await RunConn(srv, cli, true, 100, 100);
                var c = await RunConn(srv, cli, true, 100, 100);
                Check("истёкший билет: отказ с понятной причиной, затем снова 1-RTT",
                      a.Ok && !b.Ok && b.ZeroRtt && (b.ClientError ?? "").Contains("билет") && c.Ok && !c.ZeroRtt);
                Report(a, b, c);
            }

            // 6) несколько соединений сразу: одно 1-RTT, остальные ждут его билет
            {
                var srv = new XrayServer("x", 1, 600, 0, out string enc);
                var cli = VlessEncClient.Parse(enc);
                var all = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => RunConn(srv, cli, true, 2000, 2000)));
                Check($"6 одновременных: 1-RTT = {srv.OneRtt}, 0-RTT = {srv.ZeroRtt}, ждали билет {all.Count(r => r.Waited)}",
                      all.All(r => r.Ok) && srv.OneRtt == 1 && srv.ZeroRtt == 5);
                Report(all);
            }

            // 7) чужой ключ: сервер молча закрывает — у клиента понятная причина
            {
                var srv = new XrayServer("x", 1, 600, 0, out string _);
                new XrayServer("x", 1, 600, 0, out string other);
                var cli = VlessEncClient.Parse(other);
                var a = await RunConn(srv, cli, true, 100, 100);
                Check("ключ от другого сервера → «ключ или режим не совпадают»", !a.Ok && (a.ClientError ?? "").Contains("не совпадают"));
                Console.WriteLine("         клиент: " + a.ClientError);
            }
        }

        private static void Report(params ConnResult[] rs)
        {
            foreach (var r in rs)
                if (!r.Ok && (r.ClientError != null || r.ServerError != null))
                    Console.WriteLine("         клиент: " + (r.ClientError ?? "—") + " | сервер: " + (r.ServerError ?? "—"));
        }

        private static void TestParse()
        {
            string k = Convert.ToBase64String(Curve25519.GetPublicKey(ProtoBackend.Random(32))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var ok = VlessEncClient.Parse("mlkem768x25519plus.xorpub.0rtt." + k);
            Check("разбор xorpub.0rtt.<ключ 43 симв.>", ok.XorMode == 1 && ok.ZeroRtt && ok.KeyBytes.Length == 1 && ok.RelaysLength == 32);
            var p = VlessEncClient.Parse("mlkem768x25519plus.native.1rtt.100-111-1111.75-0-111.50-0-3333." + k + "." + k);
            Check("разбор native.1rtt + padding + два ключа", p.XorMode == 0 && !p.ZeroRtt && p.KeyBytes.Length == 2 && p.RelaysLength == 96);
            string[] bad =
            {
                "mlkem768x25519plus.xorpub.0rtt", "mlkem768x25519plus.xorpub.0rtt.100-111-1111",
                "mlkem768x25519plus.foo.0rtt." + k, "mlkem768x25519plus.xorpub.2rtt." + k,
                "x25519.xorpub.0rtt." + k, "mlkem768x25519plus.xorpub.0rtt.AAAAAAAAAAAAAAAAAAAAAAAA",
                "mlkem768x25519plus.xorpub.0rtt.99-111-1111." + k, "mlkem768x25519plus.xorpub.0rtt.100-10-1111." + k,
                "mlkem768x25519plus.xorpub.0rtt.100-x-1111." + k
            };
            int rejected = bad.Count(s => VlessEncClient.Validate(s) != null);
            Check($"неверные строки отвергнуты ({rejected}/{bad.Length})", rejected == bad.Length);
        }
    }
}
