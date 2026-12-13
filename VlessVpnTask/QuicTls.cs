using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

// Клиентское рукопожатие TLS 1.3 для QUIC (RFC 9001). В отличие от TLS поверх TCP,
// записей нет: сообщения рукопожатия идут в CRYPTO-кадрах на уровнях Initial,
// Handshake и 1-RTT, а наружу отдаются секреты для ключей пакетов.
// Шифр — только TLS_AES_128_GCM_SHA256 (обязателен для любого сервера QUIC), группа —
// X25519. Сертификат сервера, как и в остальном TLS MetroBox, не проверяется; Finished
// сервера проверяется — он подтверждает, что ключи у сторон совпали.

namespace VlessVpnTask
{
    internal sealed class QuicTls
    {
        public const int LevelInitial = 0, LevelHandshake = 1, LevelApp = 2;

        private readonly string _sni;
        private readonly string _alpn;
        private readonly byte[] _privKey;
        private readonly MemoryStream _transcript = new MemoryStream();
        private readonly MemoryStream[] _inBuf = { new MemoryStream(), new MemoryStream(), new MemoryStream() };

        public byte[] ClientHello { get; private set; }
        public byte[] ClientHandshakeSecret, ServerHandshakeSecret;
        public byte[] ClientAppSecret, ServerAppSecret;
        public byte[] ClientFinished { get; private set; }   // отправить на уровне Handshake
        public byte[] PeerTransportParams { get; private set; }
        public string NegotiatedAlpn { get; private set; }
        public string Error { get; private set; }
        public bool HandshakeKeysReady { get { return ServerHandshakeSecret != null; } }
        public bool AppKeysReady { get { return ServerAppSecret != null; } }

        private byte[] _handshakeSecret;
        private bool _gotEe, _gotFinished;

        public QuicTls(string sni, string alpn, byte[] transportParams)
        {
            _sni = sni ?? "";
            _alpn = alpn;
            _privKey = ProtoBackend.Random(32);
            _privKey[0] &= 248; _privKey[31] &= 127; _privKey[31] |= 64;
            ClientHello = BuildClientHello(Curve25519.GetPublicKey(_privKey), transportParams);
            _transcript.Write(ClientHello, 0, ClientHello.Length);
        }

        private byte[] BuildClientHello(byte[] pub, byte[] tp)
        {
            var body = new List<byte>();
            body.Add(3); body.Add(3);                            // legacy_version
            body.AddRange(ProtoBackend.Random(32));              // random
            body.Add(0);                                         // legacy_session_id: в QUIC пустой
            body.Add(0); body.Add(2); body.Add(0x13); body.Add(0x01); // cipher_suites: AES-128-GCM-SHA256
            body.Add(1); body.Add(0);                            // compression: null

            var ext = new List<byte>();
            if (_sni.Length > 0)
            {
                byte[] host = Encoding.ASCII.GetBytes(_sni);
                var sn = new List<byte>();
                U16(sn, host.Length + 3); sn.Add(0); U16(sn, host.Length); sn.AddRange(host);
                Ext(ext, 0x0000, sn);                            // server_name
            }
            Ext(ext, 0x000a, new List<byte> { 0, 2, 0x00, 0x1d }); // supported_groups: x25519
            var sig = new List<byte>();
            ushort[] algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807 };
            U16(sig, algs.Length * 2); foreach (var a in algs) U16(sig, a);
            Ext(ext, 0x000d, sig);                               // signature_algorithms
            if (!string.IsNullOrEmpty(_alpn))
            {
                byte[] p = Encoding.ASCII.GetBytes(_alpn);
                var al = new List<byte>();
                U16(al, p.Length + 1); al.Add((byte)p.Length); al.AddRange(p);
                Ext(ext, 0x0010, al);                            // ALPN
            }
            Ext(ext, 0x002b, new List<byte> { 2, 0x03, 0x04 }); // supported_versions: TLS 1.3
            var ks = new List<byte>();
            U16(ks, 36); U16(ks, 0x001d); U16(ks, 32); ks.AddRange(pub);
            Ext(ext, 0x0033, ks);                                // key_share
            Ext(ext, 0x002d, new List<byte> { 1, 1 });           // psk_key_exchange_modes: psk_dhe_ke
            Ext(ext, 0x0039, new List<byte>(tp));                // quic_transport_parameters

            U16(body, ext.Count);
            body.AddRange(ext);

            var msg = new List<byte> { 1 };                      // ClientHello
            U24(msg, body.Count);
            msg.AddRange(body);
            return msg.ToArray();
        }

        // Данные CRYPTO-потока уровня, уже упорядоченные. false — фатальная ошибка (см. Error).
        public bool Feed(int level, byte[] data)
        {
            if (Error != null) return false;
            var buf = _inBuf[level];
            buf.Write(data, 0, data.Length);
            byte[] all = buf.ToArray();
            int pos = 0;
            while (all.Length - pos >= 4)
            {
                int len = (all[pos + 1] << 16) | (all[pos + 2] << 8) | all[pos + 3];
                if (all.Length - pos < 4 + len) break;
                var msg = new byte[4 + len];
                Buffer.BlockCopy(all, pos, msg, 0, msg.Length);
                pos += msg.Length;
                if (!Handle(level, msg)) return false;
            }
            buf.SetLength(0);
            buf.Write(all, pos, all.Length - pos);
            return true;
        }

        private bool Fail(string why) { Error = why; return false; }

        private bool Handle(int level, byte[] msg)
        {
            byte type = msg[0];
            if (level == LevelInitial)
            {
                if (type != 2) return Fail("на уровне Initial ждали ServerHello, пришёл тип " + type);
                return OnServerHello(msg);
            }
            if (level == LevelHandshake)
            {
                switch (type)
                {
                    case 8: _transcript.Write(msg, 0, msg.Length); return OnEncryptedExtensions(msg);
                    case 11:                                    // Certificate — не проверяем
                    case 15:                                    // CertificateVerify — тоже
                    case 13:                                    // CertificateRequest — клиентский сертификат не нужен
                        _transcript.Write(msg, 0, msg.Length); return true;
                    case 20: return OnServerFinished(msg);
                    default: return Fail("неожиданное сообщение рукопожатия, тип " + type);
                }
            }
            return true; // 1-RTT: NewSessionTicket и прочее — без возобновления сеансов не нужно
        }

        private static readonly byte[] HrrRandom = Hex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c");

        private bool OnServerHello(byte[] msg)
        {
            int p = 4;
            p += 2;                                              // legacy_version
            bool hrr = true;
            for (int i = 0; i < 32; i++) if (msg[p + i] != HrrRandom[i]) { hrr = false; break; }
            if (hrr) return Fail("сервер прислал HelloRetryRequest (не поддержан)");
            p += 32;
            p += 1 + msg[p];                                     // legacy_session_id_echo
            int suite = (msg[p] << 8) | msg[p + 1]; p += 2;
            if (suite != 0x1301) return Fail("сервер выбрал шифр 0x" + suite.ToString("X4"));
            p += 1;                                              // compression
            int extEnd = p + 2 + ((msg[p] << 8) | msg[p + 1]); p += 2;
            byte[] peerPub = null;
            bool tls13 = false;
            while (p + 4 <= extEnd)
            {
                int et = (msg[p] << 8) | msg[p + 1];
                int el = (msg[p + 2] << 8) | msg[p + 3];
                p += 4;
                if (et == 0x0033 && el >= 36 && ((msg[p] << 8) | msg[p + 1]) == 0x001d)
                {
                    peerPub = new byte[32];
                    Buffer.BlockCopy(msg, p + 4, peerPub, 0, 32);
                }
                else if (et == 0x002b && el == 2) tls13 = msg[p] == 3 && msg[p + 1] == 4;
                p += el;
            }
            if (!tls13) return Fail("сервер не подтвердил TLS 1.3");
            if (peerPub == null) return Fail("в ServerHello нет ключа X25519");

            _transcript.Write(msg, 0, msg.Length);
            byte[] shared = Curve25519.GetSharedSecret(_privKey, peerPub);
            byte[] early = Hkdf.Extract(null, new byte[32]);
            byte[] derived = DeriveSecret(early, "derived", Sha2.Sha256(new byte[0]));
            _handshakeSecret = Hkdf.Extract(derived, shared);
            byte[] th = Sha2.Sha256(_transcript.ToArray());
            ClientHandshakeSecret = DeriveSecret(_handshakeSecret, "c hs traffic", th);
            ServerHandshakeSecret = DeriveSecret(_handshakeSecret, "s hs traffic", th);
            return true;
        }

        private bool OnEncryptedExtensions(byte[] msg)
        {
            int p = 4;
            int end = p + 2 + ((msg[p] << 8) | msg[p + 1]); p += 2;
            while (p + 4 <= end)
            {
                int et = (msg[p] << 8) | msg[p + 1];
                int el = (msg[p + 2] << 8) | msg[p + 3];
                p += 4;
                if (et == 0x0039)
                {
                    PeerTransportParams = new byte[el];
                    Buffer.BlockCopy(msg, p, PeerTransportParams, 0, el);
                }
                else if (et == 0x0010 && el >= 3)
                {
                    int n = msg[p + 2];
                    NegotiatedAlpn = Encoding.ASCII.GetString(msg, p + 3, n);
                }
                p += el;
            }
            if (PeerTransportParams == null) return Fail("сервер не прислал транспортные параметры QUIC");
            _gotEe = true;
            return true;
        }

        private bool OnServerFinished(byte[] msg)
        {
            if (!_gotEe) return Fail("Finished раньше EncryptedExtensions");
            byte[] expect = Hkdf.Hmac(Hkdf.ExpandLabel(ServerHandshakeSecret, "finished", null, 32),
                                      Sha2.Sha256(_transcript.ToArray()));
            if (msg.Length != 4 + 32) return Fail("Finished сервера неверной длины");
            for (int i = 0; i < 32; i++)
                if (msg[4 + i] != expect[i]) return Fail("Finished сервера не сошёлся — ключи рукопожатия разные");
            _transcript.Write(msg, 0, msg.Length);
            byte[] thServerFin = Sha2.Sha256(_transcript.ToArray());

            byte[] derived = DeriveSecret(_handshakeSecret, "derived", Sha2.Sha256(new byte[0]));
            byte[] master = Hkdf.Extract(derived, new byte[32]);
            ClientAppSecret = DeriveSecret(master, "c ap traffic", thServerFin);
            ServerAppSecret = DeriveSecret(master, "s ap traffic", thServerFin);

            byte[] verify = Hkdf.Hmac(Hkdf.ExpandLabel(ClientHandshakeSecret, "finished", null, 32), thServerFin);
            var fin = new byte[4 + 32];
            fin[0] = 20; fin[3] = 32;
            Buffer.BlockCopy(verify, 0, fin, 4, 32);
            ClientFinished = fin;
            _transcript.Write(fin, 0, fin.Length);
            _gotFinished = true;
            return true;
        }

        public bool Finished { get { return _gotFinished; } }

        private static byte[] DeriveSecret(byte[] secret, string label, byte[] transcriptHash)
        {
            return Hkdf.ExpandLabel(secret, label, transcriptHash, 32);
        }

        private static void U16(List<byte> o, int v) { o.Add((byte)(v >> 8)); o.Add((byte)v); }
        private static void U24(List<byte> o, int v) { o.Add((byte)(v >> 16)); o.Add((byte)(v >> 8)); o.Add((byte)v); }
        private static void Ext(List<byte> o, int type, List<byte> data) { U16(o, type); U16(o, data.Count); o.AddRange(data); }

        private static byte[] Hex(string h)
        {
            var b = new byte[h.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(h.Substring(2 * i, 2), 16);
            return b;
        }

        // ---------- транспортные параметры (RFC 9000 §18) ----------

        public static byte[] EncodeTransportParams(IList<KeyValuePair<ulong, byte[]>> ps)
        {
            var o = new List<byte>();
            foreach (var kv in ps)
            {
                QuicVarInt.Write(o, kv.Key);
                QuicVarInt.Write(o, (ulong)kv.Value.Length);
                o.AddRange(kv.Value);
            }
            return o.ToArray();
        }

        public static Dictionary<ulong, byte[]> DecodeTransportParams(byte[] tp)
        {
            var d = new Dictionary<ulong, byte[]>();
            int p = 0;
            while (p < tp.Length)
            {
                ulong id = QuicVarInt.Read(tp, ref p);
                int len = (int)QuicVarInt.Read(tp, ref p);
                var v = new byte[len];
                Buffer.BlockCopy(tp, p, v, 0, len);
                p += len;
                d[id] = v;
            }
            return d;
        }

        public static ulong ParamInt(Dictionary<ulong, byte[]> d, ulong id, ulong def)
        {
            byte[] v;
            if (!d.TryGetValue(id, out v) || v.Length == 0) return def;
            int p = 0;
            return QuicVarInt.Read(v, ref p);
        }
    }
}
