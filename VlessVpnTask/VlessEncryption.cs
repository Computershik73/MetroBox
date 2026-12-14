using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading.Tasks;

namespace VlessVpnTask
{
    // Шифрование VLESS (xray 25.8+): в ссылке encryption=mlkem768x25519plus.<режим>.<rtt>[.padding].<ключи>.
    // Перед обычным VLESS-заголовком идёт своё рукопожатие, а весь поток потом режется на
    // записи «17 03 03 длина» под AEAD. Порт клиентской части xray
    // proxy/vless/encryption/{client,common,xor}.go — порядок байтов, nonce и контексты
    // ключей повторены дословно, иначе сервер молча закрывает соединение.
    //
    //   NFS («relays»): на каждый ключ сервера — эфемерный X25519 или инкапсуляция ML-KEM-768;
    //     xorpub/random маскируют их AES-CTR, чтобы открытый ключ не отличался от шума.
    //   1-RTT: клиент шлёт ek ML-KEM-768 + X25519, сервер — шифртекст, свой X25519 и билет.
    //   0-RTT: по билету (живёт столько секунд, сколько сказал сервер) — без лишнего круга.

    internal sealed class VlessEncException : Exception
    {
        public VlessEncException(string message) : base(message) { }
    }

    // Для приложения: проект VlessApp видит только публичные типы компонента WinRT.
    public static class VlessEncryptionInfo
    {
        // Поддерживаемое шифрование VLESS (не "none" и не пусто).
        public static bool IsSupported(string encryption)
        {
            return !string.IsNullOrEmpty(encryption) && encryption.StartsWith(VlessEncClient.Prefix, StringComparison.Ordinal);
        }

        // null — строку можно использовать; иначе причина по-русски.
        public static string Validate(string encryption) { return VlessEncClient.Validate(encryption); }

        // «xorpub.0rtt» — для журнала, без ключа.
        public static string Describe(string encryption)
        {
            if (!IsSupported(encryption)) return encryption ?? "";
            string[] s = encryption.Split('.');
            return s.Length >= 3 ? "mlkem768x25519plus." + s[1] + "." + s[2] : encryption;
        }
    }

    internal static class VlessEncCrypto
    {
        public static readonly byte[] MaxNonce = { 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255 };
        private static readonly byte[] CtrContext = Encoding.ASCII.GetBytes("VLESS");

        public static byte[] EncodeLength(int l) { return new[] { (byte)(l >> 8), (byte)l }; }
        public static int DecodeLength(byte[] b, int off) { return (b[off] << 8) | b[off + 1]; }

        // NewCTR из xor.go: ключ AES-256 = BLAKE3.DeriveKey("VLESS", key), счётчик = iv.
        public static AesCtrStream NewCtr(byte[] key, byte[] iv)
        {
            return new AesCtrStream(Blake3.DeriveKey(CtrContext, key, 32), iv);
        }

        public static byte[] Concat(params byte[][] parts)
        {
            int n = 0;
            foreach (var p in parts) n += p.Length;
            var r = new byte[n];
            int o = 0;
            foreach (var p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
            return r;
        }

        // base64.RawURLEncoding: URL-алфавит без '='. null — если строка не base64.
        public static byte[] DecodeBase64Url(string s)
        {
            if (string.IsNullOrEmpty(s) || s.IndexOf('=') >= 0) return null;
            string b = s.Replace('-', '+').Replace('_', '/');
            switch (b.Length % 4)
            {
                case 1: return null;
                case 2: b += "=="; break;
                case 3: b += "="; break;
            }
            try { return Convert.FromBase64String(b); }
            catch (FormatException) { return null; }
        }

        // crypto.RandBetween из xray: [from, to), при разнице 0 или 1 — from.
        public static int RandBetween(int from, int to)
        {
            if (from > to) { int t = from; from = to; to = t; }
            int d = to - from;
            if (d <= 1) return from;
            byte[] r = ProtoBackend.Random(4);
            uint v = (uint)(r[0] | (r[1] << 8) | (r[2] << 16) | (r[3] << 24));
            return from + (int)(v % (uint)d);
        }
    }

    // AEAD из common.go: ключ = BLAKE3.DeriveKey(ctx, key); nonce — 12-байтовый счётчик
    // big-endian, увеличивается ПЕРЕД каждым использованием (первый nonce = …01).
    internal sealed class VlessEncAead
    {
        public readonly byte[] Nonce = new byte[12];
        private readonly IAeadCipher _aes;
        private readonly byte[] _chacha;

        public VlessEncAead(byte[] ctx, byte[] key, bool useAes)
        {
            byte[] k = Blake3.DeriveKey(ctx, key, 32);
            if (useAes) _aes = ProtoBackend.AesGcm(k);
            else _chacha = k;
        }

        public bool AtMaxNonce
        {
            get
            {
                for (int i = 0; i < 12; i++) if (Nonce[i] != 255) return false;
                return true;
            }
        }

        private byte[] NextNonce()
        {
            for (int i = 11; i >= 0; i--) if (++Nonce[i] != 0) break;
            return (byte[])Nonce.Clone();
        }

        public byte[] Seal(byte[] plain, byte[] aad) { return SealWith(NextNonce(), plain, aad); }
        public byte[] Open(byte[] ct, byte[] aad) { return OpenWith(NextNonce(), ct, aad); }

        public byte[] SealWith(byte[] nonce, byte[] plain, byte[] aad)
        {
            return _aes != null ? _aes.Seal(nonce, aad ?? new byte[0], plain) : AwgCrypto.Seal(_chacha, nonce, aad, plain);
        }

        // null — тег не сошёлся
        public byte[] OpenWith(byte[] nonce, byte[] ct, byte[] aad)
        {
            if (ct.Length < 16) return null;
            return _aes != null ? _aes.Open(nonce, aad ?? new byte[0], ct) : AwgCrypto.Open(_chacha, nonce, aad, ct);
        }
    }

    // ClientInstance из client.go: ключи сервера, padding и билет 0-RTT. Один на сервер и
    // строку encryption — билет общий для всех соединений профиля, как в xray.
    internal sealed class VlessEncClient
    {
        public const string Prefix = "mlkem768x25519plus.";

        public readonly int XorMode;            // 0 native, 1 xorpub, 2 random
        public readonly bool ZeroRtt;
        public readonly string ModeLabel;
        internal readonly byte[][] KeyBytes;    // 32 б — X25519, 1184 б — ek ML-KEM-768
        internal readonly byte[][] Hash32s;     // BLAKE3(ключ)
        internal readonly int RelaysLength;
        private readonly List<int[]> _padLens = new List<int[]>();
        private readonly List<int[]> _padGaps = new List<int[]>();

        private readonly object _lock = new object();
        private DateTime _expireUtc;
        private byte[] _pfsKey;
        private byte[] _ticket;
        private TaskCompletionSource<bool> _inflight;
        private bool _serverGivesNoTickets;

        private VlessEncClient(int xorMode, bool zeroRtt, string modeLabel, byte[][] keys, string padding)
        {
            XorMode = xorMode; ZeroRtt = zeroRtt; ModeLabel = modeLabel; KeyBytes = keys;
            Hash32s = new byte[keys.Length][];
            int relays = 0;
            for (int j = 0; j < keys.Length; j++)
            {
                relays += (keys[j].Length == 32 ? 32 : MlKem768.CiphertextSize) + 32;
                Hash32s[j] = Blake3.Hash(keys[j], 32);
            }
            RelaysLength = relays - 32;
            ParsePadding(padding, _padLens, _padGaps);
        }

        // Разбор как parseVLESSEncryption (infra/conf/vless.go, исходящая сторона) +
        // ClientInstance.Init: короткие (<20) сегменты после rtt — padding, дальше ключи.
        public static VlessEncClient Parse(string raw)
        {
            if (string.IsNullOrEmpty(raw) || raw == "none") throw new VlessEncException("шифрование VLESS не задано");
            string[] s = raw.Split('.');
            if (s.Length < 4 || s[0] != "mlkem768x25519plus")
                throw new VlessEncException("неизвестный вид шифрования VLESS: " + Cut(raw));
            int xorMode;
            switch (s[1])
            {
                case "native": xorMode = 0; break;
                case "xorpub": xorMode = 1; break;
                case "random": xorMode = 2; break;
                default: throw new VlessEncException("неизвестный режим шифрования VLESS: " + s[1]);
            }
            bool zeroRtt;
            switch (s[2])
            {
                case "1rtt": zeroRtt = false; break;
                case "0rtt": zeroRtt = true; break;
                default: throw new VlessEncException("неизвестный rtt шифрования VLESS: " + s[2] + " (бывает 1rtt или 0rtt)");
            }
            int first = -1;
            for (int i = 3; i < s.Length; i++) if (s[i].Length >= 20) { first = i; break; }
            if (first < 0) throw new VlessEncException("в строке шифрования VLESS нет ключа сервера");
            var keys = new byte[s.Length - first][];
            for (int i = first; i < s.Length; i++)
            {
                byte[] k = VlessEncCrypto.DecodeBase64Url(s[i]);
                if (k == null || (k.Length != 32 && k.Length != MlKem768.EncapsulationKeySize))
                    throw new VlessEncException("ключ сервера в шифровании VLESS не 32 и не 1184 байта");
                if (k.Length == MlKem768.EncapsulationKeySize && !MlKem768.CheckEncapsulationKey(k))
                    throw new VlessEncException("ключ ML-KEM-768 сервера повреждён (не проходит проверку модуля)");
                keys[i - first] = k;
            }
            string padding = string.Join(".", s, 3, first - 3);
            return new VlessEncClient(xorMode, zeroRtt, s[1] + "." + s[2], keys, padding);
        }

        // Для разбора ссылок в приложении: null — строка годится.
        public static string Validate(string raw)
        {
            try { Parse(raw); return null; }
            catch (VlessEncException ex) { return ex.Message; }
        }

        private static string Cut(string s) { return s.Length > 40 ? s.Substring(0, 40) + "…" : s; }

        private static readonly Dictionary<string, VlessEncClient> Instances = new Dictionary<string, VlessEncClient>();

        // Кэш по серверу и строке: разбор ключей не повторяется, а билет переживает соединения.
        public static VlessEncClient Get(string server, string encryption)
        {
            string key = server + "|" + encryption;
            lock (Instances)
            {
                VlessEncClient c;
                if (!Instances.TryGetValue(key, out c)) { c = Parse(encryption); Instances[key] = c; }
                return c;
            }
        }

        // ParsePadding из common.go: «вероятность-мин-макс» для кусков, через один — паузы (мс).
        private static void ParsePadding(string padding, List<int[]> lens, List<int[]> gaps)
        {
            if (string.IsNullOrEmpty(padding)) return;
            int maxLen = 0;
            string[] parts = padding.Split('.');
            for (int i = 0; i < parts.Length; i++)
            {
                string[] x = parts[i].Split('-');
                int a, b, c;
                if (x.Length < 3 || x[0] == "" || x[1] == "" || x[2] == ""
                    || !int.TryParse(x[0], out a) || !int.TryParse(x[1], out b) || !int.TryParse(x[2], out c))
                    throw new VlessEncException("неверный параметр padding в шифровании VLESS: " + parts[i]);
                if (i == 0 && (a < 100 || b < 18 + 17 || c < 18 + 17))
                    throw new VlessEncException("первый кусок padding в шифровании VLESS короче 35 байт");
                if (i % 2 == 0) { lens.Add(new[] { a, b, c }); maxLen += Math.Max(b, c); }
                else gaps.Add(new[] { a, b, c });
            }
            if (maxLen > 18 + 65535) throw new VlessEncException("padding в шифровании VLESS длиннее 65553 байт");
        }

        private static readonly int[][] DefaultLens = { new[] { 100, 111, 1111 }, new[] { 50, 0, 3333 } };
        private static readonly int[][] DefaultGaps = { new[] { 75, 0, 111 } };

        // CreatPadding из common.go
        internal int CreatePadding(List<int> lens, List<int> gapsMs)
        {
            IList<int[]> pl = _padLens, pg = _padGaps;
            if (pl.Count == 0) { pl = DefaultLens; pg = DefaultGaps; }
            int total = 0;
            foreach (var y in pl)
            {
                int l = 0;
                if (y[0] >= VlessEncCrypto.RandBetween(0, 100)) l = VlessEncCrypto.RandBetween(y[1], y[2]);
                lens.Add(l); total += l;
            }
            foreach (var y in pg)
            {
                int g = 0;
                if (y[0] >= VlessEncCrypto.RandBetween(0, 100)) g = VlessEncCrypto.RandBetween(y[1], y[2]);
                gapsMs.Add(g);
            }
            return total;
        }

        // ----- билет 0-RTT -----

        // true — есть живой билет. Иначе: wait != null — уже идёт чужое 1-RTT, имеет смысл
        // подождать его билет; owner != null — 1-RTT ведём мы (по завершении — EndInflight).
        internal bool TryTakeTicket(out byte[] pfsKey, out byte[] ticket, out Task wait, out TaskCompletionSource<bool> owner)
        {
            pfsKey = null; ticket = null; wait = null; owner = null;
            lock (_lock)
            {
                if (_ticket != null && DateTime.UtcNow < _expireUtc)
                {
                    pfsKey = _pfsKey; ticket = _ticket;
                    return true;
                }
                if (_serverGivesNoTickets) return false;
                if (_inflight != null) { wait = _inflight.Task; return false; }
                _inflight = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                owner = _inflight;
                return false;
            }
        }

        internal void EndInflight(TaskCompletionSource<bool> owner)
        {
            if (owner == null) return;
            lock (_lock) { if (_inflight == owner) _inflight = null; }
            owner.TrySetResult(true);
        }

        internal void StoreTicket(byte[] pfsKey, byte[] ticket, int seconds)
        {
            lock (_lock)
            {
                if (seconds <= 0) { _serverGivesNoTickets = true; return; }
                _serverGivesNoTickets = false;
                _pfsKey = pfsKey; _ticket = ticket;
                _expireUtc = DateTime.UtcNow.AddSeconds(seconds);
            }
        }

        // Сервер не узнал билет (истёк или сервер перезапущен): следующее соединение — 1-RTT.
        internal void ExpireTicket(byte[] pfsKeyUsed)
        {
            lock (_lock) { if (ReferenceEquals(_pfsKey, pfsKeyUsed)) _expireUtc = DateTime.MinValue; }
        }

        public int TicketSecondsLeft
        {
            get
            {
                lock (_lock)
                {
                    if (_ticket == null) return 0;
                    double s = (_expireUtc - DateTime.UtcNow).TotalSeconds;
                    return s > 0 ? (int)s : 0;
                }
            }
        }
    }

    // CommonConn (клиентская сторона) + XorConn (режим random): рукопожатие и записи.
    // Seal/Open не потокобезопасны — запись и чтение вызывающий сериализует сам.
    internal sealed class VlessEncConn
    {
        public const int MaxRecordPlain = 8192;     // как в CommonConn.Write
        private const int PfsKeyExchangeLength = 18 + MlKem768.EncapsulationKeySize + 32 + 16;
        private const int ServerPfsLength = MlKem768.CiphertextSize + 32 + 16;
        public static int InflightWaitMs = 8000;

        private readonly VlessEncClient _client;
        private readonly bool _useAes;
        private byte[] _unitedKey;
        private VlessEncAead _aead, _peerAead;
        private byte[] _preWrite;
        private AesCtrStream _outCtr, _inCtr;       // режим random: маска заголовков записей

        private byte[] _zeroRttPfsKey;              // билет ещё не подтверждён первой записью сервера

        private enum ReadState { ServerRandom, PeerPadding, Header, Body }
        private ReadState _state = ReadState.Header;
        private int _peerPaddingLen;
        private byte[] _recHeader;
        private int _recLen;

        private byte[] _buf = new byte[16384];
        private int _bufStart, _bufEnd;

        public bool UsedZeroRtt { get; private set; }
        public int TicketSeconds { get; private set; }
        public bool WaitedForTicket { get; private set; }
        public string CipherName { get { return _useAes ? "AES-256-GCM" : "ChaCha20-Poly1305"; } }

        public VlessEncConn(VlessEncClient client, bool useAes)
        {
            _client = client;
            _useAes = useAes;
        }

        // ClientInstance.Handshake. writeRaw/readRaw — транспорт под шифрованием (WS, gRPC,
        // xhttp, TLS…); readRaw возвращает null на закрытии и пустой массив, когда данных пока нет.
        public async Task HandshakeAsync(Func<byte[], Task> writeRaw, Func<Task<byte[]>> readRaw)
        {
            var c = _client;
            byte[] iv = ProtoBackend.Random(16);
            byte[] relays = new byte[c.RelaysLength];
            byte[] nfsKey = null;
            AesCtrStream lastCtr = null;
            int pos = 0;
            for (int j = 0; j < c.KeyBytes.Length; j++)
            {
                int index = 32;
                if (c.KeyBytes[j].Length == 32)
                {
                    byte[] priv = ProtoBackend.Random(32);
                    Buffer.BlockCopy(Curve25519.GetPublicKey(priv), 0, relays, pos, 32);
                    nfsKey = X25519(priv, c.KeyBytes[j]);
                }
                else
                {
                    byte[] ct;
                    MlKem768.Encapsulate(c.KeyBytes[j], out nfsKey, out ct);
                    Buffer.BlockCopy(ct, 0, relays, pos, ct.Length);
                    index = MlKem768.CiphertextSize;
                }
                if (c.XorMode > 0) VlessEncCrypto.NewCtr(c.KeyBytes[j], iv).Xor(relays, pos, index);
                if (lastCtr != null) lastCtr.Xor(relays, pos, 32);
                if (j == c.KeyBytes.Length - 1) break;
                lastCtr = VlessEncCrypto.NewCtr(nfsKey, iv);
                Buffer.BlockCopy(c.Hash32s[j + 1], 0, relays, pos + index, 32);
                lastCtr.Xor(relays, pos + index, 32);
                pos += index + 32;
            }
            var nfsAead = new VlessEncAead(iv, nfsKey, _useAes);
            byte[] ivAndRelays = VlessEncCrypto.Concat(iv, relays);

            TaskCompletionSource<bool> owner = null;
            if (c.ZeroRtt)
            {
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    byte[] pfsKey, ticket;
                    Task wait;
                    if (c.TryTakeTicket(out pfsKey, out ticket, out wait, out owner))
                    {
                        StartZeroRtt(iv, nfsKey, nfsAead, ivAndRelays, pfsKey, ticket);
                        return;
                    }
                    if (wait == null) break;
                    WaitedForTicket = true;
                    await Task.WhenAny(wait, Task.Delay(InflightWaitMs)).ConfigureAwait(false);
                }
            }
            try
            {
                await OneRttAsync(iv, nfsKey, nfsAead, ivAndRelays, writeRaw, readRaw).ConfigureAwait(false);
            }
            finally
            {
                c.EndInflight(owner);
            }
        }

        private void StartZeroRtt(byte[] iv, byte[] nfsKey, VlessEncAead nfsAead, byte[] ivAndRelays, byte[] pfsKey, byte[] ticket)
        {
            UsedZeroRtt = true;
            _zeroRttPfsKey = pfsKey;
            _unitedKey = VlessEncCrypto.Concat(pfsKey, nfsKey);   // свой на каждое соединение
            byte[] encLen = nfsAead.Seal(VlessEncCrypto.EncodeLength(32), null);
            byte[] encTicket = nfsAead.Seal(ticket, null);
            _preWrite = VlessEncCrypto.Concat(ivAndRelays, encLen, encTicket);
            _aead = new VlessEncAead(encTicket, _unitedKey, _useAes);
            if (_client.XorMode == 2) _outCtr = VlessEncCrypto.NewCtr(_unitedKey, iv);
            _state = ReadState.ServerRandom;
        }

        private async Task OneRttAsync(byte[] iv, byte[] nfsKey, VlessEncAead nfsAead, byte[] ivAndRelays,
                                       Func<byte[], Task> writeRaw, Func<Task<byte[]>> readRaw)
        {
            var lens = new List<int>();
            var gaps = new List<int>();
            int paddingLength = _client.CreatePadding(lens, gaps);
            int head = ivAndRelays.Length;
            byte[] hello = new byte[head + PfsKeyExchangeLength + paddingLength];
            Buffer.BlockCopy(ivAndRelays, 0, hello, 0, head);

            var dk = MlKem768DecapsulationKey.Generate();
            byte[] xPriv = ProtoBackend.Random(32);
            byte[] pfsPublicKey = VlessEncCrypto.Concat(dk.EncapsulationKey, Curve25519.GetPublicKey(xPriv));
            Put(hello, head, nfsAead.Seal(VlessEncCrypto.EncodeLength(PfsKeyExchangeLength - 18), null));
            Put(hello, head + 18, nfsAead.Seal(pfsPublicKey, null));
            int p = head + PfsKeyExchangeLength;
            Put(hello, p, nfsAead.Seal(VlessEncCrypto.EncodeLength(paddingLength - 18), null));
            Put(hello, p + 18, nfsAead.Seal(new byte[paddingLength - 34], null));

            // Отправка кусками с паузами, как в xray: рисунок трафика до начала VLESS.
            lens[0] += head + PfsKeyExchangeLength;
            int off = 0;
            for (int i = 0; i < lens.Count; i++)
            {
                if (lens[i] > 0)
                {
                    var piece = new byte[lens[i]];
                    Buffer.BlockCopy(hello, off, piece, 0, piece.Length);
                    await writeRaw(piece).ConfigureAwait(false);
                    off += lens[i];
                }
                if (i < gaps.Count && gaps[i] > 0) await Task.Delay(gaps[i]).ConfigureAwait(false);
            }

            byte[] serverPfs = await ReadHandshakeAsync(ServerPfsLength, readRaw, true).ConfigureAwait(false);
            byte[] peerPublic = nfsAead.OpenWith(VlessEncCrypto.MaxNonce, serverPfs, null);
            if (peerPublic == null)
                throw new VlessEncException("ответ сервера на рукопожатие не расшифровался — ключ шифрования в ссылке не от этого сервера");
            byte[] ct = MlKem768.Slice(peerPublic, 0, MlKem768.CiphertextSize);
            byte[] peerX = MlKem768.Slice(peerPublic, MlKem768.CiphertextSize, 32);
            byte[] pfsKey = VlessEncCrypto.Concat(dk.Decapsulate(ct), X25519(xPriv, peerX));
            _unitedKey = VlessEncCrypto.Concat(pfsKey, nfsKey);
            _aead = new VlessEncAead(pfsPublicKey, _unitedKey, _useAes);
            _peerAead = new VlessEncAead(peerPublic, _unitedKey, _useAes);

            byte[] ticket = _peerAead.Open(await ReadHandshakeAsync(32, readRaw, false).ConfigureAwait(false), null);
            if (ticket == null) throw new VlessEncException("билет от сервера не прошёл проверку подлинности");
            TicketSeconds = VlessEncCrypto.DecodeLength(ticket, 0);
            if (_client.ZeroRtt) _client.StoreTicket(pfsKey, ticket, TicketSeconds);

            byte[] len = _peerAead.Open(await ReadHandshakeAsync(18, readRaw, false).ConfigureAwait(false), null);
            if (len == null) throw new VlessEncException("длина padding от сервера не прошла проверку подлинности");
            _peerPaddingLen = VlessEncCrypto.DecodeLength(len, 0);
            _state = ReadState.PeerPadding;

            if (_client.XorMode == 2)
            {
                _outCtr = VlessEncCrypto.NewCtr(_unitedKey, iv);
                _inCtr = VlessEncCrypto.NewCtr(_unitedKey, ticket);
            }
        }

        private static void Put(byte[] dst, int off, byte[] src) { Buffer.BlockCopy(src, 0, dst, off, src.Length); }

        // Go-шный ecdh отвергает нулевой общий секрет (точка малого порядка) — и мы тоже.
        private static byte[] X25519(byte[] priv, byte[] peer)
        {
            byte[] s = Curve25519.GetSharedSecret(priv, peer);
            int acc = 0;
            foreach (byte b in s) acc |= b;
            if (acc == 0) throw new VlessEncException("X25519: открытый ключ малого порядка");
            return s;
        }

        private async Task<byte[]> ReadHandshakeAsync(int n, Func<Task<byte[]>> readRaw, bool first)
        {
            while (Avail < n)
            {
                byte[] chunk = await readRaw().ConfigureAwait(false);
                if (chunk == null)
                {
                    if (first && Avail == 0)
                        throw new VlessEncException("сервер закрыл соединение, не ответив на рукопожатие: ключ или режим (" +
                                                    _client.ModeLabel + ") в ссылке не совпадают с сервером, либо шифрование на нём выключено");
                    throw new VlessEncException("сервер оборвал ответ на рукопожатие (" + Avail + " из " + n + " байт)");
                }
                Append(chunk);
            }
            return Take(n);
        }

        // ----- запись (CommonConn.Write) -----

        public byte[] Seal(byte[] plain)
        {
            if (plain == null || plain.Length == 0) return new byte[0];
            int records = (plain.Length + MaxRecordPlain - 1) / MaxRecordPlain;
            int pre = _preWrite != null ? _preWrite.Length : 0;
            var outp = new byte[pre + plain.Length + records * (5 + 16)];
            int o = 0;
            if (_preWrite != null) { Buffer.BlockCopy(_preWrite, 0, outp, 0, pre); o = pre; _preWrite = null; }
            for (int n = 0; n < plain.Length;)
            {
                int len = Math.Min(MaxRecordPlain, plain.Length - n);
                byte[] hdr = { 23, 3, 3, (byte)((len + 16) >> 8), (byte)(len + 16) };
                var chunk = new byte[len];
                Buffer.BlockCopy(plain, n, chunk, 0, len);
                bool max = _aead.AtMaxNonce;
                byte[] ct = _aead.Seal(chunk, hdr);
                if (max) _aead = new VlessEncAead(VlessEncCrypto.Concat(hdr, ct), _unitedKey, _useAes);
                if (_outCtr != null) _outCtr.Xor(hdr, 0, 5);
                Buffer.BlockCopy(hdr, 0, outp, o, 5);
                Buffer.BlockCopy(ct, 0, outp, o + 5, ct.Length);
                o += 5 + ct.Length;
                n += len;
            }
            return outp;
        }

        // ----- чтение (CommonConn.Read): кормим кусками транспорта, получаем открытый текст -----

        // Хватает ли уже накопленного, чтобы продвинуться без чтения транспорта.
        public bool CanDecodeBuffered
        {
            get
            {
                switch (_state)
                {
                    case ReadState.ServerRandom: return Avail >= 16;
                    case ReadState.PeerPadding: return Avail >= _peerPaddingLen;
                    case ReadState.Header: return Avail >= 5;
                    default: return Avail >= _recLen;
                }
            }
        }

        public byte[] Open(byte[] wire)
        {
            if (wire != null && wire.Length > 0) Append(wire);
            List<byte[]> outs = null;
            int total = 0;
            while (true)
            {
                if (_state == ReadState.ServerRandom)
                {
                    if (Avail < 16) break;
                    byte[] serverRandom = Take(16);
                    _peerAead = new VlessEncAead(serverRandom, _unitedKey, _useAes);
                    if (_client.XorMode == 2) _inCtr = VlessEncCrypto.NewCtr(_unitedKey, serverRandom);
                    _state = ReadState.Header;
                }
                else if (_state == ReadState.PeerPadding)
                {
                    if (Avail < _peerPaddingLen) break;
                    if (_peerAead.Open(Take(_peerPaddingLen), null) == null)
                        throw new VlessEncException("padding сервера не прошёл проверку подлинности");
                    _state = ReadState.Header;
                }
                else if (_state == ReadState.Header)
                {
                    if (Avail < 5) break;
                    byte[] h = Take(5);
                    if (_inCtr != null) _inCtr.Xor(h, 0, 5);
                    int l = (h[3] << 8) | h[4];
                    if (h[0] != 23 || h[1] != 3 || h[2] != 3 || l < 17 || l > 16640)
                    {
                        if (_zeroRttPfsKey != null)
                        {
                            _client.ExpireTicket(_zeroRttPfsKey);
                            throw new VlessEncException("сервер не принял билет 0-RTT (истёк или сервер перезапускался) — следующее соединение сделает полное рукопожатие");
                        }
                        throw new VlessEncException("неверный заголовок записи: " + BitConverter.ToString(h));
                    }
                    _zeroRttPfsKey = null;
                    _recHeader = h;
                    _recLen = l;
                    _state = ReadState.Body;
                }
                else
                {
                    if (Avail < _recLen) break;
                    byte[] body = Take(_recLen);
                    VlessEncAead next = _peerAead.AtMaxNonce
                        ? new VlessEncAead(VlessEncCrypto.Concat(_recHeader, body), _unitedKey, _useAes) : null;
                    byte[] plain = _peerAead.Open(body, _recHeader);
                    if (next != null) _peerAead = next;
                    if (plain == null) throw new VlessEncException("запись сервера не прошла проверку подлинности");
                    _state = ReadState.Header;
                    if (plain.Length > 0)
                    {
                        if (outs == null) outs = new List<byte[]>();
                        outs.Add(plain); total += plain.Length;
                    }
                }
            }
            if (outs == null) return new byte[0];
            if (outs.Count == 1) return outs[0];
            var r = new byte[total];
            int o = 0;
            foreach (var b in outs) { Buffer.BlockCopy(b, 0, r, o, b.Length); o += b.Length; }
            return r;
        }

        // ----- входной буфер -----

        private int Avail { get { return _bufEnd - _bufStart; } }

        private void Append(byte[] d)
        {
            int avail = Avail;
            if (_bufEnd + d.Length > _buf.Length)
            {
                if (avail + d.Length > _buf.Length)
                {
                    var nb = new byte[Math.Max(_buf.Length * 2, avail + d.Length)];
                    Buffer.BlockCopy(_buf, _bufStart, nb, 0, avail);
                    _buf = nb;
                }
                else Buffer.BlockCopy(_buf, _bufStart, _buf, 0, avail);
                _bufStart = 0; _bufEnd = avail;
            }
            Buffer.BlockCopy(d, 0, _buf, _bufEnd, d.Length);
            _bufEnd += d.Length;
        }

        private byte[] Take(int n)
        {
            var r = new byte[n];
            Buffer.BlockCopy(_buf, _bufStart, r, 0, n);
            _bufStart += n;
            if (_bufStart == _bufEnd) _bufStart = _bufEnd = 0;
            return r;
        }
    }
}
