using System;
using System.IO;
using System.Text;

// Протокольный слой поверх общих транспортов VlessConnection (TCP, TLS/REALITY, WS, gRPC,
// xhttp, общий H2-туннель). Транспорт отдаёт и принимает байты, а кодек превращает
// полезную нагрузку в байты своего протокола и обратно. VLESS кодека не имеет (его
// заголовок строит VlessConnection, как и раньше); Trojan и VMess — кодеки отсюда.
// Чистый C#: файл собирается и в тестовую программу на ПК (tools/ProtoSelfTest).

namespace VlessVpnTask
{
    internal sealed class ProtoException : Exception
    {
        public ProtoException(string message) : base(message) { }
    }

    // Назначение соединения в кодах VLESS: 1 — IPv4, 2 — домен, 3 — IPv6.
    internal sealed class ProtoTarget
    {
        public byte AddrType;
        public byte[] Addr;
        public string Domain;
        public ushort Port;

        public override string ToString()
        {
            if (AddrType == 2) return Domain + ":" + Port;
            if (AddrType == 3) return "[v6]:" + Port;
            return Addr == null ? "?" : Addr[0] + "." + Addr[1] + "." + Addr[2] + "." + Addr[3] + ":" + Port;
        }
    }

    internal interface IProtoCodec
    {
        string Name { get; }
        // Полезная нагрузка → байты протокола; при первом вызове впереди идёт заголовок
        // запроса (и при пустых данных — только он).
        byte[] EncodeUp(byte[] data);
        // Байты от транспорта → полезная нагрузка (может быть пустой: ждём продолжения);
        // null — протокол закончил поток. Ошибка протокола — ProtoException.
        byte[] DecodeDown(byte[] wire);
    }

    // ===================== Trojan =====================
    // Запрос: hex(SHA224(пароль)) CRLF  CMD ATYP АДРЕС ПОРТ CRLF  данные…
    // Коды адреса — как в SOCKS5 (1 IPv4, 3 домен, 4 IPv6), адрес идёт ПЕРЕД портом.
    // Ответного заголовка нет: сервер сразу отдаёт поток от назначения.
    internal sealed class TrojanCodec : IProtoCodec
    {
        private byte[] _header;

        public string Name { get { return "TROJAN"; } }

        public TrojanCodec(string password, ProtoTarget target)
        {
            _header = BuildHeader(password, target);
        }

        public static byte[] BuildHeader(string password, ProtoTarget t)
        {
            using (var ms = new MemoryStream())
            {
                byte[] hex = Encoding.ASCII.GetBytes(
                    ProtoHash.HexLower(Sha2.Sha224(Encoding.UTF8.GetBytes(password ?? ""))));
                ms.Write(hex, 0, hex.Length);
                ms.WriteByte(0x0D); ms.WriteByte(0x0A);
                ms.WriteByte(0x01); // CONNECT
                if (t.AddrType == 2)
                {
                    byte[] d = Encoding.UTF8.GetBytes(t.Domain ?? "");
                    ms.WriteByte(0x03);
                    ms.WriteByte((byte)d.Length);
                    ms.Write(d, 0, d.Length);
                }
                else if (t.AddrType == 3)
                {
                    ms.WriteByte(0x04);
                    ms.Write(t.Addr, 0, 16);
                }
                else
                {
                    ms.WriteByte(0x01);
                    ms.Write(t.Addr, 0, 4);
                }
                ms.WriteByte((byte)(t.Port >> 8));
                ms.WriteByte((byte)(t.Port & 0xFF));
                ms.WriteByte(0x0D); ms.WriteByte(0x0A);
                return ms.ToArray();
            }
        }

        public byte[] EncodeUp(byte[] data)
        {
            if (data == null) data = new byte[0];
            if (_header == null) return data;
            var o = new byte[_header.Length + data.Length];
            Buffer.BlockCopy(_header, 0, o, 0, _header.Length);
            Buffer.BlockCopy(data, 0, o, _header.Length, data.Length);
            _header = null;
            return o;
        }

        public byte[] DecodeDown(byte[] wire) { return wire; }
    }

    // ===================== VMess (AEAD, alterId = 0) =====================
    // Перенос CS-Ray (Core/Protocol/Vmess), проверенного на xray. Шифр тела — всегда
    // AES-128-GCM: его объявляет клиент в заголовке, а сервер xray принимает любой.
    // Опция 0x0D = ChunkStream | ChunkMasking | GlobalPadding — как у клиента xray.
    //
    // Заголовок: AuthID(16) || AEAD(длина)(2+16) || connNonce(8) || AEAD(тело)(N+16).
    // Чанк: [2 б (|C|+pad) ^ mask][C = AES-128-GCM(P)][pad случайных байт]; pad = next()%64
    // берётся ДО mask = next(), оба из SHAKE128(IV тела) своего направления. Пустой P
    // (размер == 16 + pad) завершает направление. Ответ начинается с AEAD-заголовка
    // ответа, ключи которого выводятся из SHA256(ключ/IV запроса).
    internal sealed class VmessCodec : IProtoCodec
    {
        public const int MaxPayload = 8192 - 2 - 16 - 64;
        private const int MaxPad = 63;
        private const byte Option = 0x0D;
        private const byte SecurityAes128Gcm = 0x03;
        private static readonly byte[] CmdKeyMagic = Encoding.ASCII.GetBytes("c48619fe-8f02-49e0-b9e9-edf763e17e21");

        // Фиксированные «случайные» значения — только для тестов на эталонных векторах
        // (заполняет tools/ProtoSelfTest, в приложении поля не задаются).
#pragma warning disable 0649
        internal sealed class Fixed
        {
            public byte[] ReqKey, ReqIv;
            public byte V;
            public long Time;
            public byte[] AuthRandom, ConnNonce;
            public int HeaderPadLen = -1;
            public bool SkipResponseHeader;
        }
#pragma warning restore 0649

        private readonly IAeadCipher _reqAead, _respAead;
        private readonly byte[] _reqIv, _respKey, _respIv;
        private readonly byte _expectedV;
        private readonly ShakeSizeParser _writeShake, _readShake;
        private byte[] _pendingHeader;
        private ushort _writeCounter, _readCounter;

        // Разбор ответа: накопитель и состояние текущего чанка.
        private byte[] _buf = new byte[0];
        private int _bufStart, _bufCount;
        private int _respHeaderLen = -1;
        private bool _respHeaderDone;
        private int _chunkSize = -1, _chunkPad;
        private bool _ended;

        public string Name { get { return "VMESS"; } }
        public int HeaderLength { get; private set; }

        public VmessCodec(string uuid, ProtoTarget target) : this(ParseUuid(uuid), target, null) { }

        internal VmessCodec(byte[] uuid16, ProtoTarget target, Fixed fx)
        {
            byte[] reqKey = fx != null && fx.ReqKey != null ? fx.ReqKey : ProtoBackend.Random(16);
            byte[] reqIv = fx != null && fx.ReqIv != null ? fx.ReqIv : ProtoBackend.Random(16);
            byte v = fx != null ? fx.V : ProtoBackend.Random(1)[0];

            _reqIv = reqIv;
            _expectedV = v;
            _respKey = Take(Sha2.Sha256(reqKey), 16);
            _respIv = Take(Sha2.Sha256(reqIv), 16);
            _reqAead = ProtoBackend.AesGcm(reqKey);
            _respAead = ProtoBackend.AesGcm(_respKey);
            _writeShake = new ShakeSizeParser(reqIv);
            _readShake = new ShakeSizeParser(_respIv);

            if (target != null)
            {
                byte[] cmdKey = CmdKey(uuid16);
                byte[] body = BuildHeaderBody(reqKey, reqIv, v, target, fx != null ? fx.HeaderPadLen : -1);
                _pendingHeader = SealHeader(cmdKey, body, fx);
                HeaderLength = _pendingHeader.Length;
            }
            if (fx != null && fx.SkipResponseHeader) _respHeaderDone = true;
        }

        public static byte[] ParseUuid(string uuid)
        {
            Guid g;
            if (!Guid.TryParse(uuid ?? "", out g)) throw new ProtoException("VMess: UUID профиля не разобран");
            string hex = g.ToString("N");
            var b = new byte[16];
            for (int i = 0; i < 16; i++) b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return b;
        }

        internal static byte[] CmdKey(byte[] uuid16)
        {
            var buf = new byte[16 + CmdKeyMagic.Length];
            Buffer.BlockCopy(uuid16, 0, buf, 0, 16);
            Buffer.BlockCopy(CmdKeyMagic, 0, buf, 16, CmdKeyMagic.Length);
            return ProtoBackend.Md5(buf);
        }

        // Тело заголовка запроса (с FNV-1a в конце), до AEAD.
        internal static byte[] BuildHeaderBody(byte[] reqKey, byte[] reqIv, byte v, ProtoTarget t, int padLen)
        {
            using (var ms = new MemoryStream())
            {
                ms.WriteByte(0x01);                 // версия
                ms.Write(reqIv, 0, 16);
                ms.Write(reqKey, 0, 16);
                ms.WriteByte(v);                    // байт, которым сервер подпишет ответ
                ms.WriteByte(Option);
                if (padLen < 0) padLen = ProtoBackend.Random(1)[0] % 16;
                ms.WriteByte((byte)((padLen << 4) | SecurityAes128Gcm));
                ms.WriteByte(0x00);                 // резерв
                ms.WriteByte(0x01);                 // команда TCP
                ms.WriteByte((byte)(t.Port >> 8));  // VMess: порт ПЕРЕД адресом
                ms.WriteByte((byte)(t.Port & 0xFF));
                ms.WriteByte(t.AddrType);           // 1 IPv4, 2 домен, 3 IPv6 — как у VLESS
                if (t.AddrType == 2)
                {
                    byte[] d = Encoding.UTF8.GetBytes(t.Domain ?? "");
                    ms.WriteByte((byte)d.Length);
                    ms.Write(d, 0, d.Length);
                }
                else
                {
                    ms.Write(t.Addr, 0, t.Addr.Length);
                }
                if (padLen > 0) { var p = ProtoBackend.Random(padLen); ms.Write(p, 0, padLen); }

                byte[] body = ms.ToArray();
                uint fnv = ProtoHash.Fnv1a32(body, 0, body.Length);
                var o = new byte[body.Length + 4];
                Buffer.BlockCopy(body, 0, o, 0, body.Length);
                o[body.Length] = (byte)(fnv >> 24);
                o[body.Length + 1] = (byte)(fnv >> 16);
                o[body.Length + 2] = (byte)(fnv >> 8);
                o[body.Length + 3] = (byte)fnv;
                return o;
            }
        }

        // AuthID = AES-128-ECB(KDF16(cmdKey,"AES Auth ID Encryption"), [время 8][случ 4][CRC32 4]).
        internal static byte[] CreateAuthId(byte[] cmdKey, long unixTime, byte[] random4)
        {
            var plain = new byte[16];
            for (int i = 0; i < 8; i++) plain[i] = (byte)(unixTime >> (8 * (7 - i)));
            Buffer.BlockCopy(random4, 0, plain, 8, 4);
            uint crc = ProtoHash.Crc32(plain, 0, 12);
            plain[12] = (byte)(crc >> 24); plain[13] = (byte)(crc >> 16);
            plain[14] = (byte)(crc >> 8); plain[15] = (byte)crc;
            return ProtoBackend.AesEcbEncryptBlock(VmessKdf.Kdf16(cmdKey, VmessKdf.LabelAuthIdKey), plain);
        }

        internal static byte[] SealHeader(byte[] cmdKey, byte[] data, Fixed fx)
        {
            long now = fx != null && fx.Time != 0 ? fx.Time : DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            byte[] rand4 = fx != null && fx.AuthRandom != null ? fx.AuthRandom : ProtoBackend.Random(4);
            byte[] authId = CreateAuthId(cmdKey, now, rand4);
            byte[] nonce = fx != null && fx.ConnNonce != null ? fx.ConnNonce : ProtoBackend.Random(8);

            var lenBytes = new byte[] { (byte)(data.Length >> 8), (byte)(data.Length & 0xFF) };
            byte[] encLen = ProtoBackend.AesGcm(VmessKdf.Kdf16(cmdKey, VmessKdf.LabelHeaderLenKey, authId, nonce))
                .Seal(VmessKdf.Kdf12(cmdKey, VmessKdf.LabelHeaderLenIv, authId, nonce), authId, lenBytes);
            byte[] encBody = ProtoBackend.AesGcm(VmessKdf.Kdf16(cmdKey, VmessKdf.LabelHeaderKey, authId, nonce))
                .Seal(VmessKdf.Kdf12(cmdKey, VmessKdf.LabelHeaderIv, authId, nonce), authId, data);

            var o = new byte[16 + encLen.Length + 8 + encBody.Length];
            Buffer.BlockCopy(authId, 0, o, 0, 16);
            Buffer.BlockCopy(encLen, 0, o, 16, encLen.Length);
            Buffer.BlockCopy(nonce, 0, o, 16 + encLen.Length, 8);
            Buffer.BlockCopy(encBody, 0, o, 24 + encLen.Length, encBody.Length);
            return o;
        }

        // ---------- отправка ----------

        public byte[] EncodeUp(byte[] data)
        {
            int len = data == null ? 0 : data.Length;
            int hl = _pendingHeader == null ? 0 : _pendingHeader.Length;
            // Пустой чанк завершил бы направление — без данных отправляем только заголовок.
            if (len == 0 && hl == 0) return new byte[0];

            int chunks = (len + MaxPayload - 1) / MaxPayload;
            var wire = new byte[hl + len + chunks * (2 + 16 + MaxPad)];
            int o = 0;
            if (hl > 0) { Buffer.BlockCopy(_pendingHeader, 0, wire, 0, hl); o = hl; _pendingHeader = null; }
            for (int pos = 0; pos < len; pos += MaxPayload)
            {
                int n = Math.Min(MaxPayload, len - pos);
                var plain = new byte[n];
                Buffer.BlockCopy(data, pos, plain, 0, n);
                o = SealChunk(plain, wire, o);
            }
            if (o == wire.Length) return wire;
            var r = new byte[o];
            Buffer.BlockCopy(wire, 0, r, 0, o);
            return r;
        }

        // Завершающий пустой чанк (конец запроса, как в xray).
        public byte[] EncodeEnd()
        {
            var wire = new byte[2 + 16 + MaxPad];
            int n = SealChunk(new byte[0], wire, 0);
            var r = new byte[n];
            Buffer.BlockCopy(wire, 0, r, 0, n);
            return r;
        }

        private int SealChunk(byte[] plain, byte[] wire, int o)
        {
            int pad = _writeShake.Next() % 64;  // порядок важен: сначала добавка,
            int mask = _writeShake.Next();      // потом маска
            byte[] sealedChunk = _reqAead.Seal(ChunkNonce(_reqIv, _writeCounter++), null, plain);
            int size = ((sealedChunk.Length + pad) ^ mask) & 0xFFFF;
            wire[o] = (byte)(size >> 8);
            wire[o + 1] = (byte)size;
            Buffer.BlockCopy(sealedChunk, 0, wire, o + 2, sealedChunk.Length);
            o += 2 + sealedChunk.Length;
            if (pad > 0)
            {
                var p = ProtoBackend.Random(pad); // уходит открытым текстом — только настоящий ГСЧ
                Buffer.BlockCopy(p, 0, wire, o, pad);
                o += pad;
            }
            return o;
        }

        private static byte[] ChunkNonce(byte[] iv, ushort counter)
        {
            var nonce = new byte[12];
            nonce[0] = (byte)(counter >> 8);
            nonce[1] = (byte)counter;
            Buffer.BlockCopy(iv, 2, nonce, 2, 10);
            return nonce;
        }

        // ---------- приём ----------

        public byte[] DecodeDown(byte[] wire)
        {
            if (_ended) return null;
            if (wire != null && wire.Length > 0) Append(wire);

            if (!_respHeaderDone)
            {
                if (_respHeaderLen < 0)
                {
                    if (_bufCount < 18) return new byte[0];
                    byte[] lenPlain = ProtoBackend.AesGcm(VmessKdf.Kdf16(_respKey, VmessKdf.LabelRespLenKey))
                        .Open(VmessKdf.Kdf12(_respIv, VmessKdf.LabelRespLenIv), null, Take(18));
                    if (lenPlain == null || lenPlain.Length != 2)
                        throw new ProtoException("VMess: заголовок ответа не расшифровался — сервер не принял " +
                                                 "запрос (неверный UUID, сбитые часы телефона или это не VMess).");
                    _respHeaderLen = (lenPlain[0] << 8) | lenPlain[1];
                }
                if (_bufCount < _respHeaderLen + 16) return new byte[0];
                byte[] header = ProtoBackend.AesGcm(VmessKdf.Kdf16(_respKey, VmessKdf.LabelRespKey))
                    .Open(VmessKdf.Kdf12(_respIv, VmessKdf.LabelRespIv), null, Take(_respHeaderLen + 16));
                if (header == null)
                    throw new ProtoException("VMess: тело заголовка ответа не расшифровалось.");
                if (header.Length < 1 || header[0] != _expectedV)
                    throw new ProtoException("VMess: ответ подписан чужим байтом V — это не ответ на наш запрос.");
                _respHeaderDone = true;
            }

            MemoryStream output = null;
            while (true)
            {
                if (_chunkSize < 0)
                {
                    if (_bufCount < 2) break;
                    byte[] sz = Take(2);
                    _chunkPad = _readShake.Next() % 64;
                    _chunkSize = (((sz[0] << 8) | sz[1]) ^ _readShake.Next()) & 0xFFFF;
                    if (_chunkSize == 16 + _chunkPad) { _ended = true; break; } // пустой чанк — конец ответа
                    if (_chunkSize < 16 + _chunkPad)
                        throw new ProtoException("VMess: неверный размер чанка " + _chunkSize + " (добавка " + _chunkPad + ").");
                }
                if (_bufCount < _chunkSize) break;
                byte[] enc = Take(_chunkSize - _chunkPad);
                Skip(_chunkPad);
                byte[] plain = _respAead.Open(ChunkNonce(_respIv, _readCounter++), null, enc);
                if (plain == null)
                    throw new ProtoException("VMess: чанк ответа №" + (_readCounter - 1) + " не расшифровался.");
                if (output == null) output = new MemoryStream();
                output.Write(plain, 0, plain.Length);
                _chunkSize = -1;
            }

            if (output == null) return _ended ? null : new byte[0];
            return output.ToArray();
        }

        private void Append(byte[] d)
        {
            if (_bufStart + _bufCount + d.Length > _buf.Length)
            {
                if (_bufCount + d.Length <= _buf.Length)
                {
                    Buffer.BlockCopy(_buf, _bufStart, _buf, 0, _bufCount);
                }
                else
                {
                    var nb = new byte[Math.Max(_buf.Length * 2, _bufCount + d.Length)];
                    Buffer.BlockCopy(_buf, _bufStart, nb, 0, _bufCount);
                    _buf = nb;
                }
                _bufStart = 0;
            }
            Buffer.BlockCopy(d, 0, _buf, _bufStart + _bufCount, d.Length);
            _bufCount += d.Length;
        }

        private byte[] Take(int n)
        {
            var r = new byte[n];
            Buffer.BlockCopy(_buf, _bufStart, r, 0, n);
            _bufStart += n;
            _bufCount -= n;
            return r;
        }

        private void Skip(int n) { _bufStart += n; _bufCount -= n; }

        private static byte[] Take(byte[] src, int n)
        {
            var r = new byte[n];
            Buffer.BlockCopy(src, 0, r, 0, n);
            return r;
        }
    }
}
