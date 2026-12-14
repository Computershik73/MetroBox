using System;
using System.Collections.Generic;
using System.Text;

// Основа QUIC (RFC 9000/9001) для Hysteria 2: переменные целые, HMAC/HKDF TLS 1.3,
// ключи пакетов и защита заголовка, восстановление номера пакета. Чистый C#: AEAD
// пакетов идёт через ProtoBackend (в задаче — WinRT AES-GCM), а AES для защиты
// заголовка свой — это один блок на пакет, и ходить за ним в WinRT дороже, чем
// посчитать самим. Проверяется в tools/Hy2SelfTest на векторах RFC 9001 и против MsQuic.

namespace VlessVpnTask
{
    // Переменное целое QUIC (RFC 9000 §16): 2 старших бита — длина 1/2/4/8 байт.
    internal static class QuicVarInt
    {
        public const ulong Max = (1UL << 62) - 1;

        public static int Size(ulong v)
        {
            if (v < 0x40) return 1;
            if (v < 0x4000) return 2;
            if (v < 0x40000000) return 4;
            return 8;
        }

        public static ulong Read(byte[] b, ref int pos)
        {
            if (pos >= b.Length) throw new QuicException("varint: конец данных");
            int len = 1 << (b[pos] >> 6);
            if (pos + len > b.Length) throw new QuicException("varint: обрезан");
            ulong v = (ulong)(b[pos] & 0x3F);
            for (int i = 1; i < len; i++) v = (v << 8) | b[pos + i];
            pos += len;
            return v;
        }

        // Пробует прочитать: false — байт пока не хватает (поток ещё не дочитан).
        public static bool TryRead(byte[] b, int end, ref int pos, out ulong v)
        {
            v = 0;
            if (pos >= end) return false;
            int len = 1 << (b[pos] >> 6);
            if (pos + len > end) return false;
            v = Read(b, ref pos);
            return true;
        }

        public static void Write(List<byte> o, ulong v)
        {
            int n = Size(v);
            ulong tag = n == 1 ? 0UL : n == 2 ? 0x4000UL : n == 4 ? 0x80000000UL : 0xC000000000000000UL;
            ulong x = v | tag;
            for (int i = n - 1; i >= 0; i--) o.Add((byte)(x >> (8 * i)));
        }

        public static byte[] Encode(ulong v)
        {
            var o = new List<byte>(8);
            Write(o, v);
            return o.ToArray();
        }

        // Ровно 2 байта (поле длины в длинном заголовке — пишем фиксированно).
        public static void Write2(byte[] dst, int pos, int v)
        {
            dst[pos] = (byte)(0x40 | (v >> 8));
            dst[pos + 1] = (byte)v;
        }
    }

    internal sealed class QuicException : Exception
    {
        public QuicException(string m) : base(m) { }
    }

    // ---------------- HMAC-SHA256 и HKDF (RFC 5869, метки TLS 1.3 по RFC 8446 §7.1) ----------------
    internal static class Hkdf
    {
        public static byte[] Hmac(byte[] key, byte[] data)
        {
            const int B = 64;
            if (key.Length > B) key = Sha2.Sha256(key);
            var ipad = new byte[B + data.Length];
            var opad = new byte[B + 32];
            for (int i = 0; i < B; i++)
            {
                byte k = i < key.Length ? key[i] : (byte)0;
                ipad[i] = (byte)(k ^ 0x36);
                opad[i] = (byte)(k ^ 0x5c);
            }
            Buffer.BlockCopy(data, 0, ipad, B, data.Length);
            byte[] inner = Sha2.Sha256(ipad);
            Buffer.BlockCopy(inner, 0, opad, B, 32);
            return Sha2.Sha256(opad);
        }

        public static byte[] Extract(byte[] salt, byte[] ikm)
        {
            return Hmac(salt == null || salt.Length == 0 ? new byte[32] : salt, ikm ?? new byte[0]);
        }

        public static byte[] Expand(byte[] prk, byte[] info, int length)
        {
            var okm = new byte[length];
            byte[] t = new byte[0];
            int pos = 0;
            for (byte i = 1; pos < length; i++)
            {
                var input = new byte[t.Length + info.Length + 1];
                Buffer.BlockCopy(t, 0, input, 0, t.Length);
                Buffer.BlockCopy(info, 0, input, t.Length, info.Length);
                input[input.Length - 1] = i;
                t = Hmac(prk, input);
                int n = Math.Min(32, length - pos);
                Buffer.BlockCopy(t, 0, okm, pos, n);
                pos += n;
            }
            return okm;
        }

        // HKDF-Expand-Label: info = длина(2) | len("tls13 "+label) | "tls13 "+label | len(ctx) | ctx.
        public static byte[] ExpandLabel(byte[] secret, string label, byte[] context, int length)
        {
            byte[] l = Encoding.ASCII.GetBytes("tls13 " + label);
            if (context == null) context = new byte[0];
            var info = new byte[2 + 1 + l.Length + 1 + context.Length];
            info[0] = (byte)(length >> 8);
            info[1] = (byte)length;
            info[2] = (byte)l.Length;
            Buffer.BlockCopy(l, 0, info, 3, l.Length);
            info[3 + l.Length] = (byte)context.Length;
            Buffer.BlockCopy(context, 0, info, 4 + l.Length, context.Length);
            return Expand(secret, info, length);
        }
    }

    // ---------------- AES-128/256, только шифрование блока ----------------
    // AES-128 — защита заголовка QUIC; AES-256 — CTR-маска шифрования VLESS.
    internal sealed class AesBlock
    {
        private static readonly byte[] Sbox = BuildSbox();
        private readonly byte[] _rk;
        private readonly int _rounds;

        public AesBlock(byte[] key)
        {
            if (key.Length != 16 && key.Length != 32) throw new ArgumentException("AES: ключ 16 или 32 байта");
            int kl = key.Length, nk = kl / 4;
            _rounds = nk + 6;
            _rk = new byte[16 * (_rounds + 1)];
            Buffer.BlockCopy(key, 0, _rk, 0, kl);
            byte rcon = 1;
            for (int i = kl; i < _rk.Length; i += 4)
            {
                byte t0 = _rk[i - 4], t1 = _rk[i - 3], t2 = _rk[i - 2], t3 = _rk[i - 1];
                int w = i / 4;
                if (w % nk == 0)
                {
                    byte tmp = t0;
                    t0 = (byte)(Sbox[t1] ^ rcon); t1 = Sbox[t2]; t2 = Sbox[t3]; t3 = Sbox[tmp];
                    rcon = Xtime(rcon);
                }
                else if (nk > 6 && w % nk == 4)
                {
                    t0 = Sbox[t0]; t1 = Sbox[t1]; t2 = Sbox[t2]; t3 = Sbox[t3];
                }
                _rk[i] = (byte)(_rk[i - kl] ^ t0);
                _rk[i + 1] = (byte)(_rk[i - kl + 1] ^ t1);
                _rk[i + 2] = (byte)(_rk[i - kl + 2] ^ t2);
                _rk[i + 3] = (byte)(_rk[i - kl + 3] ^ t3);
            }
        }

        public byte[] Encrypt(byte[] input, int off)
        {
            var s = new byte[16];
            for (int i = 0; i < 16; i++) s[i] = (byte)(input[off + i] ^ _rk[i]);
            var t = new byte[16];
            for (int round = 1; round <= _rounds; round++)
            {
                // SubBytes + ShiftRows (состояние по столбцам: s[c*4 + r])
                for (int c = 0; c < 4; c++)
                    for (int r = 0; r < 4; r++)
                        t[c * 4 + r] = Sbox[s[((c + r) % 4) * 4 + r]];
                if (round < _rounds)
                {
                    for (int c = 0; c < 4; c++)
                    {
                        byte a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
                        byte all = (byte)(a0 ^ a1 ^ a2 ^ a3);
                        s[c * 4] = (byte)(a0 ^ all ^ Xtime((byte)(a0 ^ a1)));
                        s[c * 4 + 1] = (byte)(a1 ^ all ^ Xtime((byte)(a1 ^ a2)));
                        s[c * 4 + 2] = (byte)(a2 ^ all ^ Xtime((byte)(a2 ^ a3)));
                        s[c * 4 + 3] = (byte)(a3 ^ all ^ Xtime((byte)(a3 ^ a0)));
                    }
                }
                else Buffer.BlockCopy(t, 0, s, 0, 16);
                int rk = round * 16;
                for (int i = 0; i < 16; i++) s[i] ^= _rk[rk + i];
            }
            return s;
        }

        private static byte Xtime(byte x) { return (byte)((x << 1) ^ ((x & 0x80) != 0 ? 0x1B : 0)); }

        // S-box вычисляется (обратный элемент в GF(2^8) + аффинное преобразование),
        // а не набирается вручную — так в таблицу не может закрасться опечатка.
        private static byte[] BuildSbox()
        {
            var sbox = new byte[256];
            byte p = 1, q = 1;
            do
            {
                p = (byte)(p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1B : 0));       // p *= 3
                q ^= (byte)(q << 1); q ^= (byte)(q << 2); q ^= (byte)(q << 4); // q /= 3
                if ((q & 0x80) != 0) q ^= 0x09;
                byte x = (byte)(q ^ Rotl8(q, 1) ^ Rotl8(q, 2) ^ Rotl8(q, 3) ^ Rotl8(q, 4));
                sbox[p] = (byte)(x ^ 0x63);
            } while (p != 1);
            sbox[0] = 0x63;
            return sbox;
        }

        private static byte Rotl8(byte x, int n) { return (byte)((x << n) | (x >> (8 - n))); }
    }

    // ---------------- BLAKE2b (RFC 7693) — для обфускации Salamander ----------------
    internal static class Blake2b
    {
        private static readonly ulong[] Iv =
        {
            0x6A09E667F3BCC908UL, 0xBB67AE8584CAA73BUL, 0x3C6EF372FE94F82BUL, 0xA54FF53A5F1D36F1UL,
            0x510E527FADE682D1UL, 0x9B05688C2B3E6C1FUL, 0x1F83D9ABFB41BD6BUL, 0x5BE0CD19137E2179UL
        };
        private static readonly byte[,] Sigma =
        {
            { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
            { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
            { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
            { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
            { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
            { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
            { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
            { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
            { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
            { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
        };

        public static byte[] Hash(byte[] data, int outLen)
        {
            var h = (ulong[])Iv.Clone();
            h[0] ^= 0x01010000UL ^ (ulong)outLen;
            int len = data.Length;
            ulong t = 0;
            var block = new byte[128];
            int pos = 0;
            // Все блоки, кроме последнего (последний может быть и полным).
            while (len - pos > 128)
            {
                Buffer.BlockCopy(data, pos, block, 0, 128);
                t += 128;
                Compress(h, block, t, false);
                pos += 128;
            }
            Array.Clear(block, 0, 128);
            Buffer.BlockCopy(data, pos, block, 0, len - pos);
            t += (ulong)(len - pos);
            Compress(h, block, t, true);

            var o = new byte[outLen];
            for (int i = 0; i < outLen; i++) o[i] = (byte)(h[i >> 3] >> (8 * (i & 7)));
            return o;
        }

        private static void Compress(ulong[] h, byte[] block, ulong t, bool last)
        {
            var m = new ulong[16];
            for (int i = 0; i < 16; i++) m[i] = BitConverterLe(block, i * 8);
            var v = new ulong[16];
            for (int i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = Iv[i]; }
            v[12] ^= t;            // старшая половина счётчика (t1) для наших размеров нулевая
            if (last) v[14] = ~v[14];
            for (int r = 0; r < 12; r++)
            {
                int s = r % 10;
                G(v, 0, 4, 8, 12, m[Sigma[s, 0]], m[Sigma[s, 1]]);
                G(v, 1, 5, 9, 13, m[Sigma[s, 2]], m[Sigma[s, 3]]);
                G(v, 2, 6, 10, 14, m[Sigma[s, 4]], m[Sigma[s, 5]]);
                G(v, 3, 7, 11, 15, m[Sigma[s, 6]], m[Sigma[s, 7]]);
                G(v, 0, 5, 10, 15, m[Sigma[s, 8]], m[Sigma[s, 9]]);
                G(v, 1, 6, 11, 12, m[Sigma[s, 10]], m[Sigma[s, 11]]);
                G(v, 2, 7, 8, 13, m[Sigma[s, 12]], m[Sigma[s, 13]]);
                G(v, 3, 4, 9, 14, m[Sigma[s, 14]], m[Sigma[s, 15]]);
            }
            for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
        }

        private static void G(ulong[] v, int a, int b, int c, int d, ulong x, ulong y)
        {
            v[a] = v[a] + v[b] + x; v[d] = Rotr(v[d] ^ v[a], 32);
            v[c] = v[c] + v[d];     v[b] = Rotr(v[b] ^ v[c], 24);
            v[a] = v[a] + v[b] + y; v[d] = Rotr(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];     v[b] = Rotr(v[b] ^ v[c], 63);
        }

        private static ulong Rotr(ulong x, int n) { return (x >> n) | (x << (64 - n)); }

        private static ulong BitConverterLe(byte[] b, int o)
        {
            ulong v = 0;
            for (int i = 7; i >= 0; i--) v = (v << 8) | b[o + i];
            return v;
        }
    }

    // ---------------- Ключи одного направления на одном уровне шифрования ----------------
    internal sealed class QuicKeys
    {
        public readonly byte[] Secret;
        private readonly IAeadCipher _aead;
        private readonly byte[] _iv;
        private readonly AesBlock _hp;

        public QuicKeys(byte[] secret) : this(secret, null) { }

        // hpFrom — для обновления ключей (key update): ключ защиты заголовка не меняется.
        private QuicKeys(byte[] secret, AesBlock hpFrom)
        {
            Secret = secret;
            _aead = ProtoBackend.AesGcm(Hkdf.ExpandLabel(secret, "quic key", null, 16));
            _iv = Hkdf.ExpandLabel(secret, "quic iv", null, 12);
            _hp = hpFrom ?? new AesBlock(Hkdf.ExpandLabel(secret, "quic hp", null, 16));
        }

        public QuicKeys NextGeneration()
        {
            return new QuicKeys(Hkdf.ExpandLabel(Secret, "quic ku", null, 32), _hp);
        }

        // Маска защиты заголовка по 16-байтовому образцу шифротекста.
        public byte[] HpMask(byte[] packet, int sampleOff) { return _hp.Encrypt(packet, sampleOff); }

        private byte[] Nonce(ulong pn)
        {
            var n = (byte[])_iv.Clone();
            for (int i = 0; i < 8; i++) n[11 - i] ^= (byte)(pn >> (8 * i));
            return n;
        }

        public byte[] Seal(ulong pn, byte[] header, byte[] payload) { return _aead.Seal(Nonce(pn), header, payload); }
        public byte[] Open(ulong pn, byte[] header, byte[] ct) { return _aead.Open(Nonce(pn), header, ct); }

        // Ключи Initial (RFC 9001 §5.2) из DCID первого пакета клиента.
        private static readonly byte[] InitialSaltV1 =
        {
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
            0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
        };

        public static void InitialSecrets(byte[] dcid, out byte[] client, out byte[] server)
        {
            byte[] initial = Hkdf.Extract(InitialSaltV1, dcid);
            client = Hkdf.ExpandLabel(initial, "client in", null, 32);
            server = Hkdf.ExpandLabel(initial, "server in", null, 32);
        }

        // Полный номер пакета из усечённого (RFC 9000 приложение A.3).
        public static ulong DecodePn(ulong largest, bool anyReceived, ulong truncated, int pnLen)
        {
            ulong expected = anyReceived ? largest + 1 : 0;
            ulong win = 1UL << (pnLen * 8);
            ulong hwin = win / 2;
            ulong mask = win - 1;
            ulong candidate = (expected & ~mask) | truncated;
            if (expected >= hwin && candidate <= expected - hwin && candidate < (1UL << 62) - win)
                return candidate + win;
            if (candidate > expected + hwin && candidate >= win)
                return candidate - win;
            return candidate;
        }
    }
}
