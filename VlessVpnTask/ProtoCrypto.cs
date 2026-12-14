using System;
using System.Text;

// Криптография протоколов Trojan и VMess. Здесь только чистый C# без WinRT: тот же файл
// собирается в тестовую программу на ПК и проверяется на эталонных векторах (см.
// tools/ProtoSelfTest). Всё, что в приложении делает WinRT (AES-GCM, AES-ECB, MD5,
// случайные байты), подключается через ProtoBackend — в задаче VPN его заполняет
// ProtoBackendWinRt, в тесте — System.Security.Cryptography.

namespace VlessVpnTask
{
    // AEAD-шифр с ключом, созданным один раз на соединение (WinRT CryptographicKey
    // дорог в создании, поэтому заново на каждый чанк его не создаём).
    internal interface IAeadCipher
    {
        byte[] Seal(byte[] nonce, byte[] aad, byte[] plain);        // шифротекст || тег 16 б
        byte[] Open(byte[] nonce, byte[] aad, byte[] cipherAndTag); // null — тег не сошёлся
    }

    internal static class ProtoBackend
    {
        public static Func<byte[], IAeadCipher> AesGcm;              // ключ 16/32 б → шифр
        public static Func<byte[], byte[], byte[]> AesEcbEncryptBlock; // ключ, блок 16 б → блок
        public static Func<byte[], byte[]> Md5;
        public static Action<byte[]> FillRandom;

        public static byte[] Random(int n)
        {
            var b = new byte[n];
            FillRandom(b);
            return b;
        }
    }

    // SHA-256 и SHA-224. SHA-224 нужен Trojan (hex от хеша пароля), а в WinRT его нет;
    // SHA-256 своё — чтобы KDF VMess (десятки хешей на заголовок) не ходил через WinRT.
    internal static class Sha2
    {
        private static readonly uint[] K =
        {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        };

        private static readonly uint[] Iv256 =
            { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
        private static readonly uint[] Iv224 =
            { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 };

        public static byte[] Sha256(byte[] data) { return Compute(data, Iv256, 32); }
        public static byte[] Sha224(byte[] data) { return Compute(data, Iv224, 28); }

        private static byte[] Compute(byte[] data, uint[] iv, int outLen)
        {
            if (data == null) data = new byte[0];
            var h = (uint[])iv.Clone();
            long bitLen = (long)data.Length * 8;
            int padded = ((data.Length + 9 + 63) / 64) * 64;
            var msg = new byte[padded];
            Buffer.BlockCopy(data, 0, msg, 0, data.Length);
            msg[data.Length] = 0x80;
            for (int i = 0; i < 8; i++) msg[padded - 1 - i] = (byte)(bitLen >> (8 * i));

            var w = new uint[64];
            for (int blk = 0; blk < padded; blk += 64)
            {
                for (int i = 0; i < 16; i++)
                    w[i] = ((uint)msg[blk + 4 * i] << 24) | ((uint)msg[blk + 4 * i + 1] << 16) |
                           ((uint)msg[blk + 4 * i + 2] << 8) | msg[blk + 4 * i + 3];
                for (int i = 16; i < 64; i++)
                {
                    uint s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                    uint s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                uint a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
                for (int i = 0; i < 64; i++)
                {
                    uint S1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
                    uint ch = (e & f) ^ (~e & g);
                    uint t1 = hh + S1 + ch + K[i] + w[i];
                    uint S0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
                    uint maj = (a & b) ^ (a & c) ^ (b & c);
                    uint t2 = S0 + maj;
                    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
                }
                h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
            }

            var full = new byte[32];
            for (int i = 0; i < 8; i++)
            {
                full[4 * i] = (byte)(h[i] >> 24); full[4 * i + 1] = (byte)(h[i] >> 16);
                full[4 * i + 2] = (byte)(h[i] >> 8); full[4 * i + 3] = (byte)h[i];
            }
            if (outLen == 32) return full;
            var o = new byte[outLen];
            Buffer.BlockCopy(full, 0, o, 0, outLen);
            return o;
        }

        private static uint Rotr(uint x, int n) { return (x >> n) | (x << (32 - n)); }
    }

    // Губка Keccak-f[1600]. SHAKE128 (rate 168, суффикс 0x1F) берёт VMess для масок длин
    // чанков; ML-KEM-768 (шифрование VLESS) — SHA3-256/512 (суффикс 0x06) и SHAKE128/256.
    internal class KeccakSponge
    {
        private static readonly ulong[] Rc =
        {
            0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
            0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
            0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
            0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
            0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
            0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
        };
        private static readonly int[] Rotc = { 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
        private static readonly int[] Piln = { 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };

        private readonly int _rate;
        private readonly byte _suffix;
        private readonly ulong[] _s = new ulong[25];
        private int _pos;           // позиция в текущем блоке (поглощение или выдача)
        private bool _squeezing;

        public KeccakSponge(int rate, byte suffix) { _rate = rate; _suffix = suffix; }

        public void Absorb(byte[] data) { Absorb(data, 0, data.Length); }

        public void Absorb(byte[] data, int off, int len)
        {
            if (_squeezing) throw new InvalidOperationException("Keccak: поглощение после выдачи");
            for (int i = 0; i < len; i++)
            {
                _s[_pos >> 3] ^= (ulong)data[off + i] << (8 * (_pos & 7));
                if (++_pos == _rate) { Permute(_s); _pos = 0; }
            }
        }

        public void Squeeze(byte[] dst, int off, int len)
        {
            if (!_squeezing)
            {
                _s[_pos >> 3] ^= (ulong)_suffix << (8 * (_pos & 7));
                _s[(_rate - 1) >> 3] ^= 0x80UL << (8 * ((_rate - 1) & 7));
                Permute(_s);
                _squeezing = true;
                _pos = 0;
            }
            for (int i = 0; i < len; i++)
            {
                if (_pos == _rate) { Permute(_s); _pos = 0; }
                dst[off + i] = (byte)(_s[_pos >> 3] >> (8 * (_pos & 7)));
                _pos++;
            }
        }

        public byte[] Squeeze(int len)
        {
            var b = new byte[len];
            Squeeze(b, 0, len);
            return b;
        }

        public static byte[] Sha3_256(params byte[][] parts) { return Run(136, 0x06, 32, parts); }
        public static byte[] Sha3_512(params byte[][] parts) { return Run(72, 0x06, 64, parts); }
        public static byte[] Shake256(int outLen, params byte[][] parts) { return Run(136, 0x1F, outLen, parts); }

        private static byte[] Run(int rate, byte suffix, int outLen, byte[][] parts)
        {
            var k = new KeccakSponge(rate, suffix);
            foreach (var p in parts) k.Absorb(p);
            return k.Squeeze(outLen);
        }

        // Keccak-f[1600]: theta, rho+pi, chi, iota. Без выделений памяти — на одно
        // рукопожатие ML-KEM перестановок сотни.
        internal static void Permute(ulong[] s)
        {
            for (int round = 0; round < 24; round++)
            {
                ulong c0 = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
                ulong c1 = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
                ulong c2 = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
                ulong c3 = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
                ulong c4 = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];
                ulong d0 = c4 ^ Rotl(c1, 1), d1 = c0 ^ Rotl(c2, 1), d2 = c1 ^ Rotl(c3, 1),
                      d3 = c2 ^ Rotl(c4, 1), d4 = c3 ^ Rotl(c0, 1);
                for (int j = 0; j < 25; j += 5)
                {
                    s[j] ^= d0; s[j + 1] ^= d1; s[j + 2] ^= d2; s[j + 3] ^= d3; s[j + 4] ^= d4;
                }
                ulong cur = s[1];
                for (int i = 0; i < 24; i++)
                {
                    int j = Piln[i];
                    ulong tmp = s[j];
                    s[j] = Rotl(cur, Rotc[i]);
                    cur = tmp;
                }
                for (int j = 0; j < 25; j += 5)
                {
                    ulong b0 = s[j], b1 = s[j + 1], b2 = s[j + 2], b3 = s[j + 3], b4 = s[j + 4];
                    s[j] = b0 ^ (~b1 & b2);
                    s[j + 1] = b1 ^ (~b2 & b3);
                    s[j + 2] = b2 ^ (~b3 & b4);
                    s[j + 3] = b3 ^ (~b4 & b0);
                    s[j + 4] = b4 ^ (~b0 & b1);
                }
                s[0] ^= Rc[round];
            }
        }

        private static ulong Rotl(ulong x, int n) { return (x << n) | (x >> (64 - n)); }
    }

    // SHAKE128 (rate 168 байт, суффикс 0x1F). VMess берёт из него маски длин чанков и
    // размер случайной добавки: поглощает IV тела и выдаёт по 2 байта.
    internal sealed class Shake128 : KeccakSponge
    {
        public Shake128() : base(168, 0x1F) { }
    }

    // ShakeSizeParser из xray: SHAKE128(IV тела), выдача по 2 байта big-endian.
    internal sealed class ShakeSizeParser
    {
        private readonly Shake128 _xof = new Shake128();
        private readonly byte[] _buf = new byte[256]; // чётный размер: 2 байта не рвутся на перезаправке
        private int _pos = 256;

        public ShakeSizeParser(byte[] seed) { _xof.Absorb(seed); }

        public int Next()
        {
            if (_pos >= _buf.Length) { _xof.Squeeze(_buf, 0, _buf.Length); _pos = 0; }
            int v = (_buf[_pos] << 8) | _buf[_pos + 1];
            _pos += 2;
            return v;
        }
    }

    internal static class ProtoHash
    {
        private static readonly uint[] CrcTable = BuildCrcTable();

        private static uint[] BuildCrcTable()
        {
            var t = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
                t[i] = c;
            }
            return t;
        }

        // CRC-32 IEEE (как в AuthID VMess).
        public static uint Crc32(byte[] data, int off, int len)
        {
            uint crc = 0xFFFFFFFF;
            for (int i = 0; i < len; i++) crc = CrcTable[(crc ^ data[off + i]) & 0xFF] ^ (crc >> 8);
            return crc ^ 0xFFFFFFFF;
        }

        // FNV-1a 32 (контрольная сумма заголовка запроса VMess).
        public static uint Fnv1a32(byte[] data, int off, int len)
        {
            uint h = 2166136261;
            for (int i = 0; i < len; i++) { h ^= data[off + i]; h *= 16777619; }
            return h;
        }

        public static string HexLower(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2"));
            return sb.ToString();
        }
    }

    // KDF VMess AEAD: рекурсивно вложенный HMAC-SHA256 (не HKDF). Самый внутренний хеш —
    // HMAC-SHA256 с ключом «VMess AEAD KDF»; каждая метка пути оборачивает предыдущий
    // уровень как «хеш» нового HMAC. Сам ключ подаётся последним как сообщение.
    // Перенесено из CS-Ray (Core/Protocol/Vmess/VmessKdf.cs), где проверено на xray.
    internal static class VmessKdf
    {
        private const int BlockSize = 64;

        public static readonly byte[] LabelAuthIdKey      = Ascii("AES Auth ID Encryption");
        public static readonly byte[] LabelHeaderKey      = Ascii("VMess Header AEAD Key");
        public static readonly byte[] LabelHeaderIv       = Ascii("VMess Header AEAD Nonce");
        public static readonly byte[] LabelHeaderLenKey   = Ascii("VMess Header AEAD Key_Length");
        public static readonly byte[] LabelHeaderLenIv    = Ascii("VMess Header AEAD Nonce_Length");
        public static readonly byte[] LabelRespLenKey     = Ascii("AEAD Resp Header Len Key");
        public static readonly byte[] LabelRespLenIv      = Ascii("AEAD Resp Header Len IV");
        public static readonly byte[] LabelRespKey        = Ascii("AEAD Resp Header Key");
        public static readonly byte[] LabelRespIv         = Ascii("AEAD Resp Header IV");

        private static readonly byte[] RootKey = Ascii("VMess AEAD KDF");

        private static byte[] Ascii(string s) { return Encoding.ASCII.GetBytes(s); }

        public static byte[] Kdf(byte[] key, params byte[][] path)
        {
            Func<byte[], byte[]> h = Sha2.Sha256;
            h = MakeHmac(RootKey, h);
            foreach (var label in path) h = MakeHmac(label, h);
            return h(key);
        }

        public static byte[] Kdf16(byte[] key, params byte[][] path) { return Take(Kdf(key, path), 16); }
        public static byte[] Kdf12(byte[] key, params byte[][] path) { return Take(Kdf(key, path), 12); }

        private static byte[] Take(byte[] src, int n)
        {
            var o = new byte[n];
            Buffer.BlockCopy(src, 0, o, 0, n);
            return o;
        }

        private static Func<byte[], byte[]> MakeHmac(byte[] key, Func<byte[], byte[]> inner)
        {
            return msg => HmacWith(inner, key, msg);
        }

        private static byte[] HmacWith(Func<byte[], byte[]> h, byte[] key, byte[] message)
        {
            if (key.Length > BlockSize) key = h(key);
            var k = new byte[BlockSize];
            Buffer.BlockCopy(key, 0, k, 0, key.Length);

            var inner = new byte[BlockSize + message.Length];
            var outerPrefix = new byte[BlockSize];
            for (int i = 0; i < BlockSize; i++)
            {
                inner[i] = (byte)(k[i] ^ 0x36);
                outerPrefix[i] = (byte)(k[i] ^ 0x5c);
            }
            Buffer.BlockCopy(message, 0, inner, BlockSize, message.Length);
            var innerHash = h(inner);

            var outer = new byte[BlockSize + innerHash.Length];
            Buffer.BlockCopy(outerPrefix, 0, outer, 0, BlockSize);
            Buffer.BlockCopy(innerHash, 0, outer, BlockSize, innerHash.Length);
            return h(outer);
        }
    }
}
