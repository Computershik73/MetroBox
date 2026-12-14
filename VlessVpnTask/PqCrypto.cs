using System;
using System.Collections.Generic;

namespace VlessVpnTask
{
    // Криптография шифрования VLESS (xray, mlkem768x25519plus): ML-KEM-768 (FIPS 203),
    // BLAKE3 и AES-256-CTR. Чистый C# 7.3 без WinRT: в UWP ничего из этого нет, а на ПК
    // те же файлы проверяются векторами NIST ACVP и BLAKE3 (tools/VlessEncSelfTest).

    // ============================ ML-KEM-768 ============================
    internal static class MlKem768
    {
        public const int EncapsulationKeySize = 1184;
        public const int DecapsulationKeySize = 2400;
        public const int CiphertextSize = 1088;
        public const int SharedKeySize = 32;

        internal const int N = 256, Q = 3329, K = 3;
        private const int Du = 10, Dv = 4;
        private const int PolyBytes = 384;               // ByteEncode12 одного многочлена

        // zetas[i] = 17^BitRev7(i), gammas[i] = 17^(2·BitRev7(i)+1) (mod q)
        private static readonly int[] Zetas = BuildZetas(false);
        private static readonly int[] Gammas = BuildZetas(true);

        private static int[] BuildZetas(bool gamma)
        {
            var z = new int[128];
            for (int i = 0; i < 128; i++)
            {
                int r = 0, x = i;
                for (int b = 0; b < 7; b++) { r = (r << 1) | (x & 1); x >>= 1; }
                z[i] = PowMod(17, gamma ? 2 * r + 1 : r);
            }
            return z;
        }

        private static int PowMod(int b, int e)
        {
            long r = 1, bb = b;
            while (e > 0) { if ((e & 1) != 0) r = r * bb % Q; bb = bb * bb % Q; e >>= 1; }
            return (int)r;
        }

        // ---------- NTT (алгоритмы 9–11) ----------

        internal static void Ntt(int[] f)
        {
            int i = 1;
            for (int len = 128; len >= 2; len >>= 1)
            {
                for (int start = 0; start < 256; start += 2 * len)
                {
                    long zeta = Zetas[i++];
                    for (int j = start; j < start + len; j++)
                    {
                        int t = (int)(zeta * f[j + len] % Q);
                        int a = f[j];
                        f[j + len] = a - t < 0 ? a - t + Q : a - t;
                        f[j] = a + t >= Q ? a + t - Q : a + t;
                    }
                }
            }
        }

        internal static void InvNtt(int[] f)
        {
            int i = 127;
            for (int len = 2; len <= 128; len <<= 1)
            {
                for (int start = 0; start < 256; start += 2 * len)
                {
                    long zeta = Zetas[i--];
                    for (int j = start; j < start + len; j++)
                    {
                        int t = f[j], u = f[j + len];
                        f[j] = t + u >= Q ? t + u - Q : t + u;
                        int d = u - t; if (d < 0) d += Q;
                        f[j + len] = (int)(zeta * d % Q);
                    }
                }
            }
            for (int j = 0; j < 256; j++) f[j] = (int)((long)f[j] * 3303 % Q);   // 3303 = 128^-1
        }

        // acc += f∘g (умножение в NTT-представлении)
        internal static void MulAcc(int[] acc, int[] f, int[] g)
        {
            for (int i = 0; i < 128; i++)
            {
                long a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
                long c0 = (a0 * b0 + (a1 * b1 % Q) * Gammas[i]) % Q;
                long c1 = (a0 * b1 + a1 * b0) % Q;
                acc[2 * i] = (int)((acc[2 * i] + c0) % Q);
                acc[2 * i + 1] = (int)((acc[2 * i + 1] + c1) % Q);
            }
        }

        // ---------- выборка (алгоритмы 7–8) ----------

        // Â[i,j] = SampleNTT(ρ‖j‖i)
        internal static int[][] ExpandMatrix(byte[] rho)
        {
            var a = new int[K * K][];
            var seed = new byte[34];
            Buffer.BlockCopy(rho, 0, seed, 0, 32);
            var c = new byte[168];
            for (int i = 0; i < K; i++)
                for (int j = 0; j < K; j++)
                {
                    seed[32] = (byte)j; seed[33] = (byte)i;
                    var xof = new Shake128();
                    xof.Absorb(seed);
                    var p = new int[256];
                    int n = 0, pos = 168;
                    while (n < 256)
                    {
                        if (pos + 3 > 168) { xof.Squeeze(c, 0, 168); pos = 0; }
                        int d1 = c[pos] | ((c[pos + 1] & 0x0F) << 8);
                        int d2 = (c[pos + 1] >> 4) | (c[pos + 2] << 4);
                        pos += 3;
                        if (d1 < Q) p[n++] = d1;
                        if (d2 < Q && n < 256) p[n++] = d2;
                    }
                    a[i * K + j] = p;
                }
            return a;
        }

        // SamplePolyCBD_2(PRF_2(s, b)): по 4 бита на коэффициент
        internal static int[] Cbd2(byte[] seed, byte nonce)
        {
            byte[] buf = KeccakSponge.Shake256(128, seed, new[] { nonce });
            var f = new int[256];
            for (int i = 0; i < 256; i++)
            {
                int nib = (buf[i >> 1] >> ((i & 1) * 4)) & 0x0F;
                int x = (nib & 1) + ((nib >> 1) & 1);
                int y = ((nib >> 2) & 1) + ((nib >> 3) & 1);
                int v = x - y;
                f[i] = v < 0 ? v + Q : v;
            }
            return f;
        }

        // ---------- кодирование (алгоритмы 5–6) и сжатие ----------

        internal static void Encode(int[] f, int d, byte[] dst, int off)
        {
            ulong acc = 0; int bits = 0, o = off;
            for (int i = 0; i < 256; i++)
            {
                acc |= (ulong)f[i] << bits;
                bits += d;
                while (bits >= 8) { dst[o++] = (byte)acc; acc >>= 8; bits -= 8; }
            }
        }

        // Без приведения по модулю: для d=12 вызывающий решает сам (проверка ключа / mod q).
        internal static int[] Decode(byte[] src, int off, int d)
        {
            var f = new int[256];
            ulong acc = 0; int bits = 0, o = off;
            int mask = (1 << d) - 1;
            for (int i = 0; i < 256; i++)
            {
                while (bits < d) { acc |= (ulong)src[o++] << bits; bits += 8; }
                f[i] = (int)(acc & (ulong)mask);
                acc >>= d; bits -= d;
            }
            return f;
        }

        internal static int[] Decode12ModQ(byte[] src, int off)
        {
            int[] f = Decode(src, off, 12);
            for (int i = 0; i < 256; i++) if (f[i] >= Q) f[i] -= Q;
            return f;
        }

        // ⌈(2^d/q)·x⌋ mod 2^d. Ничьих нет: q нечётно.
        internal static int Compress(int x, int d)
        {
            return (int)((((long)x << (d + 1)) + Q) / (2 * Q)) & ((1 << d) - 1);
        }

        // ⌈(q/2^d)·y⌋, половина округляется вверх
        internal static int Decompress(int y, int d)
        {
            return (y * Q + (1 << (d - 1))) >> d;
        }

        // ---------- K-PKE (алгоритмы 13–15) ----------

        internal sealed class PkePublic
        {
            public int[][] THat;      // t̂, K многочленов
            public int[][] A;         // Â, K×K
            public byte[] Ek;
        }

        internal static PkePublic ParseEk(byte[] ek)
        {
            var t = new int[K][];
            for (int i = 0; i < K; i++) t[i] = Decode12ModQ(ek, i * PolyBytes);
            var rho = new byte[32];
            Buffer.BlockCopy(ek, K * PolyBytes, rho, 0, 32);
            return new PkePublic { THat = t, A = ExpandMatrix(rho), Ek = ek };
        }

        internal static byte[] PkeEncrypt(PkePublic pk, byte[] m, byte[] r)
        {
            byte nonce = 0;
            var y = new int[K][];
            for (int i = 0; i < K; i++) { y[i] = Cbd2(r, nonce++); Ntt(y[i]); }
            var e1 = new int[K][];
            for (int i = 0; i < K; i++) e1[i] = Cbd2(r, nonce++);
            int[] e2 = Cbd2(r, nonce);

            var c = new byte[CiphertextSize];
            for (int i = 0; i < K; i++)
            {
                var u = new int[256];
                for (int j = 0; j < K; j++) MulAcc(u, pk.A[j * K + i], y[j]);   // Âᵀ∘ŷ
                InvNtt(u);
                for (int n = 0; n < 256; n++)
                {
                    int s = u[n] + e1[i][n]; if (s >= Q) s -= Q;
                    u[n] = Compress(s, Du);
                }
                Encode(u, Du, c, i * 32 * Du);
            }

            var v = new int[256];
            for (int j = 0; j < K; j++) MulAcc(v, pk.THat[j], y[j]);
            InvNtt(v);
            for (int n = 0; n < 256; n++)
            {
                int mu = ((m[n >> 3] >> (n & 7)) & 1) != 0 ? (Q + 1) / 2 : 0;   // Decompress_1
                int s = (v[n] + e2[n] + mu) % Q;
                v[n] = Compress(s, Dv);
            }
            Encode(v, Dv, c, K * 32 * Du);
            return c;
        }

        internal static byte[] PkeDecrypt(int[][] sHat, byte[] c)
        {
            var w = new int[256];
            for (int i = 0; i < K; i++)
            {
                int[] u = Decode(c, i * 32 * Du, Du);
                for (int n = 0; n < 256; n++) u[n] = Decompress(u[n], Du);
                Ntt(u);
                MulAcc(w, sHat[i], u);
            }
            InvNtt(w);
            int[] v = Decode(c, K * 32 * Du, Dv);
            var m = new byte[32];
            for (int n = 0; n < 256; n++)
            {
                int d = Decompress(v[n], Dv) - w[n]; if (d < 0) d += Q;
                if (Compress(d, 1) != 0) m[n >> 3] |= (byte)(1 << (n & 7));
            }
            return m;
        }

        // ---------- ML-KEM (алгоритмы 16–18 и проверки 7.2) ----------

        // Проверка модуля (FIPS 203, 7.2): все коэффициенты t̂ < q. Её же делает
        // mlkem.NewEncapsulationKey768 в Go — без неё xray ключ не примет.
        public static bool CheckEncapsulationKey(byte[] ek)
        {
            if (ek == null || ek.Length != EncapsulationKeySize) return false;
            for (int i = 0; i < K; i++)
            {
                int[] f = Decode(ek, i * PolyBytes, 12);
                for (int n = 0; n < 256; n++) if (f[n] >= Q) return false;
            }
            return true;
        }

        // Проверка хеша (FIPS 203, 7.3): H(ek внутри dk) совпадает с сохранённым. Клиенту
        // не нужна (его dk живёт одно рукопожатие), но векторы ACVP её проверяют.
        public static bool CheckDecapsulationKey(byte[] dk)
        {
            if (dk == null || dk.Length != DecapsulationKeySize) return false;
            byte[] h = KeccakSponge.Sha3_256(Slice(dk, K * PolyBytes, EncapsulationKeySize));
            int diff = 0;
            for (int i = 0; i < 32; i++) diff |= h[i] ^ dk[K * PolyBytes + EncapsulationKeySize + i];
            return diff == 0;
        }

        public static void Encapsulate(byte[] ek, out byte[] sharedKey, out byte[] ciphertext)
        {
            EncapsulateDerand(ek, ProtoBackend.Random(32), out sharedKey, out ciphertext);
        }

        // Детерминированный вариант — для векторов ACVP (m задаётся снаружи).
        public static void EncapsulateDerand(byte[] ek, byte[] m, out byte[] sharedKey, out byte[] ciphertext)
        {
            if (!CheckEncapsulationKey(ek)) throw new ArgumentException("ML-KEM-768: неверный ключ инкапсуляции");
            byte[] g = KeccakSponge.Sha3_512(m, KeccakSponge.Sha3_256(ek));
            sharedKey = Slice(g, 0, 32);
            ciphertext = PkeEncrypt(ParseEk(ek), m, Slice(g, 32, 32));
        }

        internal static byte[] Slice(byte[] b, int off, int len)
        {
            var r = new byte[len];
            Buffer.BlockCopy(b, off, r, 0, len);
            return r;
        }
    }

    // Ключ декапсуляции ML-KEM-768. Держит распакованные ŝ, t̂ и Â: декапсуляция
    // перешифровывает m', и повторная генерация матрицы была бы лишней работой.
    internal sealed class MlKem768DecapsulationKey
    {
        private const int K = MlKem768.K;
        private readonly int[][] _sHat;
        private readonly MlKem768.PkePublic _pk;
        private readonly byte[] _h;     // H(ek)
        private readonly byte[] _z;

        public byte[] EncapsulationKey { get { return _pk.Ek; } }

        private MlKem768DecapsulationKey(int[][] sHat, MlKem768.PkePublic pk, byte[] h, byte[] z)
        {
            _sHat = sHat; _pk = pk; _h = h; _z = z;
        }

        public static MlKem768DecapsulationKey Generate()
        {
            return FromSeed(ProtoBackend.Random(32), ProtoBackend.Random(32));
        }

        // ML-KEM.KeyGen_internal(d, z) = K-PKE.KeyGen(d) + H(ek) + z
        public static MlKem768DecapsulationKey FromSeed(byte[] d, byte[] z)
        {
            byte[] g = KeccakSponge.Sha3_512(d, new byte[] { K });
            byte[] rho = MlKem768.Slice(g, 0, 32), sigma = MlKem768.Slice(g, 32, 32);
            int[][] a = MlKem768.ExpandMatrix(rho);
            byte nonce = 0;
            var s = new int[K][];
            for (int i = 0; i < K; i++) { s[i] = MlKem768.Cbd2(sigma, nonce++); MlKem768.Ntt(s[i]); }
            var e = new int[K][];
            for (int i = 0; i < K; i++) { e[i] = MlKem768.Cbd2(sigma, nonce++); MlKem768.Ntt(e[i]); }

            var ek = new byte[MlKem768.EncapsulationKeySize];
            var t = new int[K][];
            for (int i = 0; i < K; i++)
            {
                var acc = new int[256];
                for (int j = 0; j < K; j++) MlKem768.MulAcc(acc, a[i * K + j], s[j]);   // Â∘ŝ
                for (int n = 0; n < 256; n++) { int v = acc[n] + e[i][n]; acc[n] = v >= MlKem768.Q ? v - MlKem768.Q : v; }
                t[i] = acc;
                MlKem768.Encode(acc, 12, ek, i * 384);
            }
            Buffer.BlockCopy(rho, 0, ek, K * 384, 32);
            var pk = new MlKem768.PkePublic { THat = t, A = a, Ek = ek };
            return new MlKem768DecapsulationKey(s, pk, KeccakSponge.Sha3_256(ek), (byte[])z.Clone());
        }

        // Стандартная 2400-байтная форма dk = ŝ‖ek‖H(ek)‖z (для векторов ACVP).
        public static MlKem768DecapsulationKey FromBytes(byte[] dk)
        {
            if (dk == null || dk.Length != MlKem768.DecapsulationKeySize) throw new ArgumentException("ML-KEM-768: dk 2400 байт");
            var s = new int[K][];
            for (int i = 0; i < K; i++) s[i] = MlKem768.Decode12ModQ(dk, i * 384);
            byte[] ek = MlKem768.Slice(dk, K * 384, MlKem768.EncapsulationKeySize);
            if (!MlKem768.CheckEncapsulationKey(ek)) throw new ArgumentException("ML-KEM-768: неверный ek внутри dk");
            byte[] h = MlKem768.Slice(dk, K * 384 + 1184, 32);
            byte[] z = MlKem768.Slice(dk, K * 384 + 1216, 32);
            return new MlKem768DecapsulationKey(s, MlKem768.ParseEk(ek), h, z);
        }

        public byte[] ToBytes()
        {
            var dk = new byte[MlKem768.DecapsulationKeySize];
            for (int i = 0; i < K; i++) MlKem768.Encode(_sHat[i], 12, dk, i * 384);
            Buffer.BlockCopy(_pk.Ek, 0, dk, K * 384, 1184);
            Buffer.BlockCopy(_h, 0, dk, K * 384 + 1184, 32);
            Buffer.BlockCopy(_z, 0, dk, K * 384 + 1216, 32);
            return dk;
        }

        // ML-KEM.Decaps_internal: при неверном шифртексте — неявный отказ K̄ = J(z‖c).
        public byte[] Decapsulate(byte[] c)
        {
            if (c == null || c.Length != MlKem768.CiphertextSize) throw new ArgumentException("ML-KEM-768: шифртекст 1088 байт");
            byte[] m = MlKem768.PkeDecrypt(_sHat, c);
            byte[] g = KeccakSponge.Sha3_512(m, _h);
            byte[] kBar = KeccakSponge.Shake256(32, _z, c);
            byte[] c2 = MlKem768.PkeEncrypt(_pk, m, MlKem768.Slice(g, 32, 32));
            int diff = 0;
            for (int i = 0; i < c.Length; i++) diff |= c[i] ^ c2[i];
            return diff == 0 ? MlKem768.Slice(g, 0, 32) : kBar;
        }
    }

    // ============================ BLAKE3 ============================
    // Эталонная схема (reference_impl): куски по 1024 байта, блоки по 64, дерево из
    // родительских узлов, XOF-выдача корня. xray берёт из него Sum256 (хеш ключа сервера)
    // и DeriveKey (ключи AEAD и CTR из контекста любой длины).
    internal static class Blake3
    {
        private static readonly uint[] Iv =
        {
            0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
            0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
        };
        private static readonly int[] Perm = { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 };

        private const uint ChunkStart = 1, ChunkEnd = 2, Parent = 4, Root = 8,
                           KeyedHashFlag = 16, DeriveKeyContext = 32, DeriveKeyMaterial = 64;
        private const int ChunkLen = 1024;

        public static byte[] Hash(byte[] input, int outLen = 32) { return Run(Iv, 0, input, outLen); }

        public static byte[] KeyedHash(byte[] key32, byte[] input, int outLen = 32)
        {
            return Run(Words(key32, 0, 8), KeyedHashFlag, input, outLen);
        }

        // blake3.DeriveKey(out, ctx, material): контекст — произвольные байты (в Go — строка).
        public static byte[] DeriveKey(byte[] context, byte[] material, int outLen = 32)
        {
            byte[] ck = Run(Iv, DeriveKeyContext, context, 32);
            return Run(Words(ck, 0, 8), DeriveKeyMaterial, material, outLen);
        }

        private sealed class Output
        {
            public uint[] Cv; public uint[] Block; public ulong Counter; public uint BlockLen; public uint Flags;
        }

        private static byte[] Run(uint[] key, uint flags, byte[] input, int outLen)
        {
            int len = input.Length;
            int chunks = Math.Max(1, (len + ChunkLen - 1) / ChunkLen);
            var stack = new List<uint[]>();
            Output last = null;
            for (int c = 0; c < chunks; c++)
            {
                int off = c * ChunkLen;
                Output o = ChunkOutput(key, flags, input, off, Math.Min(ChunkLen, len - off), (ulong)c);
                if (c == chunks - 1) { last = o; break; }
                uint[] cv = ChainingValue(o);
                ulong total = (ulong)c + 1;
                while ((total & 1) == 0)
                {
                    uint[] left = stack[stack.Count - 1];
                    stack.RemoveAt(stack.Count - 1);
                    cv = ChainingValue(ParentOutput(left, cv, key, flags));
                    total >>= 1;
                }
                stack.Add(cv);
            }
            for (int i = stack.Count - 1; i >= 0; i--)
                last = ParentOutput(stack[i], ChainingValue(last), key, flags);

            var result = new byte[outLen];
            int pos = 0;
            for (ulong oc = 0; pos < outLen; oc++)
            {
                uint[] w = Compress(last.Cv, last.Block, oc, last.BlockLen, last.Flags | Root);
                for (int i = 0; i < 16 && pos < outLen; i++)
                    for (int b = 0; b < 4 && pos < outLen; b++)
                        result[pos++] = (byte)(w[i] >> (8 * b));
            }
            return result;
        }

        private static Output ChunkOutput(uint[] key, uint flags, byte[] input, int off, int len, ulong counter)
        {
            uint[] cv = (uint[])key.Clone();
            int blocks = Math.Max(1, (len + 63) / 64);
            for (int b = 0; b < blocks - 1; b++)
            {
                uint f = flags | (b == 0 ? ChunkStart : 0);
                uint[] w = Compress(cv, Words(input, off + b * 64, 16), counter, 64, f);
                Array.Copy(w, cv, 8);
            }
            int lastOff = off + (blocks - 1) * 64;
            int lastLen = len - (blocks - 1) * 64;
            var block = new byte[64];
            if (lastLen > 0) Buffer.BlockCopy(input, lastOff, block, 0, lastLen);
            return new Output
            {
                Cv = cv, Block = Words(block, 0, 16), Counter = counter, BlockLen = (uint)lastLen,
                Flags = flags | ChunkEnd | (blocks == 1 ? ChunkStart : 0)
            };
        }

        private static Output ParentOutput(uint[] left, uint[] right, uint[] key, uint flags)
        {
            var block = new uint[16];
            Array.Copy(left, 0, block, 0, 8);
            Array.Copy(right, 0, block, 8, 8);
            return new Output { Cv = key, Block = block, Counter = 0, BlockLen = 64, Flags = flags | Parent };
        }

        private static uint[] ChainingValue(Output o)
        {
            uint[] w = Compress(o.Cv, o.Block, o.Counter, o.BlockLen, o.Flags);
            var cv = new uint[8];
            Array.Copy(w, cv, 8);
            return cv;
        }

        private static uint[] Compress(uint[] cv, uint[] block, ulong counter, uint blockLen, uint flags)
        {
            var s = new uint[16];
            Array.Copy(cv, 0, s, 0, 8);
            s[8] = Iv[0]; s[9] = Iv[1]; s[10] = Iv[2]; s[11] = Iv[3];
            s[12] = (uint)counter; s[13] = (uint)(counter >> 32); s[14] = blockLen; s[15] = flags;
            var m = (uint[])block.Clone();
            var t = new uint[16];
            for (int r = 0; r < 7; r++)
            {
                G(s, 0, 4, 8, 12, m[0], m[1]);
                G(s, 1, 5, 9, 13, m[2], m[3]);
                G(s, 2, 6, 10, 14, m[4], m[5]);
                G(s, 3, 7, 11, 15, m[6], m[7]);
                G(s, 0, 5, 10, 15, m[8], m[9]);
                G(s, 1, 6, 11, 12, m[10], m[11]);
                G(s, 2, 7, 8, 13, m[12], m[13]);
                G(s, 3, 4, 9, 14, m[14], m[15]);
                if (r < 6)
                {
                    for (int i = 0; i < 16; i++) t[i] = m[Perm[i]];
                    var x = m; m = t; t = x;
                }
            }
            for (int i = 0; i < 8; i++) { s[i] ^= s[i + 8]; s[i + 8] ^= cv[i]; }
            return s;
        }

        private static void G(uint[] s, int a, int b, int c, int d, uint mx, uint my)
        {
            s[a] = s[a] + s[b] + mx; s[d] = Rotr(s[d] ^ s[a], 16);
            s[c] = s[c] + s[d];      s[b] = Rotr(s[b] ^ s[c], 12);
            s[a] = s[a] + s[b] + my; s[d] = Rotr(s[d] ^ s[a], 8);
            s[c] = s[c] + s[d];      s[b] = Rotr(s[b] ^ s[c], 7);
        }

        private static uint Rotr(uint x, int n) { return (x >> n) | (x << (32 - n)); }

        private static uint[] Words(byte[] b, int off, int count)
        {
            var w = new uint[count];
            for (int i = 0; i < count; i++)
            {
                int o = off + 4 * i;
                w[i] = (uint)(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24));
            }
            return w;
        }
    }

    // ============================ AES-CTR ============================
    // Как cipher.NewCTR в Go: счётчик — весь 16-байтный блок, big-endian, гамма
    // непрерывна между вызовами (остаток блока не теряется).
    internal sealed class AesCtrStream
    {
        private readonly AesBlock _aes;
        private readonly byte[] _ctr = new byte[16];
        private byte[] _ks;
        private int _ksPos = 16;

        public AesCtrStream(byte[] key, byte[] iv)
        {
            _aes = new AesBlock(key);
            Buffer.BlockCopy(iv, 0, _ctr, 0, 16);
        }

        public void Xor(byte[] buf, int off, int len)
        {
            for (int i = 0; i < len; i++)
            {
                if (_ksPos == 16)
                {
                    _ks = _aes.Encrypt(_ctr, 0);
                    for (int j = 15; j >= 0; j--) if (++_ctr[j] != 0) break;
                    _ksPos = 0;
                }
                buf[off + i] ^= _ks[_ksPos++];
            }
        }
    }
}
