using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using VlessVpnTask;

// Самотест шифрования VLESS (xray mlkem768x25519plus).
//  1. Примитивы на официальных векторах: SHA3/SHAKE (и сверка с .NET), ML-KEM-768 (NIST ACVP),
//     BLAKE3 (векторы авторов: hash, keyed_hash, derive_key), AES-256 (FIPS-197).
//  2. Протокол: наш клиент против порта серверной части xray (proxy/vless/encryption/server.go).
//  3. live <файл-со-ссылкой> — настоящий сервер: WS+TLS, запрос через туннель.

namespace VlessEncSelfTest
{
    internal static partial class Program
    {
        private static int _pass, _fail;

        private static async Task<int> Main(string[] args)
        {
            InstallBackend();
            if (args.Length >= 1 && args[0] == "hybrid")
            {
                foreach (var h in args.Length >= 2 ? args.Skip(1) : new[] { "cloudflare.com", "www.google.com" })
                {
                    try { await HybridTlsTest(h); }
                    catch (Exception ex) { Check($"гибрид на {h}: {ex.GetType().Name}: {ex.Message}", false); }
                }
            }
            else if (args.Length >= 2 && args[0] == "live")
            {
                await LiveTest(args[1], args.Length >= 3 ? int.Parse(args[2]) : 3);
            }
            else
            {
                Console.WriteLine("== Примитивы ==");
                TestKeccak();
                TestAes256();
                TestBlake3();
                TestMlKem();
                TestMlKemRoundTrip();
                Console.WriteLine("== Протокол против порта сервера xray ==");
                await TestProtocol();
            }
            Console.WriteLine();
            Console.WriteLine("ИТОГ: прошло " + _pass + ", упало " + _fail + ".");
            return _fail == 0 ? 0 : 1;
        }

        // ---------- мост к .NET вместо WinRT ----------

        private sealed class NetAesGcm : IAeadCipher
        {
            private readonly AesGcm _g;
            public NetAesGcm(byte[] key) { _g = new AesGcm(key, 16); }
            public byte[] Seal(byte[] nonce, byte[] aad, byte[] plain)
            {
                var o = new byte[plain.Length + 16];
                _g.Encrypt(nonce, plain, o.AsSpan(0, plain.Length), o.AsSpan(plain.Length, 16), aad);
                return o;
            }
            public byte[] Open(byte[] nonce, byte[] aad, byte[] ct)
            {
                if (ct.Length < 16) return null;
                var pt = new byte[ct.Length - 16];
                try { _g.Decrypt(nonce, ct.AsSpan(0, pt.Length), ct.AsSpan(pt.Length, 16), pt, aad); return pt; }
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

        // ---------- Keccak ----------

        private static void TestKeccak()
        {
            Check("SHA3-256('')", Hex(KeccakSponge.Sha3_256(new byte[0])) == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
            Check("SHA3-256('abc')", Hex(KeccakSponge.Sha3_256(A("abc"))) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
            Check("SHA3-512('abc')", Hex(KeccakSponge.Sha3_512(A("abc"))) == "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
            Check("SHAKE256('', 32)", Hex(KeccakSponge.Shake256(32, new byte[0])) == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
            var x = new VlessVpnTask.Shake128(); x.Absorb(new byte[0]);
            Check("SHAKE128('', 32)", Hex(x.Squeeze(32)) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");

            if (SHA3_256.IsSupported && Shake256.IsSupported)
            {
                var rnd = new Random(7); bool ok = true;
                foreach (int len in new[] { 0, 1, 71, 72, 73, 135, 136, 137, 168, 1184, 1216, 5000 })
                {
                    var d = new byte[len]; rnd.NextBytes(d);
                    ok &= Hex(KeccakSponge.Sha3_256(d)) == Hex(SHA3_256.HashData(d));
                    ok &= Hex(KeccakSponge.Sha3_512(d)) == Hex(SHA3_512.HashData(d));
                    ok &= Hex(KeccakSponge.Shake256(300, d)) == Hex(Shake256.HashData(d, 300));
                    var s = new VlessVpnTask.Shake128(); s.Absorb(d);
                    ok &= Hex(s.Squeeze(400)) == Hex(System.Security.Cryptography.Shake128.HashData(d, 400));
                }
                Check("SHA3-256/512, SHAKE128/256 = .NET (12 длин на стыках блоков)", ok);
            }
            else Console.WriteLine("  (.NET SHA3 на этой ОС нет — сверка пропущена)");
        }

        // ---------- AES-256 ----------

        private static void TestAes256()
        {
            var aes = new AesBlock(H("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
            Check("AES-256 FIPS-197 C.3", Hex(aes.Encrypt(H("00112233445566778899aabbccddeeff"), 0)) == "8ea2b7ca516745bfeafc49904b496089");
            var a128 = new AesBlock(H("000102030405060708090a0b0c0d0e0f"));
            Check("AES-128 FIPS-197 C.1 (после обобщения)", Hex(a128.Encrypt(H("00112233445566778899aabbccddeeff"), 0)) == "69c4e0d86a7b0430d8cdb78070b4c55a");
            var rnd = new Random(9); bool ok = true;
            for (int i = 0; i < 200 && ok; i++)
            {
                var k = new byte[32]; var b = new byte[16]; rnd.NextBytes(k); rnd.NextBytes(b);
                using (var a = Aes.Create()) { a.Key = k; ok = Hex(new AesBlock(k).Encrypt(b, 0)) == Hex(a.EncryptEcb(b, PaddingMode.None)); }
            }
            Check("AES-256 = .NET (200 случайных)", ok);

            // CTR: счётчик со сквозным переносом через весь блок, гамма непрерывна между вызовами.
            var key = new byte[32]; rnd.NextBytes(key);
            var iv = H("00000000000000000000fffffffffffe");
            var data = new byte[100]; rnd.NextBytes(data);
            var mine = (byte[])data.Clone();
            var ctr = new AesCtrStream(key, iv);
            ctr.Xor(mine, 0, 7); ctr.Xor(mine, 7, 50); ctr.Xor(mine, 57, 43);
            var refOut = new byte[100];
            using (var a = Aes.Create())
            {
                a.Key = key; var c = (byte[])iv.Clone();
                for (int off = 0; off < 100; off += 16)
                {
                    var ks = a.EncryptEcb(c, PaddingMode.None);
                    for (int i = 0; i < 16 && off + i < 100; i++) refOut[off + i] = (byte)(data[off + i] ^ ks[i]);
                    for (int j = 15; j >= 0; j--) if (++c[j] != 0) break;
                }
            }
            Check("AES-256-CTR: перенос счётчика и куски 7/50/43", Hex(mine) == Hex(refOut));
        }

        // ---------- BLAKE3 ----------

        private static void TestBlake3()
        {
            var j = JsonDocument.Parse(File.ReadAllText(VectorPath("blake3.json"))).RootElement;
            byte[] key = A(j.GetProperty("key").GetString());
            byte[] ctx = A(j.GetProperty("context_string").GetString());
            int n = 0, bad = 0;
            foreach (var c in j.GetProperty("cases").EnumerateArray())
            {
                int len = c.GetProperty("input_len").GetInt32();
                var input = new byte[len];
                for (int i = 0; i < len; i++) input[i] = (byte)(i % 251);
                string h = c.GetProperty("hash").GetString(), kh = c.GetProperty("keyed_hash").GetString(), dk = c.GetProperty("derive_key").GetString();
                int outLen = h.Length / 2;
                bool ok = Hex(Blake3.Hash(input, outLen)) == h
                          && Hex(Blake3.KeyedHash(key, input, outLen)) == kh
                          && Hex(Blake3.DeriveKey(ctx, input, outLen)) == dk;
                n++; if (!ok) { bad++; Console.WriteLine("    BLAKE3 не сошёлся на длине " + len); }
            }
            Check($"BLAKE3: hash/keyed/derive_key, {n} длин до 100 КБ, вывод 131 б", bad == 0 && n > 30);
        }

        // ---------- ML-KEM-768 ----------

        private static void TestMlKem()
        {
            var j = JsonDocument.Parse(File.ReadAllText(VectorPath("mlkem768.json"))).RootElement;
            int ok = 0, all = 0;
            foreach (var t in j.GetProperty("keyGen").EnumerateArray())
            {
                all++;
                var k = MlKem768DecapsulationKey.FromSeed(H(S(t, "d")), H(S(t, "z")));
                if (Hex(k.EncapsulationKey) == S(t, "ek") && Hex(k.ToBytes()) == S(t, "dk")) ok++;
                else Console.WriteLine("    keyGen tcId " + t.GetProperty("tcId"));
            }
            Check($"ML-KEM-768 keyGen ACVP ({ok}/{all})", ok == all && all > 0);

            ok = 0; all = 0;
            foreach (var t in j.GetProperty("encapsulation").EnumerateArray())
            {
                all++;
                MlKem768.EncapsulateDerand(H(S(t, "ek")), H(S(t, "m")), out var key, out var ct);
                if (Hex(key) == S(t, "k") && Hex(ct) == S(t, "c")) ok++;
                else Console.WriteLine("    encaps tcId " + t.GetProperty("tcId"));
            }
            Check($"ML-KEM-768 encapsulation ACVP ({ok}/{all})", ok == all && all > 0);

            ok = 0; all = 0; int rejected = 0;
            foreach (var t in j.GetProperty("decapsulation").EnumerateArray())
            {
                all++;
                var dk = MlKem768DecapsulationKey.FromBytes(H(S(t, "dk")));
                if (Hex(dk.Decapsulate(H(S(t, "c")))) == S(t, "k")) ok++;
                else Console.WriteLine("    decaps tcId " + t.GetProperty("tcId") + " " + S(t, "reason"));
                if (S(t, "reason") != "valid decapsulation") rejected++;
            }
            Check($"ML-KEM-768 decapsulation ACVP, в т.ч. неявный отказ на {rejected} испорченных ({ok}/{all})", ok == all && all > 0 && rejected > 0);

            ok = 0; all = 0;
            foreach (var t in j.GetProperty("encapsulationKeyCheck").EnumerateArray())
            {
                all++;
                if (MlKem768.CheckEncapsulationKey(H(S(t, "ek"))) == t.GetProperty("testPassed").GetBoolean()) ok++;
            }
            Check($"ML-KEM-768 проверка модуля ek ({ok}/{all})", ok == all && all > 0);

            ok = 0; all = 0;
            foreach (var t in j.GetProperty("decapsulationKeyCheck").EnumerateArray())
            {
                all++;
                if (MlKem768.CheckDecapsulationKey(H(S(t, "dk"))) == t.GetProperty("testPassed").GetBoolean()) ok++;
            }
            Check($"ML-KEM-768 проверка хеша dk ({ok}/{all})", ok == all && all > 0);
        }

        private static void TestMlKemRoundTrip()
        {
            bool ok = true;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            const int rounds = 50;
            for (int i = 0; i < rounds && ok; i++)
            {
                var dk = MlKem768DecapsulationKey.Generate();
                MlKem768.Encapsulate(dk.EncapsulationKey, out var k1, out var c);
                ok = Hex(dk.Decapsulate(c)) == Hex(k1);
            }
            double ms = sw.Elapsed.TotalMilliseconds / rounds;
            Check($"ML-KEM-768 генерация+инкапсуляция+декапсуляция x{rounds} (≈{ms:F2} мс на круг на ПК)", ok);
        }

        // ---------- помощники ----------

        private static string VectorPath(string name)
        {
            string p = Path.Combine(AppContext.BaseDirectory, "vectors", name);
            if (!File.Exists(p)) throw new FileNotFoundException("нет векторов: " + p);
            return p;
        }

        private static string S(JsonElement t, string name) { return t.GetProperty(name).GetString().ToLowerInvariant(); }

        internal static void Check(string name, bool ok)
        {
            if (ok) _pass++; else _fail++;
            Console.WriteLine((ok ? "  [OK]   " : "  [FAIL] ") + name);
        }

        internal static byte[] A(string s) { return Encoding.ASCII.GetBytes(s); }
        internal static byte[] H(string hex) { return Convert.FromHexString(hex); }
        internal static string Hex(byte[] b) { return Convert.ToHexString(b).ToLowerInvariant(); }
    }
}
