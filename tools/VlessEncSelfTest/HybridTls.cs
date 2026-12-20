using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using VlessVpnTask;

// Проверка гибрида X25519MLKEM768 на настоящем TLS 1.3 сервере: ClientHello с одним
// гибридным key_share, общий секрет = ML-KEM ‖ X25519 (как в RealityTls13Stream), вывод
// ключей рукопожатия и расшифровка первой зашифрованной записи сервера
// (EncryptedExtensions). Неверный порядок частей секрета — и запись не расшифруется.
//   dotnet run --project tools/VlessEncSelfTest -- hybrid [хост]

namespace VlessEncSelfTest
{
    internal static partial class Program
    {
        private static async Task HybridTlsTest(string host)
        {
            var dk = MlKem768DecapsulationKey.Generate();
            byte[] xPriv = RandomNumberGenerator.GetBytes(32), xPub = Curve25519.GetPublicKey(xPriv);

            var ext = new List<byte>();
            void Ext(int type, byte[] data) { ext.Add((byte)(type >> 8)); ext.Add((byte)type); ext.Add((byte)(data.Length >> 8)); ext.Add((byte)data.Length); ext.AddRange(data); }
            byte[] hn = Encoding.ASCII.GetBytes(host);
            Ext(0x0000, new byte[] { (byte)((hn.Length + 3) >> 8), (byte)(hn.Length + 3), 0, (byte)(hn.Length >> 8), (byte)hn.Length }.Concat(hn).ToArray());
            Ext(0x000a, new byte[] { 0, 2, 0x11, 0xec });
            Ext(0x000d, new byte[] { 0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1 });
            Ext(0x002b, new byte[] { 2, 3, 4 });
            byte[] share = dk.EncapsulationKey.Concat(xPub).ToArray();
            int sl = 4 + share.Length;
            Ext(0x0033, new byte[] { (byte)(sl >> 8), (byte)sl, 0x11, 0xec, (byte)(share.Length >> 8), (byte)share.Length }.Concat(share).ToArray());

            var body = new List<byte> { 3, 3 };
            body.AddRange(RandomNumberGenerator.GetBytes(32));
            body.Add(32); body.AddRange(RandomNumberGenerator.GetBytes(32));
            body.AddRange(new byte[] { 0, 2, 0x13, 0x01, 1, 0 });
            body.Add((byte)(ext.Count >> 8)); body.Add((byte)ext.Count); body.AddRange(ext);
            byte[] ch = new byte[] { 1, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count }.Concat(body).ToArray();

            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(host, 443);
                var s = tcp.GetStream();
                s.Write(new byte[] { 22, 3, 1, (byte)(ch.Length >> 8), (byte)ch.Length }.Concat(ch).ToArray());

                async Task<(byte type, byte[] hdr, byte[] body)> Rec()
                {
                    var h = new byte[5]; await s.ReadExactlyAsync(h);
                    var b = new byte[(h[3] << 8) | h[4]]; await s.ReadExactlyAsync(b);
                    return (h[0], h, b);
                }

                var sh = await Rec();
                if (sh.type != 22 || sh.body[0] != 2) { Check($"гибрид на {host}: вместо ServerHello запись {sh.type}/{sh.body[0]}", false); return; }
                byte[] shMsg = sh.body;
                int p = 4 + 2 + 32;
                if (Hex(shMsg.Skip(6).Take(32).ToArray()) == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
                { Check($"гибрид на {host}: сервер прислал HelloRetryRequest — X25519MLKEM768 не поддерживает", false); return; }
                p += 1 + shMsg[p]; p += 3;
                int extEnd = p + 2 + ((shMsg[p] << 8) | shMsg[p + 1]); p += 2;
                byte[] srvShare = null; int group = 0;
                while (p + 4 <= extEnd)
                {
                    int t = (shMsg[p] << 8) | shMsg[p + 1], l = (shMsg[p + 2] << 8) | shMsg[p + 3]; p += 4;
                    if (t == 0x0033) { group = (shMsg[p] << 8) | shMsg[p + 1]; int kl = (shMsg[p + 2] << 8) | shMsg[p + 3]; srvShare = shMsg.Skip(p + 4).Take(kl).ToArray(); }
                    p += l;
                }
                if (group != 0x11ec || srvShare == null || srvShare.Length != 1120) { Check($"гибрид на {host}: сервер выбрал группу 0x{group:X4}", false); return; }

                byte[] shared = dk.Decapsulate(srvShare.Take(1088).ToArray()).Concat(Curve25519.GetSharedSecret(xPriv, srvShare.Skip(1088).ToArray())).ToArray();
                byte[] th = SHA256.HashData(ch.Concat(shMsg).ToArray());
                byte[] early = Hkdf.Extract(new byte[32], new byte[32]);
                byte[] derived = Hkdf.ExpandLabel(early, "derived", SHA256.HashData(new byte[0]), 32);
                byte[] hs = Hkdf.Extract(derived, shared);
                byte[] sHs = Hkdf.ExpandLabel(hs, "s hs traffic", th, 32);
                byte[] key = Hkdf.ExpandLabel(sHs, "key", new byte[0], 16), iv = Hkdf.ExpandLabel(sHs, "iv", new byte[0], 12);

                var r = await Rec();
                while (r.type == 20) r = await Rec();
                byte[] pt = new byte[r.body.Length - 16];
                bool ok;
                try { using (var g = new AesGcm(key, 16)) g.Decrypt(iv, r.body.AsSpan(0, pt.Length), r.body.AsSpan(pt.Length), pt, r.hdr); ok = true; }
                catch (CryptographicException) { ok = false; }
                int last = pt.Length - 1; while (ok && last >= 0 && pt[last] == 0) last--;
                ok = ok && last >= 0 && pt[last] == 22 && pt[0] == 8;
                Check($"гибрид X25519MLKEM768 на {host}: секрет ML-KEM ‖ X25519 — EncryptedExtensions расшифрованы", ok);
            }
        }
    }
}
