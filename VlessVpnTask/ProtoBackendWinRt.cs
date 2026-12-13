using System;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.Core;

namespace VlessVpnTask
{
    // Подключает протокольный слой (ProtoCrypto/ProtoCodecs) к криптографии WinRT.
    // Вызывается перед созданием первого кодека Trojan/VMess; повторные вызовы ничего не делают.
    internal static class ProtoBackendWinRt
    {
        private static readonly object Gate = new object();
        private static bool _installed;
        private static SymmetricKeyAlgorithmProvider _ecb;
        private static HashAlgorithmProvider _md5;

        public static void Install()
        {
            lock (Gate)
            {
                if (_installed) return;
                _ecb = SymmetricKeyAlgorithmProvider.OpenAlgorithm(SymmetricAlgorithmNames.AesEcb);
                _md5 = HashAlgorithmProvider.OpenAlgorithm(HashAlgorithmNames.Md5);

                ProtoBackend.AesGcm = key => new WinRtAesGcm(key);
                ProtoBackend.AesEcbEncryptBlock = (key, block) =>
                    CryptographicEngine.Encrypt(_ecb.CreateSymmetricKey(key.AsBuffer()), block.AsBuffer(), null).ToArray();
                ProtoBackend.Md5 = data => _md5.HashData(data.AsBuffer()).ToArray();
                ProtoBackend.FillRandom = buf =>
                {
                    if (buf.Length == 0) return;
                    byte[] r = CryptographicBuffer.GenerateRandom((uint)buf.Length).ToArray();
                    Buffer.BlockCopy(r, 0, buf, 0, buf.Length);
                };
                _installed = true;
            }
        }

        // Ключ создаётся один раз на шифр (на направление соединения): создание
        // CryptographicKey в WinRT дорогое, а чанков на соединение — тысячи.
        private sealed class WinRtAesGcm : IAeadCipher
        {
            private readonly CryptographicKey _key;

            public WinRtAesGcm(byte[] key) { _key = Tls13Crypto.CreateAesGcmKey(key); }

            public byte[] Seal(byte[] nonce, byte[] aad, byte[] plain)
            {
                return Tls13Crypto.AesGcmEncryptWithKey(_key, nonce, aad, plain);
            }

            public byte[] Open(byte[] nonce, byte[] aad, byte[] cipherAndTag)
            {
                try { return Tls13Crypto.AesGcmDecryptWithKey(_key, nonce, aad, cipherAndTag); }
                catch { return null; } // тег не сошёлся
            }
        }
    }
}
