using System;
using System.Collections.Generic;

namespace VlessVpnTask
{
    // Нарезка TLS ClientHello — порт FragmentWriter из xray (proxy/freedom/freedom.go).
    // DPI, читающий SNI из первой TLS-записи, видит лишь её кусок: само сообщение
    // ClientHello не меняется, поэтому хеш рукопожатия TLS 1.3 и авторизация REALITY
    // те же самые. Чистый C# — проверяется на ПК (tools/ProtoSelfTest).
    internal sealed class TlsFragmentPlan
    {
        public bool TlsHello;       // packets = "tlshello": резать на TLS-записи; иначе — сырые куски потока
        public int LenMin, LenMax;  // длина куска, как crypto.RandBetween в xray: [min, max), при max−min ≤ 1 — min
        public int IntMin, IntMax;  // пауза между кусками, мс. В режиме tlshello 0 — все записи одной отправкой
        public string Reason = "";

        private static readonly Random Rnd = new Random();

        // null — параметры не разобрались или первая отправка (ClientHello) не входит в packets.
        public static TlsFragmentPlan Parse(string packets, string length, string interval, string reason)
        {
            var p = new TlsFragmentPlan { Reason = reason ?? "" };
            string pk = (packets ?? "").Trim().ToLowerInvariant();
            if (pk == "" || pk == "tlshello") p.TlsHello = true;
            else
            {
                int from, to;
                if (!TryRange(pk, out from, out to)) return null;
                if (from > 1 || to < 1) return null;   // ClientHello — первая отправка соединения
            }
            if (!TryRange(string.IsNullOrWhiteSpace(length) ? "10-20" : length, out p.LenMin, out p.LenMax)) return null;
            if (p.LenMin <= 0 || p.LenMax <= 0) return null;
            if (!TryRange(string.IsNullOrWhiteSpace(interval) ? "0" : interval, out p.IntMin, out p.IntMax)) return null;
            if (p.IntMin < 0) p.IntMin = 0;
            return p;
        }

        // "10-20" → 10, 20; "15" → 15, 15. Порядок не важен, как в xray.
        private static bool TryRange(string s, out int a, out int b)
        {
            a = b = 0;
            string[] parts = s.Trim().Split('-');
            if (parts.Length == 1) { if (!int.TryParse(parts[0].Trim(), out a)) return false; b = a; return true; }
            if (parts.Length != 2 || !int.TryParse(parts[0].Trim(), out a) || !int.TryParse(parts[1].Trim(), out b)) return false;
            if (a > b) { int t = a; a = b; b = t; }
            return true;
        }

        private static int RandBetween(int from, int to)
        {
            if (to - from <= 1) return from;
            lock (Rnd) return from + Rnd.Next(to - from);
        }

        public int NextDelayMs() { return RandBetween(IntMin, IntMax); }

        // Куски для отдельных отправок (между ними — NextDelayMs()).
        public List<byte[]> Split(byte[] data)
        {
            var outp = new List<byte[]>();
            if (!TlsHello)
            {
                for (int from = 0; from < data.Length;)
                {
                    int n = Math.Min(RandBetween(LenMin, LenMax), data.Length - from);
                    var c = new byte[n];
                    Buffer.BlockCopy(data, from, c, 0, n);
                    outp.Add(c);
                    from += n;
                }
                return outp;
            }

            if (data.Length <= 5 || data[0] != 22) { outp.Add(data); return outp; }
            int recordLen = 5 + ((data[3] << 8) | data[4]);
            if (data.Length < recordLen) { outp.Add(data); return outp; }

            var combined = new List<byte>();
            int payload = recordLen - 5;
            for (int from = 0; from < payload;)
            {
                int to = Math.Min(from + RandBetween(LenMin, LenMax), payload);
                int l = to - from;
                var rec = new byte[5 + l];
                Buffer.BlockCopy(data, 0, rec, 0, 3);          // тип и версия записи — как у исходной
                rec[3] = (byte)(l >> 8);
                rec[4] = (byte)l;
                Buffer.BlockCopy(data, 5 + from, rec, 5, l);
                if (IntMax == 0) combined.AddRange(rec); else outp.Add(rec);
                from = to;
            }
            if (combined.Count > 0) outp.Add(combined.ToArray());
            if (data.Length > recordLen)
            {
                var rest = new byte[data.Length - recordLen];
                Buffer.BlockCopy(data, recordLen, rest, 0, rest.Length);
                outp.Add(rest);
            }
            return outp;
        }

        public string Describe()
        {
            return (TlsHello ? "TLS-записи" : "куски потока") + " по " + LenMin + (LenMax != LenMin ? "–" + LenMax : "") + " б"
                   + (IntMax > 0 ? ", пауза " + IntMin + (IntMax != IntMin ? "–" + IntMax : "") + " мс" : ", одной отправкой");
        }
    }
}
