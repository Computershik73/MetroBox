using System;
using System.Collections.Generic;
using System.Text;

// Минимальный HTTP/3 (RFC 9114) и QPACK (RFC 9204) — ровно для авторизации Hysteria 2:
// один POST /auth и разбор ответа. Динамическую таблицу не используем (ёмкость 0), поэтому
// потоки кодировщика/декодировщика QPACK не нужны (RFC 9204 §4.2).

namespace VlessVpnTask
{
    internal static class Http3
    {
        public const ulong FrameData = 0x00, FrameHeaders = 0x01, FrameSettings = 0x04;

        public static byte[] Frame(ulong type, byte[] payload)
        {
            var o = new List<byte>();
            QuicVarInt.Write(o, type);
            QuicVarInt.Write(o, (ulong)payload.Length);
            o.AddRange(payload);
            return o.ToArray();
        }

        // Начало управляющего потока: тип 0x00 и SETTINGS (обязан быть первым кадром).
        public static byte[] ControlStreamPreamble()
        {
            var settings = new List<byte>();
            QuicVarInt.Write(settings, 0x01); QuicVarInt.Write(settings, 0); // QPACK_MAX_TABLE_CAPACITY
            QuicVarInt.Write(settings, 0x07); QuicVarInt.Write(settings, 0); // QPACK_BLOCKED_STREAMS
            var o = new List<byte> { 0x00 };
            o.AddRange(Frame(FrameSettings, settings.ToArray()));
            return o.ToArray();
        }

        // Достаёт из накопителя первый целый кадр; null — данных пока не хватает.
        public static bool TryReadFrame(List<byte> buf, out ulong type, out byte[] payload)
        {
            type = 0; payload = null;
            byte[] b = buf.ToArray();
            int p = 0;
            ulong len;
            if (!QuicVarInt.TryRead(b, b.Length, ref p, out type)) return false;
            if (!QuicVarInt.TryRead(b, b.Length, ref p, out len)) return false;
            if ((ulong)(b.Length - p) < len) return false;
            payload = new byte[len];
            Buffer.BlockCopy(b, p, payload, 0, (int)len);
            buf.RemoveRange(0, p + (int)len);
            return true;
        }
    }

    internal static class Qpack
    {
        // Статическая таблица RFC 9204, приложение A (индексы 0–98).
        private static readonly string[] Names =
        {
            ":authority", ":path", "age", "content-disposition", "content-length", "cookie", "date", "etag",
            "if-modified-since", "if-none-match", "last-modified", "link", "location", "referer", "set-cookie",
            ":method", ":method", ":method", ":method", ":method", ":method", ":method", ":scheme", ":scheme",
            ":status", ":status", ":status", ":status", ":status", "accept", "accept", "accept-encoding",
            "accept-ranges", "access-control-allow-headers", "access-control-allow-headers",
            "access-control-allow-origin", "cache-control", "cache-control", "cache-control", "cache-control",
            "cache-control", "cache-control", "content-encoding", "content-encoding", "content-type",
            "content-type", "content-type", "content-type", "content-type", "content-type", "content-type",
            "content-type", "content-type", "content-type", "content-type", "range", "strict-transport-security",
            "strict-transport-security", "strict-transport-security", "vary", "vary", "x-content-type-options",
            "x-xss-protection", ":status", ":status", ":status", ":status", ":status", ":status", ":status",
            ":status", ":status", "accept-language", "access-control-allow-credentials",
            "access-control-allow-credentials", "access-control-allow-headers", "access-control-allow-methods",
            "access-control-allow-methods", "access-control-allow-methods", "access-control-expose-headers",
            "access-control-request-headers", "access-control-request-method", "access-control-request-method",
            "alt-svc", "authorization", "content-security-policy", "early-data", "expect-ct", "forwarded",
            "if-range", "origin", "purpose", "server", "timing-allow-origin", "upgrade-insecure-requests",
            "user-agent", "x-forwarded-for", "x-frame-options", "x-frame-options"
        };

        private static readonly string[] Values =
        {
            "", "/", "0", "", "0", "", "", "", "", "", "", "", "", "", "",
            "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT", "http", "https",
            "103", "200", "304", "404", "503", "*/*", "application/dns-message", "gzip, deflate, br",
            "bytes", "cache-control", "content-type",
            "*", "max-age=0", "max-age=2592000", "max-age=604800", "no-cache",
            "no-store", "public, max-age=31536000", "br", "gzip", "application/dns-message",
            "application/javascript", "application/json", "application/x-www-form-urlencoded", "image/gif",
            "image/jpeg", "image/png", "text/css", "text/html;charset=utf-8", "text/plain",
            "text/plain;charset=utf-8", "bytes=0-", "max-age=31536000",
            "max-age=31536000;includesubdomains", "max-age=31536000;includesubdomains;preload",
            "accept-encoding", "origin", "nosniff",
            "1; mode=block", "100", "204", "206", "302", "400", "403", "421",
            "425", "500", "", "FALSE",
            "TRUE", "*", "get",
            "get, post, options", "options", "content-length",
            "content-type", "get", "post",
            "clear", "", "script-src 'none'; object-src 'none'; base-uri 'none'", "1", "", "",
            "", "", "prefetch", "", "*", "1",
            "", "", "deny", "sameorigin"
        };

        public static int StaticCount { get { return Names.Length; } }

        // Кодирует заголовки только через статическую таблицу (без Huffman).
        public static byte[] Encode(IList<KeyValuePair<string, string>> headers)
        {
            var o = new List<byte> { 0x00, 0x00 };          // Required Insert Count = 0, Base = 0
            foreach (var h in headers)
            {
                string name = h.Key.ToLowerInvariant();
                int exact = -1, byName = -1;
                for (int i = 0; i < Names.Length; i++)
                {
                    if (Names[i] != name) continue;
                    if (byName < 0) byName = i;
                    if (Values[i] == h.Value) { exact = i; break; }
                }
                if (exact >= 0) WriteInt(o, 0xC0, 6, (ulong)exact);          // 1 T=1 индекс
                else if (byName >= 0)
                {
                    WriteInt(o, 0x50, 4, (ulong)byName);                       // 01 N=0 T=1 индекс имени
                    WriteString(o, h.Value);
                }
                else
                {
                    byte[] n = Encoding.ASCII.GetBytes(name);
                    WriteInt(o, 0x20, 3, (ulong)n.Length);                     // 001 N=0 H=0 длина имени
                    o.AddRange(n);
                    WriteString(o, h.Value);
                }
            }
            return o.ToArray();
        }

        private static void WriteString(List<byte> o, string s)
        {
            byte[] v = Encoding.UTF8.GetBytes(s ?? "");
            WriteInt(o, 0x00, 7, (ulong)v.Length);                             // H=0
            o.AddRange(v);
        }

        public static void WriteInt(List<byte> o, byte high, int n, ulong v)
        {
            ulong max = (1UL << n) - 1;
            if (v < max) { o.Add((byte)(high | (byte)v)); return; }
            o.Add((byte)(high | (byte)max));
            v -= max;
            while (v >= 128) { o.Add((byte)((v & 0x7F) | 0x80)); v >>= 7; }
            o.Add((byte)v);
        }

        public static ulong ReadInt(byte[] b, ref int p, int n)
        {
            ulong max = (1UL << n) - 1;
            ulong v = (ulong)(b[p++] & (int)max);
            if (v < max) return v;
            int shift = 0;
            while (true)
            {
                byte x = b[p++];
                v += (ulong)(x & 0x7F) << shift;
                shift += 7;
                if ((x & 0x80) == 0) return v;
                if (shift > 56) throw new QuicException("QPACK: слишком длинное число");
            }
        }

        // Разбор секции полей; значение, закодированное непонятым Huffman-кодом, — «?».
        public static List<KeyValuePair<string, string>> Decode(byte[] b)
        {
            var list = new List<KeyValuePair<string, string>>();
            int p = 0;
            ReadInt(b, ref p, 8);                                // Required Insert Count
            ReadInt(b, ref p, 7);                                // знак + Delta Base
            while (p < b.Length)
            {
                byte f = b[p];
                if ((f & 0x80) != 0)                             // индексированная строка
                {
                    bool stat = (f & 0x40) != 0;
                    int idx = (int)ReadInt(b, ref p, 6);
                    if (!stat || idx >= Names.Length) throw new QuicException("QPACK: ссылка на динамическую таблицу");
                    list.Add(new KeyValuePair<string, string>(Names[idx], Values[idx]));
                }
                else if ((f & 0x40) != 0)                        // литерал со ссылкой на имя
                {
                    bool stat = (f & 0x10) != 0;
                    int idx = (int)ReadInt(b, ref p, 4);
                    if (!stat || idx >= Names.Length) throw new QuicException("QPACK: ссылка на динамическую таблицу");
                    list.Add(new KeyValuePair<string, string>(Names[idx], ReadString(b, ref p, 7)));
                }
                else if ((f & 0x20) != 0)                        // литерал с литеральным именем
                {
                    bool huff = (f & 0x08) != 0;
                    int nl = (int)ReadInt(b, ref p, 3);
                    string name = huff ? HuffmanDecode(b, p, nl) : Encoding.ASCII.GetString(b, p, nl);
                    p += nl;
                    list.Add(new KeyValuePair<string, string>(name ?? "?", ReadString(b, ref p, 7)));
                }
                else throw new QuicException("QPACK: ссылка за Base (динамическая таблица)");
            }
            return list;
        }

        private static string ReadString(byte[] b, ref int p, int n)
        {
            bool huff = (b[p] & (1 << n)) != 0;
            int len = (int)ReadInt(b, ref p, n);
            string s = huff ? HuffmanDecode(b, p, len) : Encoding.UTF8.GetString(b, p, len);
            p += len;
            return s ?? "?";
        }

        // Huffman HPACK (RFC 7541, прил. B) — только 5- и 6-битные коды: цифры, частые
        // строчные буквы и знаки. Этого хватает на статус и значения Hysteria (true/auto/числа).
        // Код канонический: 5-битные 0x00–0x09, 6-битные 0x14–0x2D по возрастанию символов.
        private const string Sym5 = "012aceiost";
        private const string Sym6 = " %-./3456789=A_bdfghlmnpru";

        public static string HuffmanDecode(byte[] b, int off, int len)
        {
            var sb = new StringBuilder();
            ulong acc = 0;
            int bits = 0;
            int i = off, end = off + len;
            while (true)
            {
                while (bits < 6 && i < end) { acc = (acc << 8) | b[i++]; bits += 8; }
                if (bits == 0) break;
                if (bits >= 5)
                {
                    int c5 = (int)((acc >> (bits - 5)) & 0x1F);
                    if (c5 <= 0x09) { sb.Append(Sym5[c5]); bits -= 5; continue; }
                }
                if (bits >= 6)
                {
                    int c6 = (int)((acc >> (bits - 6)) & 0x3F);
                    if (c6 >= 0x14 && c6 <= 0x2D) { sb.Append(Sym6[c6 - 0x14]); bits -= 6; continue; }
                }
                // Остаток < 8 бит из одних единиц — допустимое дополнение (префикс EOS).
                ulong rest = acc & ((1UL << bits) - 1);
                if (i >= end && bits < 8 && rest == (1UL << bits) - 1) break;
                return null;
            }
            return sb.ToString();
        }
    }
}
