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

        // Huffman HPACK (RFC 7541, прил. B) — полная таблица, сгенерированная из текста RFC.
        // Сервер вправе сжать любое имя и значение. Прежний декодер знал только 5- и 6-битные
        // коды, и «hysteria-udp»/«hysteria-cc-rx» с 7-битной «y» терялись целиком.
        internal static readonly uint[] HuffCodes =
        {
            0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9,
            0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
            0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9, 0xffa,
            0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
            0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb,
            0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
            0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e,
            0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
            0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
            0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
            0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8,
            0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
            0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5,
            0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
            0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2,
            0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
            0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde,
            0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
            0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6,
            0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
            0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed,
            0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee, 0x3fffffff
        };
        internal static readonly byte[] HuffLens =
        {
            13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
            6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
            13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
            15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
            20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
            22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
            26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
            20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
            30
        };

        // Дерево: [узел*2 + бит] → ребёнок; > 0 — внутренний узел, < 0 — лист ~символ.
        private static readonly int[] HuffTree = BuildHuffTree();

        private static int[] BuildHuffTree()
        {
            var t = new List<int> { 0, 0 };   // узел 0 — корень; ребёнком он не бывает, поэтому 0 = «нет»
            for (int sym = 0; sym < 257; sym++)
            {
                uint code = HuffCodes[sym];
                int node = 0;
                for (int k = HuffLens[sym] - 1; k >= 0; k--)
                {
                    int slot = node * 2 + (int)((code >> k) & 1);
                    if (k == 0) { t[slot] = ~sym; break; }
                    if (t[slot] == 0) { t.Add(0); t.Add(0); t[slot] = t.Count / 2 - 1; }
                    node = t[slot];
                }
            }
            return t.ToArray();
        }

        // null — строка закодирована неверно (RFC 7541, 5.2: EOS внутри, хвост длиннее 7 бит
        // или не из одних единиц).
        public static string HuffmanDecode(byte[] b, int off, int len)
        {
            var outp = new List<byte>(len * 8 / 5 + 1);
            int node = 0, depth = 0;
            bool allOnes = true;
            for (int i = off; i < off + len; i++)
            {
                for (int k = 7; k >= 0; k--)
                {
                    int bit = (b[i] >> k) & 1;
                    int next = HuffTree[node * 2 + bit];
                    if (next < 0)
                    {
                        int sym = ~next;
                        if (sym == 256) return null;
                        outp.Add((byte)sym);
                        node = 0; depth = 0; allOnes = true;
                    }
                    else
                    {
                        node = next; depth++;
                        if (bit == 0) allOnes = false;
                    }
                }
            }
            if (depth > 7 || !allOnes) return null;
            return Encoding.UTF8.GetString(outp.ToArray());
        }
    }
}
