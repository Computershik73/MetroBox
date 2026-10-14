using System;
using System.Collections.Generic;
using System.Text;

namespace VlessVpnTask
{
    // ===================== транспорт gRPC (в xray — «gun») =====================
    //
    // gRPC в xray — это один HTTP/2-запрос POST на /<serviceName>/Tun (в режиме multi —
    // /TunMulti) с content-type application/grpc, внутри которого обе стороны пересылают
    // поток кусками. Каждый кусок — одно gRPC-сообщение:
    //
    //   [флаг сжатия 0x00][длина protobuf, 4 байта big-endian][protobuf]
    //
    // protobuf — Hunk { bytes data = 1; } в режиме gun или MultiHunk { repeated bytes
    // data = 1; } в режиме multi. Это поле номер 1 типа length-delimited: тег 0x0A,
    // длина varint, байты. В multi полей с тегом 0x0A в одном сообщении может быть
    // несколько; одно поле — правильное сообщение для обоих режимов, поэтому
    // отправляем всегда одно.
    //
    // Внутрь идёт VLESS как есть: заголовок запроса и данные — в первом сообщении, ответ
    // сервера (версия + длина дополнений) — в начале первого принятого. HTTP/2 — общий
    // туннель H2MuxTransport, тот же, что у xhttp stream-one: каждый проксируемый поток —
    // свой H2-стрим, хендшейк REALITY/TLS — один на туннель.
    internal sealed class GrpcFramer
    {
        // grpc-go по умолчанию не принимает сообщения больше 4 МБ. Объявленная длина
        // больше этого предела — признак испорченного потока, а не большого куска.
        private const int MaxMessage = 8 * 1024 * 1024;

        private byte[] _buf = new byte[16384];
        private int _len;
        private readonly List<byte[]> _ready = new List<byte[]>();

        // Один кусок потока → одно gRPC-сообщение с Hunk.
        public static byte[] Wrap(byte[] data)
        {
            int n = data == null ? 0 : data.Length;
            int protoLen = 1 + VarintSize((uint)n) + n;
            var o = new byte[5 + protoLen];
            o[0] = 0x00;
            o[1] = (byte)(protoLen >> 24);
            o[2] = (byte)(protoLen >> 16);
            o[3] = (byte)(protoLen >> 8);
            o[4] = (byte)protoLen;
            int p = 5;
            o[p++] = 0x0A;
            uint v = (uint)n;
            while (v >= 0x80) { o[p++] = (byte)(v | 0x80); v >>= 7; }
            o[p++] = (byte)v;
            if (n > 0) Buffer.BlockCopy(data, 0, o, p, n);
            return o;
        }

        // Принять очередной кусок DATA. Сообщения собираются через границы кадров: одно
        // сообщение может прийти в нескольких DATA, а в одном DATA — несколько сообщений.
        // false — поток испорчен (error — почему), дальше читать его бессмысленно.
        public bool Feed(byte[] chunk, out string error)
        {
            error = null;
            if (chunk != null && chunk.Length > 0)
            {
                if (_len + chunk.Length > _buf.Length)
                {
                    int cap = _buf.Length * 2;
                    while (cap < _len + chunk.Length) cap *= 2;
                    Array.Resize(ref _buf, cap);
                }
                Buffer.BlockCopy(chunk, 0, _buf, _len, chunk.Length);
                _len += chunk.Length;
            }

            int pos = 0;
            while (_len - pos >= 5)
            {
                if (_buf[pos] != 0)
                {
                    error = $"сервер прислал сжатое gRPC-сообщение (флаг {_buf[pos]}), сжатие не поддерживается";
                    return false;
                }
                long msgLen = ((long)_buf[pos + 1] << 24) | ((long)_buf[pos + 2] << 16) | ((long)_buf[pos + 3] << 8) | _buf[pos + 4];
                if (msgLen > MaxMessage)
                {
                    error = $"gRPC-сообщение объявлено длиной {msgLen} б — поток испорчен";
                    return false;
                }
                if (_len - pos - 5 < msgLen) break;
                if (!ParseHunk(_buf, pos + 5, (int)msgLen, out error)) return false;
                pos += 5 + (int)msgLen;
            }

            if (pos > 0)
            {
                _len -= pos;
                if (_len > 0) Buffer.BlockCopy(_buf, pos, _buf, 0, _len);
            }
            return true;
        }

        // Всё, что накопилось из принятых сообщений, одним куском; null — пока ничего.
        public byte[] Pull()
        {
            if (_ready.Count == 0) return null;
            if (_ready.Count == 1)
            {
                byte[] one = _ready[0];
                _ready.Clear();
                return one;
            }
            int total = 0;
            foreach (var r in _ready) total += r.Length;
            var o = new byte[total];
            int p = 0;
            foreach (var r in _ready) { Buffer.BlockCopy(r, 0, o, p, r.Length); p += r.Length; }
            _ready.Clear();
            return o;
        }

        private bool ParseHunk(byte[] b, int off, int len, out string error)
        {
            error = null;
            int pos = off, end = off + len;
            while (pos < end)
            {
                ulong tag;
                if (!ReadVarint(b, ref pos, end, out tag)) { error = "обрезанный тег protobuf в gRPC-сообщении"; return false; }
                int field = (int)(tag >> 3);
                int wire = (int)(tag & 7);
                switch (wire)
                {
                    case 0:
                        {
                            ulong ignored;
                            if (!ReadVarint(b, ref pos, end, out ignored)) { error = "обрезанное число protobuf"; return false; }
                            break;
                        }
                    case 1:
                        pos += 8;
                        break;
                    case 2:
                        {
                            ulong l;
                            if (!ReadVarint(b, ref pos, end, out l) || l > (ulong)(end - pos))
                            {
                                error = "обрезанное поле protobuf в gRPC-сообщении";
                                return false;
                            }
                            if (field == 1 && l > 0)
                            {
                                var d = new byte[(int)l];
                                Buffer.BlockCopy(b, pos, d, 0, (int)l);
                                _ready.Add(d);
                            }
                            pos += (int)l;
                            break;
                        }
                    case 5:
                        pos += 4;
                        break;
                    default:
                        error = $"неизвестный тип поля protobuf ({wire}) в gRPC-сообщении";
                        return false;
                }
                if (pos > end) { error = "обрезанное поле protobuf в gRPC-сообщении"; return false; }
            }
            return true;
        }

        private static bool ReadVarint(byte[] b, ref int pos, int end, out ulong value)
        {
            value = 0;
            for (int shift = 0; shift < 64; shift += 7)
            {
                if (pos >= end) return false;
                byte c = b[pos++];
                value |= (ulong)(c & 0x7F) << shift;
                if ((c & 0x80) == 0) return true;
            }
            return false;
        }

        private static int VarintSize(uint v)
        {
            int n = 1;
            while (v >= 0x80) { v >>= 7; n++; }
            return n;
        }

        // Путь запроса — по правилам xray-core (transport/internet/grpc/config.go).
        // Обычное имя сервиса: "/" + имя + "/Tun" (или "/TunMulti"), например
        // "/google.storage.v2.Storage/Tun". Имя, начинающееся с "/", — путь целиком:
        // "/a/b/Name" даёт "/a/b/Name"; "/a/b/Tun|Multi" — "/a/b/Tun" для gun и
        // "/a/b/Multi" для multi.
        public static string BuildPath(string serviceName, bool multi)
        {
            string s = serviceName ?? "";
            if (!s.StartsWith("/", StringComparison.Ordinal))
                return "/" + PathEscape(s) + "/" + (multi ? "TunMulti" : "Tun");

            int last = s.LastIndexOf('/');
            int cut = last < 1 ? 1 : last;
            string raw = s.Substring(1, cut - 1);
            string[] parts = raw.Split('/');
            for (int i = 0; i < parts.Length; i++) parts[i] = PathEscape(parts[i]);
            string service = string.Join("/", parts);

            string ending = s.Substring(last + 1);
            string[] names = ending.Split('|');
            string stream = multi && names.Length > 1 ? names[1] : names[0];
            return "/" + service + "/" + PathEscape(stream);
        }

        // Как url.PathEscape в Go: оставляет буквы, цифры, "-._~" и "$&+,:;=@",
        // остальное — %XX по байтам UTF-8.
        private static string PathEscape(string s)
        {
            var sb = new StringBuilder();
            foreach (byte c in Encoding.UTF8.GetBytes(s ?? ""))
            {
                bool keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                            || c == '-' || c == '.' || c == '_' || c == '~'
                            || c == '$' || c == '&' || c == '+' || c == ',' || c == ':' || c == ';' || c == '=' || c == '@';
                if (keep) sb.Append((char)c);
                else sb.Append('%').Append(c.ToString("X2"));
            }
            return sb.ToString();
        }
    }
}
