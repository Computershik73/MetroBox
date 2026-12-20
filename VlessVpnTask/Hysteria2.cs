using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;

// Клиент Hysteria 2 (https://v2.hysteria.network/docs/developers/Protocol/) поверх своего
// QUIC: авторизация HTTP/3 POST /auth (успех — статус 233), затем TCP — по двунаправленному
// QUIC-потоку на соединение с заголовком TCPRequest. Обфускация Salamander — XOR с
// BLAKE2b-256(пароль ‖ соль) на каждую датаграмму. UDP-прокси (датаграммы QUIC) пока не делаем:
// как и у остальных протоколов MetroBox, UDP-трафик приложений идёт мимо (DNS — локально).

namespace VlessVpnTask
{
    internal sealed class Hy2Options
    {
        public string Password;
        public string Sni;
        public string ObfsPassword;      // Salamander; пусто — без обфускации
        public int MaxDatagram = 1232;   // полезная нагрузка UDP: безопасно для IPv6 и мобильных сетей
        public int ConnectTimeoutMs = 10000;
        // Hysteria-CC-RX: сколько клиент готов принимать, байт/с. 0 — «не знаю»: сервер ведёт BBR.
        // Число — сервер шлёт по Brutal с этой скоростью (не больше своего предела).
        public long RxBytesPerSec;
    }

    // Salamander: [соль 8 байт][нагрузка XOR BLAKE2b-256(пароль ‖ соль)].
    internal sealed class SalamanderTransport : IUdpTransport
    {
        private readonly IUdpTransport _inner;
        private readonly byte[] _key;

        public SalamanderTransport(IUdpTransport inner, string password)
        {
            _inner = inner;
            _key = Encoding.UTF8.GetBytes(password ?? "");
        }

        private byte[] Mask(byte[] salt, int off)
        {
            var kb = new byte[_key.Length + 8];
            Buffer.BlockCopy(_key, 0, kb, 0, _key.Length);
            Buffer.BlockCopy(salt, off, kb, _key.Length, 8);
            return Blake2b.Hash(kb, 32);
        }

        public void Send(byte[] d)
        {
            var o = new byte[d.Length + 8];
            byte[] salt = ProtoBackend.Random(8);
            Buffer.BlockCopy(salt, 0, o, 0, 8);
            byte[] h = Mask(salt, 0);
            for (int i = 0; i < d.Length; i++) o[8 + i] = (byte)(d[i] ^ h[i & 31]);
            _inner.Send(o);
        }

        public void SetReceiver(Action<byte[]> cb)
        {
            _inner.SetReceiver(x =>
            {
                if (x.Length <= 8) return;
                byte[] h = Mask(x, 0);
                var o = new byte[x.Length - 8];
                for (int i = 0; i < o.Length; i++) o[i] = (byte)(x[8 + i] ^ h[i & 31]);
                cb(o);
            });
        }

        public void Close() { _inner.Close(); }
    }

    internal sealed class Hy2Client
    {
        public QuicConnection Conn { get; private set; }
        public bool UdpSupported { get; private set; }
        public string ServerCcRx { get; private set; }
        public string Error { get; private set; }
        private QuicStream _control;                        // управляющий поток HTTP/3 держим открытым

        public bool IsAlive { get { return Conn != null && Conn.IsReady; } }

        // Подключение и авторизация; при неудаче — клиент с Error и закрытым соединением.
        public static async Task<Hy2Client> ConnectAsync(Hy2Options o, IUdpTransport udp, Action<string> log)
        {
            var c = new Hy2Client();
            bool obfs = !string.IsNullOrEmpty(o.ObfsPassword);
            IUdpTransport t = obfs ? new SalamanderTransport(udp, o.ObfsPassword) : udp;
            c.Conn = new QuicConnection(t, o.Sni, "h3", o.MaxDatagram - (obfs ? 8 : 0), log);
            c.Conn.OnPeerStream = s => false;                // потоки сервера HTTP/3 нам не нужны
            if (!await c.Conn.ConnectAsync(o.ConnectTimeoutMs))
            {
                c.Error = "QUIC: " + (c.Conn.CloseReason ?? "рукопожатие не удалось");
                return c;
            }

            try
            {
                c._control = c.Conn.OpenUniStream();
                if (c._control == null) throw new QuicException("сервер не дал открыть управляющий поток HTTP/3");
                await c._control.WriteAsync(Http3.ControlStreamPreamble());

                var req = await c.Conn.OpenBidiStreamAsync();
                if (req == null) throw new QuicException(c.Conn.CloseReason ?? "нет потока для авторизации");
                var headers = new List<KeyValuePair<string, string>>
                {
                    new KeyValuePair<string, string>(":method", "POST"),
                    new KeyValuePair<string, string>(":scheme", "https"),
                    new KeyValuePair<string, string>(":authority", "hysteria"),
                    new KeyValuePair<string, string>(":path", "/auth"),
                    new KeyValuePair<string, string>("hysteria-auth", o.Password ?? ""),
                    new KeyValuePair<string, string>("hysteria-cc-rx", o.RxBytesPerSec > 0 ? o.RxBytesPerSec.ToString() : "0"),   // 0 — сервер ведёт свой CC (BBR)
                    new KeyValuePair<string, string>("hysteria-padding", RandomPadding(256, 2048))
                };
                await req.WriteAsync(Http3.Frame(Http3.FrameHeaders, Qpack.Encode(headers)));
                req.Finish();

                var buf = new List<byte>();
                List<KeyValuePair<string, string>> resp = null;
                var deadline = DateTime.UtcNow.AddMilliseconds(o.ConnectTimeoutMs);
                while (resp == null)
                {
                    var readTask = req.ReadAsync();
                    var remain = deadline - DateTime.UtcNow;
                    if (remain <= TimeSpan.Zero || await Task.WhenAny(readTask, Task.Delay(remain)) != readTask)
                        throw new QuicException("сервер не ответил на авторизацию");
                    byte[] chunk = readTask.Result;
                    if (chunk == null) throw new QuicException("сервер закрыл поток авторизации без ответа");
                    buf.AddRange(chunk);
                    ulong type; byte[] payload;
                    while (resp == null && Http3.TryReadFrame(buf, out type, out payload))
                        if (type == Http3.FrameHeaders) resp = Qpack.Decode(payload);
                }

                string status = Header(resp, ":status");
                if (status != "233")
                    throw new QuicException("авторизация отклонена (HTTP " + (status ?? "?") +
                                            ") — неверный пароль или это не сервер Hysteria 2");
                c.UdpSupported = string.Equals(Header(resp, "hysteria-udp"), "true", StringComparison.OrdinalIgnoreCase);
                c.ServerCcRx = Header(resp, "hysteria-cc-rx");
                req.Abort();                                     // поток авторизации больше не нужен
                return c;
            }
            catch (Exception ex)
            {
                c.Error = ex.Message;
                c.Conn.Close(ex.Message);
                return c;
            }
        }

        private static string Header(List<KeyValuePair<string, string>> h, string name)
        {
            foreach (var kv in h) if (string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase)) return kv.Value;
            return null;
        }

        private const string PadAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

        private static string RandomPadding(int min, int max)
        {
            byte[] r = ProtoBackend.Random(2);
            int len = min + ((r[0] << 8) | r[1]) % (max - min + 1);
            byte[] c = ProtoBackend.Random(len);
            var sb = new StringBuilder(len);
            for (int i = 0; i < len; i++) sb.Append(PadAlphabet[c[i] % PadAlphabet.Length]);
            return sb.ToString();
        }

        // Открывает TCP-поток к «хост:порт». Ответ сервера (TCPResponse) читает Hy2TcpStream
        // при первом чтении — данные клиента уходят, не дожидаясь его (как fastOpen у Hysteria).
        public async Task<Hy2TcpStream> OpenTcpAsync(string hostPort)
        {
            var s = await Conn.OpenBidiStreamAsync();
            if (s == null) return null;
            var o = new List<byte>();
            byte[] addr = Encoding.UTF8.GetBytes(hostPort);
            byte[] pad = Encoding.ASCII.GetBytes(RandomPadding(64, 512));
            QuicVarInt.Write(o, 0x401);                          // TCPRequest
            QuicVarInt.Write(o, (ulong)addr.Length); o.AddRange(addr);
            QuicVarInt.Write(o, (ulong)pad.Length); o.AddRange(pad);
            await s.WriteAsync(o.ToArray());
            return new Hy2TcpStream(s);
        }
    }

    internal sealed class Hy2TcpStream
    {
        private readonly QuicStream _s;
        private List<byte> _head = new List<byte>();         // до разбора TCPResponse
        public string Error { get; private set; }

        public Hy2TcpStream(QuicStream s) { _s = s; }

        public Task WriteAsync(byte[] data) { return _s.WriteAsync(data); }

        // Следующие данные от назначения; null — поток закрыт (или сервер не смог подключиться).
        public async Task<byte[]> ReadAsync()
        {
            while (_head != null)
            {
                byte[] c = await _s.ReadAsync();
                if (c == null) { Error = Error ?? "сервер закрыл поток до ответа TCPResponse"; return null; }
                _head.AddRange(c);
                byte[] b = _head.ToArray();
                int p = 1;
                ulong ml, pl;
                if (b.Length < 1 || !QuicVarInt.TryRead(b, b.Length, ref p, out ml) || (ulong)(b.Length - p) < ml) continue;
                string msg = Encoding.UTF8.GetString(b, p, (int)ml);
                p += (int)ml;
                if (!QuicVarInt.TryRead(b, b.Length, ref p, out pl) || (ulong)(b.Length - p) < pl) continue;
                p += (int)pl;
                if (b[0] != 0x00)
                {
                    Error = "сервер не подключился к адресу" + (msg.Length > 0 ? ": " + msg : "");
                    _s.Abort();
                    return null;
                }
                _head = null;
                if (p < b.Length)
                {
                    var rest = new byte[b.Length - p];
                    Buffer.BlockCopy(b, p, rest, 0, rest.Length);
                    return rest;
                }
            }
            return await _s.ReadAsync();
        }

        public void Finish() { _s.Finish(); }
        public void Abort() { _s.Abort(); }
    }
}
