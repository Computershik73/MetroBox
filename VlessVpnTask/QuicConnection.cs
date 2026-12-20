using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

// Клиентское соединение QUIC v1 (RFC 9000 транспорт, RFC 9001 TLS, RFC 9002 потери и
// перегрузка) — ровно то, что нужно Hysteria 2. Всё состояние под одной блокировкой;
// пакеты собираются под ней, а датаграммы отправляются уже снаружи. UDP подставляется
// через IUdpTransport: в задаче VPN это DatagramSocket WinRT, в тесте на ПК — UdpClient.

namespace VlessVpnTask
{
    internal interface IUdpTransport
    {
        void Send(byte[] datagram);
        void SetReceiver(Action<byte[]> onDatagram);
        void Close();
    }

    // Множество диапазонов [Start, End] (включительно), упорядоченных по возрастанию.
    internal sealed class RangeSet
    {
        public readonly List<long[]> R = new List<long[]>();
        private readonly int _maxRanges;

        public RangeSet(int maxRanges = 0) { _maxRanges = maxRanges; }

        public bool Contains(long v)
        {
            foreach (var r in R) { if (v < r[0]) return false; if (v <= r[1]) return true; }
            return false;
        }

        public void Add(long start, long end)
        {
            if (end < start) return;
            int i = 0;
            while (i < R.Count && R[i][1] < start - 1) i++;
            if (i == R.Count || R[i][0] > end + 1) R.Insert(i, new[] { start, end });
            else
            {
                R[i][0] = Math.Min(R[i][0], start);
                R[i][1] = Math.Max(R[i][1], end);
                while (i + 1 < R.Count && R[i + 1][0] <= R[i][1] + 1)
                {
                    R[i][1] = Math.Max(R[i][1], R[i + 1][1]);
                    R.RemoveAt(i + 1);
                }
            }
            if (_maxRanges > 0 && R.Count > _maxRanges) R.RemoveAt(0); // самые старые номера забываем
        }
    }

    internal sealed class QuicStream
    {
        public readonly ulong Id;
        private readonly QuicConnection _c;

        // ---- отправка ----
        internal byte[] SendBuf = new byte[4096];
        internal int SendBufStart, SendLen;       // данные смещений [SendBase, SendBase + SendLen)
        internal long SendBase;                   // всё до него подтверждено
        internal long SendNext;                   // следующий ещё ни разу не отправленный байт
        internal ulong PeerMaxData;               // сколько сервер разрешил прислать в этот поток
        internal readonly RangeSet Acked = new RangeSet();
        internal readonly List<long[]> Retx = new List<long[]>(); // [offset, len] потерянных кусков
        internal bool FinQueued, FinSent, FinAcked, FinRetx;
        internal bool ResetQueued, ResetSent, StopQueued, SendAborted;
        internal TaskCompletionSource<bool> WriteWaiter;

        // ---- приём ----
        internal readonly SortedDictionary<long, byte[]> OutOfOrder = new SortedDictionary<long, byte[]>();
        internal long RecvOffset;                 // до него данные уже в Ready
        internal long RecvHighest;                // наибольшее увиденное смещение конца
        internal long FinalSize = -1;
        internal readonly Queue<byte[]> Ready = new Queue<byte[]>();
        internal long Consumed, AdvertisedMax;
        internal bool RecvDone, ResetByPeer;
        internal TaskCompletionSource<bool> ReadWaiter;

        internal QuicStream(QuicConnection c, ulong id, ulong peerMaxData, long ourMax)
        {
            _c = c; Id = id; PeerMaxData = peerMaxData; AdvertisedMax = ourMax;
        }

        public bool IsUni { get { return (Id & 2) != 0; } }
        internal long SendEnd { get { return SendBase + SendLen; } }

        internal byte ByteAt(long off) { return SendBuf[SendBufStart + (int)(off - SendBase)]; }

        internal void CopyOut(long off, byte[] dst, int dstOff, int n)
        {
            Buffer.BlockCopy(SendBuf, SendBufStart + (int)(off - SendBase), dst, dstOff, n);
        }

        // Следующий кусок данных; null — поток закрыт сервером (FIN или сброс).
        public Task<byte[]> ReadAsync() { return _c.StreamReadAsync(this); }

        // Запись с обратным давлением: ждёт, если неподтверждённых данных накопилось много.
        public Task WriteAsync(byte[] data) { return _c.StreamWriteAsync(this, data); }

        public void Finish() { _c.StreamFinish(this); }
        public void Abort() { _c.StreamAbort(this); }
    }

    internal sealed class QuicConnection
    {
        // ---- настройки ----
        public const int MinInitialDatagram = 1200;
        private const long OurMaxData = 16L << 20;
        // Окно потока ограничивает скорость одного потока примерно окном/RTT. С 1 МБ при
        // RTT ~250 мс одна загрузка шла 6–7 Мбит/с при канале 14 (замер на живом сервере
        // Hysteria 2); с 4 МБ упирается уже в канал. Память сверху всё равно держит окно
        // соединения (OurMaxData) — сервер не пришлёт больше него, сколько бы ни было потоков.
        private const long OurMaxStreamData = 4L << 20;
        private const int OurIdleTimeoutMs = 30000;
        private const int KeepAliveMs = 10000;
        private const int AckDelayMs = 25;
        private const int MaxStreamBuffer = 256 * 1024;      // неподтверждённых байт на поток до ожидания
        private const int MaxDatagramsPerFlush = 64;

        private readonly object _lock = new object();
        private readonly IUdpTransport _udp;
        private readonly Action<string> _log;
        private readonly int _maxDatagram;
        private readonly string _sni, _alpn;

        private byte[] _scid, _dcid, _token = new byte[0];
        private bool _gotServerCid;
        private QuicTls _tls;
        private readonly Space[] _sp = { new Space(0), new Space(1), new Space(2) };
        private bool _initialDiscarded, _handshakeDiscarded, _handshakeConfirmed, _appReady;
        private bool _closed;
        public string CloseReason { get; private set; }
        private readonly TaskCompletionSource<bool> _connectTcs = NewTcs();

        // Продолжения — только асинхронно: иначе код вызывающего выполнялся бы прямо
        // внутри блокировки разбора пакетов.
        internal static TaskCompletionSource<bool> NewTcs()
        {
            return new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        private int _probes;

        // Обновление ключей 1-RTT (RFC 9001 §6): фазы приёма и отправки раздельные — при
        // обновлении по нашей инициативе отправка уже в новой фазе, а приём ещё в старой,
        // пока сервер не ответит пакетом новой фазы.
        private QuicKeys _appRecvNext, _appRecvPrev;
        private int _recvPhase, _sendPhase;
        private ulong _recvSwitchPn;
        public int KeyUpdates { get; private set; }

        // Параметры сервера.
        private ulong _peerMaxData, _peerStreamDataBidi, _peerStreamDataUni, _peerMaxStreamsBidi, _peerMaxStreamsUni;
        private ulong _peerMaxAckDelay = 25, _peerAckDelayExp = 3;
        private long _idleTimeoutMs = OurIdleTimeoutMs;

        // Управление потоком.
        private long _sentData, _consumedData, _advertisedMaxData = OurMaxData, _recvDataHighest;
        private bool _sendMaxData;
        private readonly Dictionary<ulong, QuicStream> _streams = new Dictionary<ulong, QuicStream>();
        private ulong _nextBidi, _nextUni = 2, _openedBidi, _openedUni;
        private readonly List<TaskCompletionSource<bool>> _streamWaiters = new List<TaskCompletionSource<bool>>();
        private readonly HashSet<QuicStream> _sendMaxStreamData = new HashSet<QuicStream>();
        private readonly Queue<byte[]> _pathResponses = new Queue<byte[]>();
        private int _rrIndex;
        public Func<QuicStream, bool> OnPeerStream;          // true — поток забрал обработчик

        // Восстановление после потерь и перегрузка (RFC 9002).
        private double _srtt = 333, _rttvar = 166, _minRtt = double.MaxValue, _latestRtt;
        private bool _rttSampled;
        private int _ptoCount;
        // Порог переупорядочивания (RFC 9002 kPacketThreshold = 3), адаптивный: каждая ложная
        // потеря (пакет «потерян», а потом подтверждён) удваивает его — иначе переставленные
        // в пути пакеты резали бы окно и вызывали лишние повторы.
        private ulong _reorderThreshold = 3;
        private long _bytesInFlight, _cwnd, _ssthresh = long.MaxValue;
        private DateTime _recoveryStart = DateTime.MinValue;
        private DateTime _lastRecv = DateTime.UtcNow, _lastSend = DateTime.UtcNow;
        private readonly Timer _timer;

        public long BytesReceived, BytesSent, PacketsLost, SpuriousLosses;

        private sealed class Space
        {
            public readonly int Level;
            public QuicKeys Send, Recv;
            public ulong NextPn;
            public readonly RangeSet Received = new RangeSet(64);
            public bool AnyReceived; public ulong LargestRecv; public DateTime LargestRecvTime;
            public bool AckPending; public int AckElicitingUnacked; public DateTime AckDeadline = DateTime.MaxValue;
            public readonly SortedDictionary<ulong, SentPacket> Sent = new SortedDictionary<ulong, SentPacket>();
            public bool AnyAcked; public ulong LargestAcked;
            public DateTime LossTime = DateTime.MaxValue, LastAckElicitingSent = DateTime.MinValue;
            public readonly List<byte> CryptoOut = new List<byte>();
            public long CryptoSent;                                   // смещение следующего нового байта
            public readonly List<long[]> CryptoRetx = new List<long[]>();
            public readonly SortedDictionary<long, byte[]> CryptoIn = new SortedDictionary<long, byte[]>();
            public long CryptoInOffset;
            public readonly HashSet<ulong> LostRecently = new HashSet<ulong>(); // для подсчёта ложных потерь
            public Space(int level) { Level = level; }
        }

        private sealed class SentPacket
        {
            public ulong Pn; public DateTime Time; public int Size; public bool AckEliciting, InFlight;
            public readonly List<object> Frames = new List<object>();
        }

        private sealed class CryptoRec { public long Off; public int Len; }
        private sealed class StreamRec { public QuicStream S; public long Off; public int Len; public bool Fin; }
        private sealed class MaxDataRec { }
        private sealed class MaxStreamDataRec { public QuicStream S; }
        private sealed class ResetRec { public QuicStream S; public bool Stop; }

        public QuicConnection(IUdpTransport udp, string sni, string alpn, int maxDatagram, Action<string> log)
        {
            _udp = udp; _sni = sni; _alpn = alpn; _maxDatagram = maxDatagram;
            _log = log ?? (s => { });
            _cwnd = Math.Min(10 * maxDatagram, Math.Max(2 * maxDatagram, 14720));
            _timer = new Timer(_ => OnTimer(), null, Timeout.Infinite, Timeout.Infinite);
        }

        public bool IsClosed { get { return _closed; } }
        public bool IsReady { get { return _appReady && !_closed; } }

        // ================= подключение =================

        public async Task<bool> ConnectAsync(int timeoutMs)
        {
            lock (_lock)
            {
                _scid = ProtoBackend.Random(8);
                _dcid = ProtoBackend.Random(8);
                InstallInitialKeys();
                var tp = new List<KeyValuePair<ulong, byte[]>>
                {
                    Tp(0x01, OurIdleTimeoutMs),          // max_idle_timeout
                    Tp(0x03, 1500),                      // max_udp_payload_size
                    Tp(0x04, (ulong)OurMaxData),         // initial_max_data
                    Tp(0x05, (ulong)OurMaxStreamData),   // initial_max_stream_data_bidi_local
                    Tp(0x06, (ulong)OurMaxStreamData),   // initial_max_stream_data_bidi_remote
                    Tp(0x07, (ulong)OurMaxStreamData),   // initial_max_stream_data_uni
                    Tp(0x08, 100),                       // initial_max_streams_bidi
                    Tp(0x09, 100),                       // initial_max_streams_uni
                    new KeyValuePair<ulong, byte[]>(0x0f, _scid), // initial_source_connection_id
                    Tp(0x20, 65535)                      // max_datagram_frame_size (RFC 9221, Hysteria требует)
                };
                _tls = new QuicTls(_sni, _alpn, QuicTls.EncodeTransportParams(tp));
                _sp[0].CryptoOut.AddRange(_tls.ClientHello);
                _udp.SetReceiver(OnDatagram);
            }
            Flush();
            var done = await Task.WhenAny(_connectTcs.Task, Task.Delay(timeoutMs));
            if (done != _connectTcs.Task) { Close("рукопожатие QUIC не уложилось в " + timeoutMs + " мс"); return false; }
            return _connectTcs.Task.Result;
        }

        private static KeyValuePair<ulong, byte[]> Tp(ulong id, ulong v)
        {
            return new KeyValuePair<ulong, byte[]>(id, QuicVarInt.Encode(v));
        }

        private void InstallInitialKeys()
        {
            byte[] c, s;
            QuicKeys.InitialSecrets(_dcid, out c, out s);
            _sp[0].Send = new QuicKeys(c);
            _sp[0].Recv = new QuicKeys(s);
        }

        // ================= приём =================

        private void OnDatagram(byte[] d)
        {
            lock (_lock)
            {
                if (_closed) return;
                BytesReceived += d.Length;
                try
                {
                    int pos = 0;
                    while (pos < d.Length)
                    {
                        int next = ProcessPacket(d, pos);
                        if (next <= pos) break;
                        pos = next;
                    }
                }
                catch (QuicException ex) { CloseLocked("ошибка разбора пакета: " + ex.Message, true); }
                catch (Exception ex) { CloseLocked("сбой обработки пакета: " + ex.Message, true); }
            }
            Flush();
        }

        // Разбирает один пакет с позиции pos; возвращает позицию следующего (для склеенных).
        private int ProcessPacket(byte[] d, int pos)
        {
            byte first = d[pos];
            int p = pos + 1;
            Space sp;
            int pnOff, end;
            bool isLong = (first & 0x80) != 0;
            if (isLong)
            {
                if (d.Length - p < 6) return d.Length;
                uint version = (uint)((d[p] << 24) | (d[p + 1] << 16) | (d[p + 2] << 8) | d[p + 3]); p += 4;
                int dl = d[p++]; p += dl;
                int sl = d[p++];
                var scid = new byte[sl]; Buffer.BlockCopy(d, p, scid, 0, sl); p += sl;
                if (version == 0) { CloseLocked("сервер не поддерживает QUIC v1 (Version Negotiation)", false); return d.Length; }
                int type = (first >> 4) & 3;
                if (type == 3) { HandleRetry(d, pos, p, scid); return d.Length; }
                if (type == 0) { int tl = (int)QuicVarInt.Read(d, ref p); p += tl; }
                int len = (int)QuicVarInt.Read(d, ref p);
                pnOff = p;
                end = p + len;
                if (end > d.Length) return d.Length;
                if (type == 1) return end;                                // 0-RTT от сервера не бывает
                sp = type == 0 ? _sp[0] : _sp[1];
                if (sp.Recv == null || (type == 0 && _initialDiscarded) || (type == 2 && _handshakeDiscarded)) return end;
                if (!_gotServerCid) { _dcid = scid; _gotServerCid = true; }
            }
            else
            {
                pnOff = p + _scid.Length;
                end = d.Length;
                sp = _sp[2];
                if (sp.Recv == null) return end;
            }

            if (pnOff + 4 + 16 > end) return end;
            QuicKeys keys = sp.Recv;
            byte[] mask = keys.HpMask(d, pnOff + 4);
            byte f = (byte)(first ^ (mask[0] & (isLong ? 0x0F : 0x1F)));
            int pnLen = (f & 3) + 1;
            ulong trunc = 0;
            var header = new byte[pnOff - pos + pnLen];
            Buffer.BlockCopy(d, pos, header, 0, pnOff - pos);
            header[0] = f;
            for (int i = 0; i < pnLen; i++)
            {
                byte b = (byte)(d[pnOff + i] ^ mask[1 + i]);
                header[pnOff - pos + i] = b;
                trunc = (trunc << 8) | b;
            }
            ulong pn = QuicKeys.DecodePn(sp.LargestRecv, sp.AnyReceived, trunc, pnLen);
            var ct = new byte[end - pnOff - pnLen];
            Buffer.BlockCopy(d, pnOff + pnLen, ct, 0, ct.Length);

            byte[] plain;
            if (!isLong)
            {
                int phase = (f >> 2) & 1;
                if (phase == _recvPhase) plain = keys.Open(pn, header, ct);
                else if (_appRecvPrev != null && pn < _recvSwitchPn) plain = _appRecvPrev.Open(pn, header, ct); // запоздавший старый
                else
                {
                    // Новая фаза: ключи следующего поколения. Сервер либо начал обновление сам,
                    // либо отвечает на наше; отправку переводим, если ещё не перевели.
                    if (_appRecvNext == null) _appRecvNext = keys.NextGeneration();
                    plain = _appRecvNext.Open(pn, header, ct);
                    if (plain != null)
                    {
                        _appRecvPrev = keys;
                        sp.Recv = _appRecvNext;
                        _appRecvNext = null;
                        _recvPhase = phase;
                        _recvSwitchPn = pn;
                        if (_sendPhase != phase) { sp.Send = sp.Send.NextGeneration(); _sendPhase = phase; }
                        KeyUpdates++;
                        _log("[QUIC] Ключи 1-RTT обновлены (фаза " + phase + ").");
                    }
                }
            }
            else plain = keys.Open(pn, header, ct);
            if (plain == null) return end;                                // не расшифровался — молча отбрасываем

            _lastRecv = DateTime.UtcNow;
            if (sp.Received.Contains((long)pn)) { if (sp.Level == 2) RxDuplicates++; return end; }   // дубликат
            if (sp.Level == 2)
            {
                RxPackets++;
                if (sp.AnyReceived && pn < sp.LargestRecv) RxOutOfOrder++;
                else if (sp.AnyReceived && pn > sp.LargestRecv + 1) RxGaps += (long)(pn - sp.LargestRecv - 1);
            }
            if (!sp.AnyReceived || pn > sp.LargestRecv) { sp.LargestRecv = pn; sp.LargestRecvTime = _lastRecv; }
            sp.AnyReceived = true;
            sp.Received.Add((long)pn, (long)pn);
            bool elicit = ProcessFrames(sp, plain);
            if (elicit)
            {
                sp.AckPending = true;
                sp.AckElicitingUnacked++;
                if (sp.Level != 2 || sp.AckElicitingUnacked >= 2) sp.AckDeadline = DateTime.MinValue;
                else if (sp.AckDeadline == DateTime.MaxValue) sp.AckDeadline = _lastRecv.AddMilliseconds(AckDelayMs);
            }
            return end;
        }

        private void HandleRetry(byte[] d, int pos, int tokenStart, byte[] scid)
        {
            if (_gotServerCid || d.Length - tokenStart < 16) return;
            _token = new byte[d.Length - tokenStart - 16];
            Buffer.BlockCopy(d, tokenStart, _token, 0, _token.Length);
            _dcid = scid;
            InstallInitialKeys();
            // ClientHello целиком заново: старые Initial-пакеты сервер уже не примет.
            var s = _sp[0];
            foreach (var pkt in s.Sent.Values) if (pkt.InFlight) _bytesInFlight -= pkt.Size;
            s.Sent.Clear();
            s.CryptoRetx.Clear();
            s.CryptoRetx.Add(new long[] { 0, s.CryptoOut.Count });
            _log("[QUIC] Сервер прислал Retry — повторяю ClientHello с токеном.");
        }

        // Возвращает true, если пакет требует подтверждения.
        private bool ProcessFrames(Space sp, byte[] b)
        {
            bool elicit = false;
            int p = 0;
            while (p < b.Length)
            {
                ulong type = QuicVarInt.Read(b, ref p);
                if (type == 0x00) continue;                                  // PADDING
                if (type != 0x02 && type != 0x03 && type != 0x1c && type != 0x1d) elicit = true;
                switch (type)
                {
                    case 0x01: break;                                        // PING
                    case 0x02:
                    case 0x03: OnAckFrame(sp, b, ref p, type == 0x03); break;
                    case 0x04:                                               // RESET_STREAM
                    {
                        ulong id = QuicVarInt.Read(b, ref p); QuicVarInt.Read(b, ref p);
                        long final = (long)QuicVarInt.Read(b, ref p);
                        var s = PeerOrOwnStream(id);
                        if (s != null) { s.ResetByPeer = true; s.RecvDone = true; s.FinalSize = final; WakeReader(s); MaybeRemove(s); }
                        break;
                    }
                    case 0x05:                                               // STOP_SENDING
                    {
                        ulong id = QuicVarInt.Read(b, ref p); QuicVarInt.Read(b, ref p);
                        QuicStream s;
                        if (_streams.TryGetValue(id, out s) && !s.SendAborted)
                        {
                            s.SendAborted = true; s.ResetQueued = true; s.Retx.Clear(); WakeWriter(s);
                        }
                        break;
                    }
                    case 0x06:                                               // CRYPTO
                    {
                        long off = (long)QuicVarInt.Read(b, ref p);
                        int len = (int)QuicVarInt.Read(b, ref p);
                        var data = new byte[len]; Buffer.BlockCopy(b, p, data, 0, len); p += len;
                        OnCrypto(sp, off, data);
                        break;
                    }
                    case 0x07: { int len = (int)QuicVarInt.Read(b, ref p); p += len; break; } // NEW_TOKEN
                    case 0x10: { ulong v = QuicVarInt.Read(b, ref p); if (v > _peerMaxData) _peerMaxData = v; break; }
                    case 0x11:
                    {
                        ulong id = QuicVarInt.Read(b, ref p), v = QuicVarInt.Read(b, ref p);
                        QuicStream s;
                        if (_streams.TryGetValue(id, out s) && v > s.PeerMaxData) s.PeerMaxData = v;
                        break;
                    }
                    case 0x12: { ulong v = QuicVarInt.Read(b, ref p); if (v > _peerMaxStreamsBidi) { _peerMaxStreamsBidi = v; WakeStreamWaiters(); } break; }
                    case 0x13: { ulong v = QuicVarInt.Read(b, ref p); if (v > _peerMaxStreamsUni) _peerMaxStreamsUni = v; break; }
                    case 0x14: QuicVarInt.Read(b, ref p); break;             // DATA_BLOCKED
                    case 0x15: QuicVarInt.Read(b, ref p); QuicVarInt.Read(b, ref p); break; // STREAM_DATA_BLOCKED
                    case 0x16: case 0x17: QuicVarInt.Read(b, ref p); break;  // STREAMS_BLOCKED
                    case 0x18:                                               // NEW_CONNECTION_ID — нам хватает исходного
                    {
                        QuicVarInt.Read(b, ref p); QuicVarInt.Read(b, ref p);
                        int l = b[p++]; p += l + 16;
                        break;
                    }
                    case 0x19: QuicVarInt.Read(b, ref p); break;             // RETIRE_CONNECTION_ID
                    case 0x1a:                                               // PATH_CHALLENGE
                    {
                        var data = new byte[8]; Buffer.BlockCopy(b, p, data, 0, 8); p += 8;
                        _pathResponses.Enqueue(data);
                        break;
                    }
                    case 0x1b: p += 8; break;                                // PATH_RESPONSE
                    case 0x1c:
                    case 0x1d:                                               // CONNECTION_CLOSE
                    {
                        ulong code = QuicVarInt.Read(b, ref p);
                        if (type == 0x1c) QuicVarInt.Read(b, ref p);
                        int rl = (int)QuicVarInt.Read(b, ref p);
                        string reason = System.Text.Encoding.UTF8.GetString(b, p, Math.Min(rl, b.Length - p));
                        p += rl;
                        CloseLocked("сервер закрыл соединение: код 0x" + code.ToString("x") +
                                    (reason.Length > 0 ? " «" + reason + "»" : ""), false);
                        return false;
                    }
                    case 0x1e:                                               // HANDSHAKE_DONE
                        if (!_handshakeConfirmed) { _handshakeConfirmed = true; DiscardSpace(1); }
                        break;
                    case 0x30: p = b.Length; break;                          // DATAGRAM до конца пакета
                    case 0x31: { int len = (int)QuicVarInt.Read(b, ref p); p += len; break; }
                    default:
                        if (type >= 0x08 && type <= 0x0f) { OnStreamFrame(b, ref p, (int)type); break; }
                        throw new QuicException("неизвестный кадр 0x" + type.ToString("x"));
                }
            }
            return elicit;
        }

        // ---------- CRYPTO и ход рукопожатия ----------

        private void OnCrypto(Space sp, long off, byte[] data)
        {
            if (off + data.Length <= sp.CryptoInOffset) return;
            if (!sp.CryptoIn.ContainsKey(off) || sp.CryptoIn[off].Length < data.Length) sp.CryptoIn[off] = data;
            var chunk = new List<byte>();
            while (true)
            {
                byte[] piece = null; long pOff = 0;
                foreach (var kv in sp.CryptoIn) { if (kv.Key <= sp.CryptoInOffset) { piece = kv.Value; pOff = kv.Key; break; } break; }
                if (piece == null) break;
                sp.CryptoIn.Remove(pOff);
                int skip = (int)(sp.CryptoInOffset - pOff);
                if (skip < piece.Length)
                {
                    for (int i = skip; i < piece.Length; i++) chunk.Add(piece[i]);
                    sp.CryptoInOffset = pOff + piece.Length;
                }
            }
            if (chunk.Count == 0) return;
            if (!_tls.Feed(sp.Level, chunk.ToArray())) { CloseLocked("TLS: " + _tls.Error, true); return; }

            if (_tls.HandshakeKeysReady && _sp[1].Recv == null)
            {
                _sp[1].Send = new QuicKeys(_tls.ClientHandshakeSecret);
                _sp[1].Recv = new QuicKeys(_tls.ServerHandshakeSecret);
            }
            if (_tls.Finished && _sp[2].Recv == null)
            {
                _sp[2].Send = new QuicKeys(_tls.ClientAppSecret);
                _sp[2].Recv = new QuicKeys(_tls.ServerAppSecret);
                _sp[1].CryptoOut.AddRange(_tls.ClientFinished);
                ApplyPeerParams(QuicTls.DecodeTransportParams(_tls.PeerTransportParams));
                _appReady = true;
                _log("[QUIC] Рукопожатие завершено, ALPN «" + (_tls.NegotiatedAlpn ?? "") + "», RTT ~" + (int)_srtt + " мс.");
                _connectTcs.TrySetResult(true);
            }
        }

        private void ApplyPeerParams(Dictionary<ulong, byte[]> d)
        {
            _peerMaxData = QuicTls.ParamInt(d, 0x04, 0);
            _peerStreamDataBidi = QuicTls.ParamInt(d, 0x06, 0);      // bidi_remote — для наших потоков
            _peerStreamDataUni = QuicTls.ParamInt(d, 0x07, 0);
            _peerMaxStreamsBidi = QuicTls.ParamInt(d, 0x08, 0);
            _peerMaxStreamsUni = QuicTls.ParamInt(d, 0x09, 0);
            _peerAckDelayExp = QuicTls.ParamInt(d, 0x0a, 3);
            _peerMaxAckDelay = QuicTls.ParamInt(d, 0x0b, 25);
            ulong idle = QuicTls.ParamInt(d, 0x01, 0);
            if (idle > 0 && (long)idle < _idleTimeoutMs) _idleTimeoutMs = (long)idle;
        }

        private void DiscardSpace(int level)
        {
            var s = _sp[level];
            foreach (var pkt in s.Sent.Values) if (pkt.InFlight) _bytesInFlight -= pkt.Size;
            s.Sent.Clear();
            s.CryptoRetx.Clear();
            s.LossTime = DateTime.MaxValue;
            s.AckPending = false;
            if (level == 0) _initialDiscarded = true; else _handshakeDiscarded = true;
            _ptoCount = 0;
        }

        // ---------- ACK, потери, RTT, перегрузка ----------

        private void OnAckFrame(Space sp, byte[] b, ref int p, bool ecn)
        {
            ulong largest = QuicVarInt.Read(b, ref p);
            ulong delay = QuicVarInt.Read(b, ref p);
            ulong count = QuicVarInt.Read(b, ref p);
            ulong first = QuicVarInt.Read(b, ref p);
            var ranges = new List<ulong[]> { new[] { largest - first, largest } };
            ulong smallest = largest - first;
            for (ulong i = 0; i < count; i++)
            {
                ulong gap = QuicVarInt.Read(b, ref p), len = QuicVarInt.Read(b, ref p);
                ulong hi = smallest - gap - 2;
                ulong lo = hi - len;
                ranges.Add(new[] { lo, hi });
                smallest = lo;
            }
            if (ecn) { QuicVarInt.Read(b, ref p); QuicVarInt.Read(b, ref p); QuicVarInt.Read(b, ref p); }

            // Подтверждён пакет, который мы уже сочли потерянным, — потеря была ложной.
            if (sp.LostRecently.Count > 0)
            {
                var spurious = new List<ulong>();
                foreach (ulong pn in sp.LostRecently)
                    foreach (var r in ranges) if (pn >= r[0] && pn <= r[1]) { spurious.Add(pn); break; }
                foreach (ulong pn in spurious) { sp.LostRecently.Remove(pn); SpuriousLosses++; }
                if (spurious.Count > 0 && _reorderThreshold < 64) _reorderThreshold = Math.Min(_reorderThreshold * 2, 64);
            }

            var now = DateTime.UtcNow;
            SentPacket largestPkt = null;
            var acked = new List<SentPacket>();
            foreach (var r in ranges)
                foreach (var kv in sp.Sent)
                {
                    if (kv.Key > r[1]) break;
                    if (kv.Key >= r[0]) acked.Add(kv.Value);
                }
            if (acked.Count == 0) return;
            if (!sp.AnyAcked || largest > sp.LargestAcked) { sp.LargestAcked = largest; sp.AnyAcked = true; }
            foreach (var pkt in acked) if (pkt.Pn == largest) largestPkt = pkt;

            if (largestPkt != null && largestPkt.AckEliciting)
            {
                _latestRtt = (now - largestPkt.Time).TotalMilliseconds;
                double ackDelay = sp.Level == 2
                    ? Math.Min((double)(delay << (int)_peerAckDelayExp) / 1000.0, _peerMaxAckDelay) : 0;
                _minRtt = Math.Min(_minRtt, _latestRtt);
                double adj = _latestRtt >= _minRtt + ackDelay ? _latestRtt - ackDelay : _latestRtt;
                if (!_rttSampled) { _srtt = adj; _rttvar = adj / 2; _rttSampled = true; }
                else
                {
                    _rttvar = 0.75 * _rttvar + 0.25 * Math.Abs(_srtt - adj);
                    _srtt = 0.875 * _srtt + 0.125 * adj;
                }
            }

            foreach (var pkt in acked)
            {
                sp.Sent.Remove(pkt.Pn);
                if (pkt.InFlight)
                {
                    _bytesInFlight -= pkt.Size;
                    if (pkt.Time > _recoveryStart)
                    {
                        if (_cwnd < _ssthresh) _cwnd += pkt.Size;
                        else _cwnd += (long)_maxDatagram * pkt.Size / _cwnd;
                    }
                }
                foreach (var f in pkt.Frames)
                {
                    var sr = f as StreamRec;
                    if (sr != null) OnStreamAcked(sr);
                }
            }
            DetectLoss(sp, now);
            _ptoCount = 0;
        }

        private double LossDelayMs()
        {
            return Math.Max(1.0, 9.0 / 8.0 * Math.Max(_latestRtt, _srtt));
        }

        private void DetectLoss(Space sp, DateTime now)
        {
            if (!sp.AnyAcked) return;
            sp.LossTime = DateTime.MaxValue;
            double delay = LossDelayMs();
            DateTime lostBefore = now.AddMilliseconds(-delay);
            List<SentPacket> lost = null;
            foreach (var kv in sp.Sent)
            {
                if (kv.Key > sp.LargestAcked) break;
                var pkt = kv.Value;
                if (sp.LargestAcked - kv.Key >= _reorderThreshold || pkt.Time <= lostBefore)
                {
                    if (lost == null) lost = new List<SentPacket>();
                    lost.Add(pkt);
                }
                else
                {
                    var t = pkt.Time.AddMilliseconds(delay);
                    if (t < sp.LossTime) sp.LossTime = t;
                }
            }
            if (lost == null) return;
            DateTime latestLost = DateTime.MinValue;
            foreach (var pkt in lost)
            {
                sp.Sent.Remove(pkt.Pn);
                PacketsLost++;
                if (sp.LostRecently.Count > 2000) sp.LostRecently.Clear();
                sp.LostRecently.Add(pkt.Pn);
                if (pkt.InFlight) _bytesInFlight -= pkt.Size;
                if (pkt.Time > latestLost) latestLost = pkt.Time;
                Requeue(sp, pkt);
            }
            if (latestLost > _recoveryStart)
            {
                _recoveryStart = now;
                _cwnd = Math.Max(_cwnd / 2, 2L * _maxDatagram);
                _ssthresh = _cwnd;
            }
        }

        // Возвращает кадры потерянного пакета в очередь на повтор.
        private void Requeue(Space sp, SentPacket pkt)
        {
            foreach (var f in pkt.Frames)
            {
                var cr = f as CryptoRec;
                if (cr != null) { sp.CryptoRetx.Add(new long[] { cr.Off, cr.Len }); continue; }
                var sr = f as StreamRec;
                if (sr != null)
                {
                    if (sr.S.SendAborted) continue;
                    if (sr.Len > 0) sr.S.Retx.Add(new long[] { sr.Off, sr.Len });
                    if (sr.Fin && !sr.S.FinAcked) sr.S.FinRetx = true;
                    continue;
                }
                if (f is MaxDataRec) { _sendMaxData = true; continue; }
                var md = f as MaxStreamDataRec;
                if (md != null) { _sendMaxStreamData.Add(md.S); continue; }
                var rr = f as ResetRec;
                if (rr != null) { if (rr.Stop) rr.S.StopQueued = true; else rr.S.ResetQueued = true; }
            }
        }

        private double PtoMs(int level)
        {
            double pto = _srtt + Math.Max(4 * _rttvar, 1.0);
            if (level == 2) pto += _peerMaxAckDelay;
            return pto * (1 << Math.Min(_ptoCount, 6));
        }

        // ================= таймер =================

        private void OnTimer()
        {
            lock (_lock)
            {
                if (_closed) return;
                var now = DateTime.UtcNow;
                if ((now - _lastRecv).TotalMilliseconds > _idleTimeoutMs)
                {
                    CloseLocked("нет ответа от сервера " + _idleTimeoutMs / 1000 + " с (тайм-аут бездействия)", false);
                    return;
                }
                bool lossFired = false;
                foreach (var sp in _sp)
                {
                    if (sp.LossTime <= now) { DetectLoss(sp, now); lossFired = true; }
                }
                if (!lossFired)
                {
                    foreach (var sp in _sp)
                    {
                        if (sp.Send == null || !HasAckEliciting(sp)) continue;
                        if (sp.LastAckElicitingSent.AddMilliseconds(PtoMs(sp.Level)) <= now)
                        {
                            OnPto(sp);
                            break;
                        }
                    }
                }
                if (_appReady && (now - _lastSend).TotalMilliseconds >= KeepAliveMs) _probes = Math.Max(_probes, 1);
            }
            Flush();
        }

        private bool HasAckEliciting(Space sp)
        {
            foreach (var pkt in sp.Sent.Values) if (pkt.AckEliciting) return true;
            return false;
        }

        private void OnPto(Space sp)
        {
            _ptoCount++;
            // Самый старый неподтверждённый пакет — на повтор; сам пакет считаем потерянным
            // только для повторной отправки (байты в полёте не трогаем: его ещё могут подтвердить).
            foreach (var pkt in sp.Sent.Values)
            {
                if (!pkt.AckEliciting) continue;
                Requeue(sp, pkt);
                break;
            }
            if (sp.Level == 0 && sp.CryptoRetx.Count == 0 && !_gotServerCid)
                sp.CryptoRetx.Add(new long[] { 0, sp.CryptoOut.Count });
            _probes = 2;
        }

        private void ArmTimerLocked()
        {
            if (_closed) return;
            var now = DateTime.UtcNow;
            DateTime t = _lastRecv.AddMilliseconds(_idleTimeoutMs);
            foreach (var sp in _sp)
            {
                if (sp.LossTime < t) t = sp.LossTime;
                if (sp.Send != null && HasAckEliciting(sp))
                {
                    var pto = sp.LastAckElicitingSent.AddMilliseconds(PtoMs(sp.Level));
                    if (pto < t) t = pto;
                }
                if (sp.AckPending && sp.AckDeadline < t) t = sp.AckDeadline;
            }
            if (_appReady)
            {
                var ka = _lastSend.AddMilliseconds(KeepAliveMs);
                if (ka < t) t = ka;
            }
            long ms = (long)Math.Ceiling((t - now).TotalMilliseconds);
            if (ms < 1) ms = 1;
            if (ms > int.MaxValue) ms = int.MaxValue;
            // В UWP у Timer.Change нет перегрузки с long — только int.
            try { _timer.Change((int)ms, Timeout.Infinite); } catch (ObjectDisposedException) { }
        }

        // ================= отправка =================

        private void Flush()
        {
            var outq = new List<byte[]>();
            lock (_lock)
            {
                if (!_closed)
                {
                    for (int i = 0; i < MaxDatagramsPerFlush; i++)
                    {
                        byte[] dg = BuildDatagram();
                        if (dg == null) break;
                        outq.Add(dg);
                    }
                    ArmTimerLocked();
                }
            }
            foreach (var dg in outq)
            {
                BytesSent += dg.Length;
                try { _udp.Send(dg); } catch { }
            }
        }

        private sealed class Pending
        {
            public Space Sp; public List<byte> Payload = new List<byte>(); public SentPacket Rec = new SentPacket();
            public int HeaderLen;
        }

        // Одна датаграмма: пакеты уровней Initial → Handshake → 1-RTT, склеенные вместе.
        private byte[] BuildDatagram()
        {
            int room = _maxDatagram;
            var pkts = new List<Pending>();
            bool hasInitial = false;
            for (int lvl = 0; lvl < 3; lvl++)
            {
                var sp = _sp[lvl];
                if (sp.Send == null) continue;
                if (lvl == 0 && _initialDiscarded) continue;
                if (lvl == 1 && _handshakeDiscarded) continue;
                if (lvl == 2 && !_appReady) continue;
                int hl = HeaderLen(lvl);
                if (room < hl + 16 + 24) break;
                var pk = CollectFrames(sp, room - hl - 16, hl);
                if (pk == null) continue;
                pkts.Add(pk);
                room -= hl + pk.Payload.Count + 16;
                if (lvl == 0) hasInitial = true;
            }
            if (pkts.Count == 0) return null;

            // Датаграмма с Initial обязана быть не меньше 1200 байт (защита от усиления):
            // добиваем кадрами PADDING последний пакет.
            int total = 0;
            foreach (var pk in pkts) total += pk.HeaderLen + pk.Payload.Count + 16;
            if (hasInitial && total < MinInitialDatagram)
            {
                var last = pkts[pkts.Count - 1];
                for (int i = total; i < MinInitialDatagram; i++) last.Payload.Add(0);
            }

            var dg = new List<byte>(_maxDatagram);
            var now = DateTime.UtcNow;
            foreach (var pk in pkts)
            {
                // Защита заголовка берёт образец с 4-го байта после номера: шифротекст ≥ 20 байт.
                while (pk.Payload.Count < 4) pk.Payload.Add(0);
                byte[] packet = Seal(pk);
                dg.AddRange(packet);
                var rec = pk.Rec;
                rec.Time = now;
                rec.Size = packet.Length;
                // Учитываем только пакеты, требующие подтверждения: голые ACK не повторяются
                // и в окно перегрузки не входят.
                if (rec.AckEliciting)
                {
                    rec.InFlight = true;
                    pk.Sp.Sent[rec.Pn] = rec;
                    _bytesInFlight += rec.Size;
                    pk.Sp.LastAckElicitingSent = now;
                }
                if (pk.Sp.Level == 1 && !_initialDiscarded) DiscardSpace(0); // клиент отправил Handshake
            }
            _lastSend = now;
            return dg.ToArray();
        }

        private int HeaderLen(int lvl)
        {
            if (lvl == 2) return 1 + _dcid.Length + 4;
            int h = 1 + 4 + 1 + _dcid.Length + 1 + _scid.Length + 2 + 4;
            if (lvl == 0) h += QuicVarInt.Size((ulong)_token.Length) + _token.Length;
            return h;
        }

        private Pending CollectFrames(Space sp, int room, int headerLen)
        {
            var pk = new Pending { Sp = sp, HeaderLen = headerLen };
            var o = pk.Payload;
            var now = DateTime.UtcNow;
            bool congestionOk = _bytesInFlight < _cwnd || _probes > 0;

            // ACK: на Initial/Handshake — сразу, на 1-RTT — по сроку или попутно с данными.
            // Место под него резервируем заранее, иначе при большой отправке ACK голодали бы.
            bool ackDue = sp.AckPending && (sp.Level != 2 || sp.AckDeadline <= now);
            List<byte> ack = sp.AckPending ? BuildAck(sp, now) : null;
            if (ack != null) room -= ack.Count;

            // CRYPTO: сначала повторы, потом новое.
            if (congestionOk)
            {
                while (sp.CryptoRetx.Count > 0 && room - o.Count > 24)
                {
                    var r = sp.CryptoRetx[0];
                    int n = (int)Math.Min(r[1], room - o.Count - 16);
                    AddCrypto(pk, r[0], n);
                    if (n == r[1]) sp.CryptoRetx.RemoveAt(0); else { r[0] += n; r[1] -= n; }
                }
                while (sp.CryptoSent < sp.CryptoOut.Count && room - o.Count > 24)
                {
                    int n = (int)Math.Min(sp.CryptoOut.Count - sp.CryptoSent, room - o.Count - 16);
                    AddCrypto(pk, sp.CryptoSent, n);
                    sp.CryptoSent += n;
                }
            }

            if (sp.Level == 2 && _appReady)
            {
                while (_pathResponses.Count > 0 && room - o.Count > 10)
                {
                    o.Add(0x1b); o.AddRange(_pathResponses.Dequeue());
                    pk.Rec.AckEliciting = true;
                }
                if (_sendMaxData && room - o.Count > 10)
                {
                    _sendMaxData = false;
                    o.Add(0x10); QuicVarInt.Write(o, (ulong)_advertisedMaxData);
                    pk.Rec.Frames.Add(new MaxDataRec()); pk.Rec.AckEliciting = true;
                }
                if (_sendMaxStreamData.Count > 0)
                {
                    var list = new List<QuicStream>(_sendMaxStreamData);
                    foreach (var s in list)
                    {
                        if (room - o.Count < 20) break;
                        _sendMaxStreamData.Remove(s);
                        if (s.RecvDone) continue;
                        o.Add(0x11); QuicVarInt.Write(o, s.Id); QuicVarInt.Write(o, (ulong)s.AdvertisedMax);
                        pk.Rec.Frames.Add(new MaxStreamDataRec { S = s }); pk.Rec.AckEliciting = true;
                    }
                }
                foreach (var s in _streams.Values)
                {
                    if (room - o.Count < 30) break;
                    if (s.ResetQueued)
                    {
                        s.ResetQueued = false; s.ResetSent = true;
                        o.Add(0x04); QuicVarInt.Write(o, s.Id); QuicVarInt.Write(o, 0); QuicVarInt.Write(o, (ulong)s.SendNext);
                        pk.Rec.Frames.Add(new ResetRec { S = s }); pk.Rec.AckEliciting = true;
                    }
                    if (s.StopQueued)
                    {
                        s.StopQueued = false;
                        o.Add(0x05); QuicVarInt.Write(o, s.Id); QuicVarInt.Write(o, 0);
                        pk.Rec.Frames.Add(new ResetRec { S = s, Stop = true }); pk.Rec.AckEliciting = true;
                    }
                }
                if (congestionOk) AddStreamFrames(pk, room);
            }

            // Зонд PTO или keepalive: если ничего требующего подтверждения нет — PING, и только
            // на самом высоком уровне, где сейчас есть ключи.
            if (!pk.Rec.AckEliciting && _probes > 0 && sp.Level == ProbeLevel())
            {
                o.Add(0x01);
                pk.Rec.AckEliciting = true;
            }
            if (pk.Rec.AckEliciting && _probes > 0) _probes--;

            // ACK — в начало пакета, если он нужен сейчас или пакет и так уходит.
            if (ack != null && (ackDue || o.Count > 0))
            {
                o.InsertRange(0, ack);
                if (sp.Level == 2) AcksSent++;
                sp.AckPending = false; sp.AckElicitingUnacked = 0; sp.AckDeadline = DateTime.MaxValue;
            }

            if (o.Count == 0) return null;
            pk.Rec.Pn = sp.NextPn++;
            return pk;
        }

        private int ProbeLevel()
        {
            if (_appReady) return 2;
            if (_sp[1].Send != null && !_handshakeDiscarded) return 1;
            return 0;
        }

        private void AddCrypto(Pending pk, long off, int n)
        {
            var o = pk.Payload;
            var sp = pk.Sp;
            o.Add(0x06);
            QuicVarInt.Write(o, (ulong)off);
            QuicVarInt.Write(o, (ulong)n);
            for (int i = 0; i < n; i++) o.Add(sp.CryptoOut[(int)off + i]);
            pk.Rec.Frames.Add(new CryptoRec { Off = off, Len = n });
            pk.Rec.AckEliciting = true;
        }

        private void AddStreamFrames(Pending pk, int room)
        {
            var o = pk.Payload;
            if (_streams.Count == 0) return;
            var list = new List<QuicStream>(_streams.Values);
            int start = _rrIndex % list.Count;
            for (int k = 0; k < list.Count; k++)
            {
                var s = list[(start + k) % list.Count];
                if (s.SendAborted || s.IsUni && (s.Id & 1) != 0) continue; // чужие uni-потоки только принимаем
                // Повторы потерянного.
                while (s.Retx.Count > 0 && room - o.Count > 32)
                {
                    var r = s.Retx[0];
                    if (r[0] + r[1] <= s.SendBase) { s.Retx.RemoveAt(0); continue; }
                    if (r[0] < s.SendBase) { r[1] -= s.SendBase - r[0]; r[0] = s.SendBase; }
                    int n = (int)Math.Min(r[1], room - o.Count - 24);
                    if (n <= 0) break;
                    AddStream(pk, s, r[0], n, false);
                    if (n == r[1]) s.Retx.RemoveAt(0); else { r[0] += n; r[1] -= n; }
                }
                // Новые данные в пределах кредитов потока и соединения.
                long credit = Math.Min((long)s.PeerMaxData - s.SendNext, (long)_peerMaxData - _sentData);
                long avail = s.SendEnd - s.SendNext;
                while (avail > 0 && credit > 0 && room - o.Count > 32)
                {
                    int n = (int)Math.Min(Math.Min(avail, credit), room - o.Count - 24);
                    if (n <= 0) break;
                    bool fin = s.FinQueued && !s.FinSent && s.SendNext + n == s.SendEnd;
                    AddStream(pk, s, s.SendNext, n, fin);
                    s.SendNext += n; _sentData += n;
                    avail -= n; credit -= n;
                    if (fin) s.FinSent = true;
                }
                // FIN без данных (или его повтор).
                if (s.FinQueued && s.SendNext == s.SendEnd && (!s.FinSent || s.FinRetx) && room - o.Count > 24)
                {
                    AddStream(pk, s, s.SendEnd, 0, true);
                    s.FinSent = true; s.FinRetx = false;
                }
                if (room - o.Count <= 32) { _rrIndex = start + k + 1; return; }
            }
            _rrIndex++;
        }

        private void AddStream(Pending pk, QuicStream s, long off, int n, bool fin)
        {
            var o = pk.Payload;
            byte type = (byte)(0x08 | 0x02 | (off > 0 ? 0x04 : 0) | (fin ? 0x01 : 0));
            o.Add(type);
            QuicVarInt.Write(o, s.Id);
            if (off > 0) QuicVarInt.Write(o, (ulong)off);
            QuicVarInt.Write(o, (ulong)n);
            if (n > 0)
            {
                var tmp = new byte[n];
                s.CopyOut(off, tmp, 0, n);
                o.AddRange(tmp);
            }
            pk.Rec.Frames.Add(new StreamRec { S = s, Off = off, Len = n, Fin = fin });
            pk.Rec.AckEliciting = true;
        }

        private List<byte> BuildAck(Space sp, DateTime now)
        {
            var o = new List<byte>();
            var r = sp.Received.R;
            int last = r.Count - 1;
            ulong largest = (ulong)r[last][1];
            long delayUs = sp.Level == 2 ? (long)Math.Max(0, (now - sp.LargestRecvTime).TotalMilliseconds * 1000) : 0;
            o.Add(0x02);
            QuicVarInt.Write(o, largest);
            QuicVarInt.Write(o, (ulong)(delayUs >> 3));
            int count = Math.Min(last, 32);
            QuicVarInt.Write(o, (ulong)count);
            QuicVarInt.Write(o, (ulong)(r[last][1] - r[last][0]));
            long smallest = r[last][0];
            for (int i = last - 1; i >= last - count; i--)
            {
                QuicVarInt.Write(o, (ulong)(smallest - r[i][1] - 2));
                QuicVarInt.Write(o, (ulong)(r[i][1] - r[i][0]));
                smallest = r[i][0];
            }
            return o;
        }

        private byte[] Seal(Pending pk)
        {
            var sp = pk.Sp;
            ulong pn = pk.Rec.Pn;
            byte[] payload = pk.Payload.ToArray();
            var hdr = new List<byte>(pk.HeaderLen);
            if (sp.Level == 2)
            {
                hdr.Add((byte)(0x40 | (_sendPhase << 2) | 0x03));
                hdr.AddRange(_dcid);
            }
            else
            {
                hdr.Add((byte)(0xC0 | ((sp.Level == 0 ? 0 : 2) << 4) | 0x03));
                hdr.Add(0); hdr.Add(0); hdr.Add(0); hdr.Add(1);
                hdr.Add((byte)_dcid.Length); hdr.AddRange(_dcid);
                hdr.Add((byte)_scid.Length); hdr.AddRange(_scid);
                if (sp.Level == 0) { QuicVarInt.Write(hdr, (ulong)_token.Length); hdr.AddRange(_token); }
                int len = 4 + payload.Length + 16;
                hdr.Add((byte)(0x40 | (len >> 8))); hdr.Add((byte)len);
            }
            int pnOff = hdr.Count;
            hdr.Add((byte)(pn >> 24)); hdr.Add((byte)(pn >> 16)); hdr.Add((byte)(pn >> 8)); hdr.Add((byte)pn);
            byte[] header = hdr.ToArray();
            byte[] ct = sp.Send.Seal(pn, header, payload);
            var packet = new byte[header.Length + ct.Length];
            Buffer.BlockCopy(header, 0, packet, 0, header.Length);
            Buffer.BlockCopy(ct, 0, packet, header.Length, ct.Length);
            byte[] mask = sp.Send.HpMask(packet, pnOff + 4);
            packet[0] ^= (byte)(mask[0] & (sp.Level == 2 ? 0x1F : 0x0F));
            for (int i = 0; i < 4; i++) packet[pnOff + i] ^= mask[1 + i];
            return packet;
        }

        // ================= потоки =================

        // Открывает свой двунаправленный поток; ждёт, если сервер исчерпал лимит потоков.
        public async Task<QuicStream> OpenBidiStreamAsync()
        {
            while (true)
            {
                TaskCompletionSource<bool> wait;
                lock (_lock)
                {
                    if (_closed) return null;
                    if (_openedBidi < _peerMaxStreamsBidi)
                    {
                        var s = new QuicStream(this, _nextBidi, _peerStreamDataBidi, OurMaxStreamData);
                        _nextBidi += 4; _openedBidi++;
                        _streams[s.Id] = s;
                        return s;
                    }
                    wait = NewTcs();
                    _streamWaiters.Add(wait);
                }
                await Task.WhenAny(wait.Task, Task.Delay(10000));
            }
        }

        public QuicStream OpenUniStream()
        {
            lock (_lock)
            {
                if (_closed || _openedUni >= _peerMaxStreamsUni) return null;
                var s = new QuicStream(this, _nextUni, _peerStreamDataUni, 0);
                _nextUni += 4; _openedUni++;
                s.RecvDone = true;
                _streams[s.Id] = s;
                return s;
            }
        }

        private void WakeStreamWaiters()
        {
            foreach (var w in _streamWaiters) w.TrySetResult(true);
            _streamWaiters.Clear();
        }

        private QuicStream PeerOrOwnStream(ulong id)
        {
            QuicStream s;
            if (_streams.TryGetValue(id, out s)) return s;
            if ((id & 1) == 0) return null;                    // наш поток, уже закрытый
            // Поток сервера (HTTP/3 управляющий, QPACK…): заводим при первом кадре.
            s = new QuicStream(this, id, 0, OurMaxStreamData);
            if ((id & 2) != 0) { s.FinSent = s.FinAcked = true; }
            _streams[id] = s;
            bool taken = false;
            if (OnPeerStream != null) { try { taken = OnPeerStream(s); } catch { } }
            if (!taken) s.SendAborted = true;
            return s;
        }

        private void OnStreamFrame(byte[] b, ref int p, int type)
        {
            ulong id = QuicVarInt.Read(b, ref p);
            long off = (type & 0x04) != 0 ? (long)QuicVarInt.Read(b, ref p) : 0;
            int len = (type & 0x02) != 0 ? (int)QuicVarInt.Read(b, ref p) : b.Length - p;
            bool fin = (type & 0x01) != 0;
            var s = PeerOrOwnStream(id);
            if (s == null || s.RecvDone && !fin) { p += len; return; }
            var data = new byte[len];
            Buffer.BlockCopy(b, p, data, 0, len);
            p += len;
            if (fin) s.FinalSize = off + len;
            long endOff = off + len;
            if (endOff > s.RecvHighest)
            {
                _recvDataHighest += endOff - s.RecvHighest;
                s.RecvHighest = endOff;
            }
            if (endOff > s.RecvOffset && len > 0)
            {
                byte[] existing;
                if (!s.OutOfOrder.TryGetValue(off, out existing) || existing.Length < len) s.OutOfOrder[off] = data;
            }
            // Склеиваем непрерывное начало и отдаём читателю.
            bool delivered = false;
            while (s.OutOfOrder.Count > 0)
            {
                long k = -1; byte[] v = null;
                foreach (var kv in s.OutOfOrder) { k = kv.Key; v = kv.Value; break; }
                if (k > s.RecvOffset) break;
                s.OutOfOrder.Remove(k);
                int skip = (int)(s.RecvOffset - k);
                if (skip >= v.Length) continue;
                if (skip > 0) { var t = new byte[v.Length - skip]; Buffer.BlockCopy(v, skip, t, 0, t.Length); v = t; }
                s.Ready.Enqueue(v);
                s.RecvOffset += v.Length;
                delivered = true;
            }
            if (s.FinalSize >= 0 && s.RecvOffset >= s.FinalSize) { s.RecvDone = true; delivered = true; }
            if (delivered) WakeReader(s);
            // Чужие потоки, которые никто не читает, потребляем сразу — иначе встал бы кредит.
            if (s.SendAborted && (s.Id & 1) != 0) DrainUnread(s);
        }

        private void DrainUnread(QuicStream s)
        {
            while (s.Ready.Count > 0) { var c = s.Ready.Dequeue(); Consume(s, c.Length); }
            MaybeRemove(s);
        }

        private static void WakeReader(QuicStream s)
        {
            var w = s.ReadWaiter; s.ReadWaiter = null;
            if (w != null) w.TrySetResult(true);
        }

        private static void WakeWriter(QuicStream s)
        {
            var w = s.WriteWaiter; s.WriteWaiter = null;
            if (w != null) w.TrySetResult(true);
        }

        internal async Task<byte[]> StreamReadAsync(QuicStream s)
        {
            while (true)
            {
                TaskCompletionSource<bool> w;
                byte[] chunk = null;
                bool credit = false;
                lock (_lock)
                {
                    if (s.Ready.Count > 0)
                    {
                        chunk = s.Ready.Dequeue();
                        credit = Consume(s, chunk.Length);
                        if (s.Ready.Count == 0 && s.RecvDone) MaybeRemove(s);
                    }
                    else if (s.RecvDone || _closed) { MaybeRemove(s); return null; }
                    w = chunk == null ? (s.ReadWaiter = NewTcs()) : null;
                }
                if (chunk != null)
                {
                    if (credit) Flush();          // выдали кредит — MAX_*_DATA уходит сразу
                    return chunk;
                }
                await w.Task;
            }
        }

        // Учитывает прочитанное; true — пора выдать серверу новый кредит.
        private bool Consume(QuicStream s, int n)
        {
            bool upd = false;
            s.Consumed += n;
            if (s.AdvertisedMax - s.Consumed < OurMaxStreamData / 2 && !s.RecvDone)
            {
                s.AdvertisedMax = s.Consumed + OurMaxStreamData;
                _sendMaxStreamData.Add(s);
                upd = true;
            }
            _consumedData += n;
            if (_advertisedMaxData - _consumedData < OurMaxData / 2)
            {
                _advertisedMaxData = _consumedData + OurMaxData;
                _sendMaxData = true;
                upd = true;
            }
            return upd;
        }

        internal async Task StreamWriteAsync(QuicStream s, byte[] data)
        {
            if (data == null || data.Length == 0) return;
            int off = 0;
            while (off < data.Length)
            {
                TaskCompletionSource<bool> w = null;
                lock (_lock)
                {
                    if (_closed || s.SendAborted || s.FinQueued) throw new QuicException(_closed ? CloseReason ?? "соединение закрыто" : "поток закрыт");
                    int space = MaxStreamBuffer - s.SendLen;
                    if (space > 0)
                    {
                        int n = Math.Min(space, data.Length - off);
                        Append(s, data, off, n);
                        off += n;
                    }
                    else
                    {
                        w = NewTcs();
                        s.WriteWaiter = w;
                    }
                }
                if (w == null) Flush(); else await w.Task;
            }
        }

        private static void Append(QuicStream s, byte[] data, int off, int n)
        {
            if (s.SendBufStart + s.SendLen + n > s.SendBuf.Length)
            {
                if (s.SendLen + n <= s.SendBuf.Length && s.SendBufStart > 0)
                    Buffer.BlockCopy(s.SendBuf, s.SendBufStart, s.SendBuf, 0, s.SendLen);
                else
                {
                    var nb = new byte[Math.Max(s.SendBuf.Length * 2, s.SendLen + n)];
                    Buffer.BlockCopy(s.SendBuf, s.SendBufStart, nb, 0, s.SendLen);
                    s.SendBuf = nb;
                }
                s.SendBufStart = 0;
            }
            Buffer.BlockCopy(data, off, s.SendBuf, s.SendBufStart + s.SendLen, n);
            s.SendLen += n;
        }

        private void OnStreamAcked(StreamRec r)
        {
            var s = r.S;
            if (r.Len > 0) s.Acked.Add(r.Off, r.Off + r.Len - 1);
            if (r.Fin) s.FinAcked = true;
            // Сдвигаем подтверждённое начало и освобождаем буфер.
            while (s.Acked.R.Count > 0 && s.Acked.R[0][0] <= s.SendBase)
            {
                long newBase = s.Acked.R[0][1] + 1;
                s.Acked.R.RemoveAt(0);
                if (newBase > s.SendBase)
                {
                    int adv = (int)(newBase - s.SendBase);
                    if (adv > s.SendLen) adv = s.SendLen;
                    s.SendBufStart += adv; s.SendLen -= adv; s.SendBase += adv;
                    if (s.SendLen == 0) s.SendBufStart = 0;
                }
            }
            if (s.WriteWaiter != null && s.SendLen < MaxStreamBuffer) WakeWriter(s);
            MaybeRemove(s);
        }

        internal void StreamFinish(QuicStream s)
        {
            lock (_lock) { if (!s.SendAborted) s.FinQueued = true; }
            Flush();
        }

        internal void StreamAbort(QuicStream s)
        {
            lock (_lock)
            {
                if (!s.SendAborted && !s.FinAcked) { s.SendAborted = true; s.ResetQueued = true; s.Retx.Clear(); }
                if (!s.RecvDone) { s.StopQueued = true; s.RecvDone = true; }
                while (s.Ready.Count > 0) Consume(s, s.Ready.Dequeue().Length);
                WakeReader(s); WakeWriter(s);
            }
            Flush();
        }

        private void MaybeRemove(QuicStream s)
        {
            bool sendDone = s.SendAborted ? !s.ResetQueued : (s.FinAcked || s.IsUni && (s.Id & 1) != 0);
            bool recvDone = s.RecvDone && s.Ready.Count == 0;
            if (sendDone && recvDone) _streams.Remove(s.Id);
        }

        // ================= закрытие =================

        public void Close(string reason)
        {
            lock (_lock) { CloseLocked(reason, true); }
        }

        private void CloseLocked(string reason, bool sendClose)
        {
            if (_closed) return;
            if (sendClose)
            {
                // CONNECTION_CLOSE на самом высоком уровне, где есть ключи.
                try
                {
                    for (int lvl = 2; lvl >= 0; lvl--)
                    {
                        var sp = _sp[lvl];
                        if (sp.Send == null || (lvl == 2 && !_appReady) || (lvl == 1 && _handshakeDiscarded) || (lvl == 0 && _initialDiscarded)) continue;
                        var pk = new Pending { Sp = sp, HeaderLen = HeaderLen(lvl) };
                        pk.Payload.Add(0x1c); QuicVarInt.Write(pk.Payload, 0); QuicVarInt.Write(pk.Payload, 0); QuicVarInt.Write(pk.Payload, 0);
                        while (pk.Payload.Count < 4) pk.Payload.Add(0);
                        pk.Rec.Pn = sp.NextPn++;
                        _udp.Send(Seal(pk));
                        break;
                    }
                }
                catch { }
            }
            _closed = true;
            CloseReason = reason;
            _log("[QUIC] Соединение закрыто: " + reason);
            _connectTcs.TrySetResult(false);
            try { _timer.Dispose(); } catch { }
            foreach (var s in _streams.Values) { s.RecvDone = true; WakeReader(s); WakeWriter(s); }
            WakeStreamWaiters();
            try { _udp.Close(); } catch { }
        }

        // Обновление ключей по нашей инициативе (для теста совместимости): отправка
        // переходит на новое поколение, приём — когда сервер ответит пакетом новой фазы.
        internal bool ForceKeyUpdate()
        {
            lock (_lock)
            {
                if (!_appReady || _closed || _sendPhase != _recvPhase) return false;
                _sp[2].Send = _sp[2].Send.NextGeneration();
                _sendPhase ^= 1;
            }
            Flush();
            return true;
        }

        // Приём (1-RTT): пакеты, пришедшие не по порядку, дыры в номерах (за вычетом тех, что
        // потом догнали), повторы и наши ACK — по ним видно, что творится на пути к нам.
        public long RxPackets, RxOutOfOrder, RxGaps, RxDuplicates, AcksSent;

        public string Stats()
        {
            lock (_lock)
            {
                long lostDown = Math.Max(0, RxGaps - RxOutOfOrder);
                string rx = ". Приём: пакетов " + RxPackets + ", не по порядку " + RxOutOfOrder + ", не дошло ≈" + lostDown +
                            (RxPackets > 0 ? " (" + (lostDown * 100.0 / (RxPackets + lostDown)).ToString("F1") + "%)" : "") +
                            ", повторов " + RxDuplicates + ", ACK отправлено " + AcksSent;
                return "RTT " + (int)_srtt + " мс, окно " + _cwnd / 1024 + " КБ, потеряно пакетов " + PacketsLost +
                       " (из них ложно " + SpuriousLosses + ")" +
                       ", принято " + BytesReceived / 1024 + " КБ, отправлено " + BytesSent / 1024 + " КБ" + rx;
            }
        }
    }
}
