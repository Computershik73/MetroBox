using System;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Collections.Generic;
using Windows.Networking;
using Windows.Networking.Sockets;
using Windows.Networking.Vpn;
using Windows.Storage;
using Windows.Storage.Streams;
using Windows.Networking.Connectivity;

namespace VlessVpnTask
{
    internal enum XhttpTransportMode { StreamOne, StreamUp, PacketUp }
    internal class VlessConfig
    {
        public string Address { get; set; }
        public int Port { get; set; } = 443;
        public string Uuid { get; set; }
        public string Type { get; set; } = "tcp";
        public string Security { get; set; } = "reality";
        public string Sni { get; set; }
        public string PublicKey { get; set; }
        public string ShortId { get; set; }
        public string Path { get; set; }
        public string Host { get; set; }
        public string Flow { get; set; }
        public string Alpn { get; set; }

        // Второе звено цепочки Amnezia. Address/Port выше — это реле, которое
        // умеет доводить только до этого узла. Пока используется для разовой
        // проверки: первое соединение направляется сюда вместо сайта, чтобы
        // выяснить, принимает ли реле IP-назначение вообще.
        public string ChainExitHost { get; set; } = "";
        public int ChainExitPort { get; set; }

        // У выходного узла свои учётные данные REALITY: ключи реле ему чужие,
        // и на них он отбрасывает на прикрытие (в логе — настоящий CA-сертификат).
        public string ChainExitUuid { get; set; } = "";
        public string ChainExitPublicKey { get; set; } = "";
        public string ChainExitSni { get; set; } = "";
        public string ChainExitShortId { get; set; } = "";
        public string ChainExitFlow { get; set; } = "";

        // Конфиг второго звена. Транспорт и режим наследуются от первого
        // (оба узла — tcp/reality), а всё, что узел проверяет у клиента,
        // подменяется на его собственное. Цепочка дальше не идёт, поэтому
        // поля ChainExit* в копии остаются пустыми — иначе получилась бы
        // бесконечная вложенность.
        // Конфиг из ключей v_*: из LocalSettings (туннель) или из словаря, который приложение
        // собирает для любого профиля (настоящий пинг, RealDelayProbe). У словаря нет
        // снисходительного индексатора LocalSettings, поэтому только TryGetValue.
        internal static VlessConfig FromSettings(IDictionary<string, object> v)
        {
            string S(string k) { object o; return v.TryGetValue(k, out o) ? o as string : null; }
            int I(string k, int def) { object o; return v.TryGetValue(k, out o) && o is int i ? i : def; }
            return new VlessConfig
            {
                Address = S("v_Address"),
                Port = I("v_Port", 443),
                Uuid = S("v_Uuid"),
                Type = S("v_Type") ?? "tcp",
                Security = S("v_Security") ?? "reality",
                Sni = S("v_Sni"),
                PublicKey = S("v_PublicKey"),
                ShortId = S("v_ShortId"),
                Path = S("v_Path"),
                Host = S("v_Host"),
                Flow = S("v_Flow"),
                Alpn = S("v_Alpn"),
                XhttpMode = S("v_XhttpMode") ?? "stream-one",
                Method = S("v_SsMethod") ?? "",
                Password = S("v_SsPassword") ?? "",
                SsPrefix = S("v_SsPrefix") ?? "",
                Protocol = S("v_Protocol") ?? "",
                ObfsPassword = S("v_ObfsPassword") ?? "",
                Encryption = S("v_VlessEncryption") ?? "",
                FragmentPackets = S("v_FragPackets") ?? "",
                FragmentLength = S("v_FragLength") ?? "",
                FragmentInterval = S("v_FragInterval") ?? "",
                BypassDomains = S("v_BypassDomains") ?? "",
                ChainExitHost = S("v_ChainExitHost") ?? "",
                ChainExitPort = I("v_ChainExitPort", 0),
                ChainExitUuid = S("v_ChainExitUuid") ?? "",
                ChainExitPublicKey = S("v_ChainExitPublicKey") ?? "",
                ChainExitSni = S("v_ChainExitSni") ?? "",
                ChainExitShortId = S("v_ChainExitShortId") ?? "",
                ChainExitFlow = S("v_ChainExitFlow") ?? ""
            };
        }

        // Адрес, к которому подключаться. Туннель резолвит сервер один раз на процесс
        // (VlessVpnPlugin.ServerIp); настоящий пинг проверяет много серверов сразу и кладёт
        // адрес каждому в свой конфиг (ResolvedIp). Имя для SNI/Host остаётся в Address.
        public string ResolvedIp { get; set; }

        // Проба настоящего пинга снята по таймауту: повторы и запасные пути (H2MuxRegistry,
        // быстрый повтор после fallback REALITY, системный TLS у WebSocket) больше не нужны.
        // Без этого брошенная проба продолжала стучаться в молчащий сервер ещё десятки секунд.
        internal volatile bool Abandoned;
        public string ConnectHost
        {
            get
            {
                if (!string.IsNullOrEmpty(ResolvedIp)) return ResolvedIp;
                return string.IsNullOrEmpty(VlessVpnPlugin.ServerIp) ? Address : VlessVpnPlugin.ServerIp;
            }
        }

        public VlessConfig CloneForChainExit()
        {
            return new VlessConfig
            {
                Address = ChainExitHost,
                Port = ChainExitPort,
                Uuid = ChainExitUuid,
                PublicKey = ChainExitPublicKey,
                Sni = ChainExitSni,
                ShortId = ChainExitShortId,
                Flow = ChainExitFlow,
                Type = Type,
                Security = Security,
                Alpn = Alpn,
                Path = Path,
                Host = Host,
                XhttpMode = XhttpMode
            };
        }

        // Протокол поверх транспорта: "" — VLESS (как у всех профилей до появления поля),
        // "trojan", "vmess". Транспорт при этом остаётся в Type (tcp/ws/grpc/xhttp).
        public string Protocol { get; set; } = "";
        public string ObfsPassword { get; set; } = "";   // Hysteria 2: пароль обфускации Salamander

        // Шифрование VLESS (xray 25.8+): параметр encryption ссылки. "" или "none" — без него,
        // "mlkem768x25519plus.…" — рукопожатие ML-KEM-768 + X25519 и записи под AEAD (VlessEncryption.cs).
        public string Encryption { get; set; } = "";

        // Нарезка TLS ClientHello из подписки (xray freedom.fragment): packets, length, interval.
        public string FragmentPackets { get; set; } = "";
        public string FragmentLength { get; set; } = "";
        public string FragmentInterval { get; set; } = "";

        // Правила «мимо VPN» из подписки (routing direct), по одному в строке; встроенный
        // список российских сервисов добавляется в BypassRules.Build.
        public string BypassDomains { get; set; } = "";

        // Shadowsocks / Outline; Password — ещё и пароль Trojan
        public string Method { get; set; } = "";     // шифр AEAD
        public string Password { get; set; } = "";
        public string SsPrefix { get; set; } = "";   // маскировка начала потока (Outline)

        public string XhttpMode { get; set; } = "stream-one";
        public bool NoGrpcHeader { get; set; } = true;
        public bool NoSseHeader { get; set; } = true;
        public int XPaddingMin { get; set; } = 100;
        public int XPaddingMax { get; set; } = 1000;

        public XhttpTransportMode ResolveXhttpMode()
        {
            string m = (XhttpMode ?? "").Trim().ToLowerInvariant();
            switch (m)
            {
                case "packet-up":
                case "packetup":
                    return XhttpTransportMode.PacketUp;
                case "stream-up":
                case "streamup":
                    return XhttpTransportMode.StreamUp;
                default:
                    // auto/пусто/stream-one -> stream-one. В отличие от senko здесь
                    // НЕ выбираем packet-up для security=none: split-транспорт
                    // (XhttpSplit) в Metrobox всегда идёт через Reality, а stream-one
                    // корректно шлёт cleartext при security=none.
                    return XhttpTransportMode.StreamOne;
            }
        }

        // Определяет, включен ли режим XHTTP
        public bool IsXhttp =>
            string.Equals(Type, "xhttp", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Type, "splithttp", StringComparison.OrdinalIgnoreCase);

        public bool IsWs =>
            string.Equals(Type, "ws", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Type, "websocket", StringComparison.OrdinalIgnoreCase);

        // gRPC («gun» в xray): HTTP/2-стримы общего туннеля, см. GrpcFramer. Режим multi
        // приходит в том же поле, что и режим xhttp (v_XhttpMode ← profile.Mode).
        public bool IsGrpc =>
            string.Equals(Type, "grpc", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Type, "gun", StringComparison.OrdinalIgnoreCase);

        public bool IsGrpcMulti =>
            IsGrpc && string.Equals((XhttpMode ?? "").Trim(), "multi", StringComparison.OrdinalIgnoreCase);

        // Shadowsocks/Outline: собственный AEAD-транспорт, ни Reality, ни MUX не участвуют.
        public bool IsShadowsocks =>
            string.Equals(Type, "shadowsocks", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Type, "ss", StringComparison.OrdinalIgnoreCase);

        public bool IsTrojan => string.Equals(Protocol, "trojan", StringComparison.OrdinalIgnoreCase);
        public bool IsVmess => string.Equals(Protocol, "vmess", StringComparison.OrdinalIgnoreCase);
        public bool IsHysteria2 => string.Equals(Protocol, "hysteria2", StringComparison.OrdinalIgnoreCase);

        // Trojan/VMess: свой протокольный кодек поверх общих транспортов VlessConnection
        // (см. ProtoCodecs), только direct-режим — mux.cool и Vision у них нет.
        public bool HasProtoCodec => IsTrojan || IsVmess;

        // Только у VLESS: у Trojan/VMess/Hysteria2/Shadowsocks параметра encryption в этом смысле нет.
        public bool HasVlessEncryption =>
            !HasProtoCodec && !IsHysteria2 && !IsShadowsocks
            && (Encryption ?? "").StartsWith(VlessEncClient.Prefix, StringComparison.Ordinal);

        // xtls-rprx-vision активен только для своего flow и только на raw TCP
        // (не ws/xhttp/grpc), как и в xray-core. Vision — часть VLESS.
        public bool IsVision =>
            string.Equals((Flow ?? "").Trim(), "xtls-rprx-vision", StringComparison.OrdinalIgnoreCase)
            && !IsWs && !IsXhttp && !IsGrpc && !HasProtoCodec;

        public string ProtocolLabel => IsTrojan ? "Trojan" : IsVmess ? "VMess" : IsHysteria2 ? "Hysteria2"
                                     : IsShadowsocks ? "Shadowsocks" : HasVlessEncryption ? "VLESS+ML-KEM" : "VLESS";

        public string EffectiveXhttpMode
        {
            get
            {
                string m = (XhttpMode ?? "").Trim().ToLowerInvariant();
                if (m == "" || m == "auto")
                    return "stream-one";
                return m;
            }
        }

        public static VlessConfig Parse(string configStr)
        {
            var cfg = new VlessConfig();
            if (string.IsNullOrEmpty(configStr)) return cfg;

            var pairs = configStr.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var pair in pairs)
            {
                var kv = pair.Split(new[] { '=' }, 2);
                if (kv.Length == 2)
                {
                    string key = kv[0].Trim().ToLowerInvariant();
                    string val = kv[1].Trim();

                    switch (key)
                    {
                        case "type": cfg.Type = val; break;
                        case "security": cfg.Security = val; break;
                        case "sni": cfg.Sni = val; break;
                        case "sid":
                        case "shortid": cfg.ShortId = val; break;
                        case "flow": cfg.Flow = val; break;
                        case "path": cfg.Path = val; break;
                        case "host": cfg.Host = val; break;
                        case "alpn": cfg.Alpn = val; break;
                        case "pbk":
                        case "publickey":
                            val = val.Replace("-", "+").Replace("_", "/");
                            while (val.Length % 4 != 0) val += "=";
                            cfg.PublicKey = val;
                            break;
                    }
                }
            }
            return cfg;
        }
    }

    public sealed class VlessVpnPlugin : IVpnPlugIn
    {
        private readonly System.Threading.SemaphoreSlim _triggerWriteLock = new System.Threading.SemaphoreSlim(1, 1);
        private VpnChannel _channel;
        private VlessConfig _config;
        private volatile NatEngine _natEngine;

        private DatagramSocket _dummyTransport;
        private DatagramSocket _dummyTrigger;
        private DataWriter _triggerWriter;

        private volatile bool _disconnected = false;

        // Согласует объявление сеанса поднятым (конец Connect) с Disconnect и уборкой после
        // неудачи: они приходят с разных потоков.
        private readonly object _stateLock = new object();
        private volatile AwgEngine _awgEngine;   // AmneziaWG: работает вместо _natEngine
        private AwgConfig _awgConfig;
        private bool _netWatchActive;
        private int _netChangeBusy;   // 0/1 — защита от лавины событий NetworkStatusChanged

        public static NetworkAdapter PhysicalAdapter { get; set; }
        public static HostName PhysicalIp { get; set; }
        public static string ServerIp { get; set; }

        internal event Action Disconnected;
        internal bool IsConnected { get; private set; }
        internal bool SessionEnded => _disconnected;

        // Канал текущего сеанса — для отмены задачи системой: остановить надо именно его.
        internal VpnChannel CurrentChannel => _channel;

        // Сколько Connect выполняется прямо сейчас и сколько их уже завершилось в этом
        // процессе (любым исходом). Фоновая задача по ним решает, можно ли отпускать
        // отсрочки: пока Connect на стеке, процесс мог бы уйти из-под него на середине.
        internal static int ConnectInFlight;
        internal static int ConnectsFinished;

        // ===================== учёт подключения =====================
        //
        // Connect выполняется синхронно на потоке платформы, и пока он не вернулся,
        // система не передаёт плагину ни Disconnect, ни новый Connect. 7 октября он шёл
        // 38 с: приложение за это время успело получить «Ok» на отключение профиля и
        // открыть настройки, а процесс всё ещё дозванивался до прежнего сервера. Поэтому:
        //  - у Connect общий бюджет 25 с (меньше нельзя: AmneziaWG с тремя попытками
        //    рукопожатия по 5 с в него едва укладывается);
        //  - пока он идёт, раз в 250 мс смотрим флаг отмены от приложения: номер
        //    s_AbortSeq вырос с начала этого Connect — значит «брось, пользователь передумал»;
        //  - выход из Connect всегда попадает в журнал с длительностью и исходом.
        //
        // Бюджет меряется секундомером процесса, а не часами: шаг системного времени
        // (синхронизация по сети оператора) посреди Connect обнулял бюджет или растягивал его.

        private const int ConnectBudgetMs = 25000;
        private const int AbortPollMs = 250;

        private System.Threading.CancellationTokenSource _connectCts;
        private System.Threading.Timer _abortPoll;
        private Stopwatch _connectClock = Stopwatch.StartNew();

        // Connect отменён приложением (флагом s_AbortAt) или Disconnect пришёл посреди него.
        private volatile bool _connectAborted;

        // Чей это сеанс — для журнала и для s_State, по которому приложение судит о туннеле.
        private int _sid;
        private string _origin = "";
        private string _sessionHost = "";
        private string _sessionName = "";

        public void Connect(VpnChannel channel)
        {
            System.Threading.Interlocked.Increment(ref ConnectInFlight);
            var sw = Stopwatch.StartNew();
            _connectClock = sw;
            _connectAborted = false;

            // Номер просьбы об отмене на момент начала: отменяет только просьба, пришедшая
            // после него. Читаем первым делом, чтобы не пропустить пришедшую посреди Connect.
            // Не прочиталась — -1: точкой отсчёта станет первое удачное чтение в опросе.
            long abortSeq;
            if (!TunnelContract.TryReadAbortSeq(out abortSeq)) abortSeq = -1;

            // Прежний Connect, если он вдруг ещё идёт, новому только мешает: отменяем его.
            var cts = new System.Threading.CancellationTokenSource(ConnectBudgetMs);
            var previous = System.Threading.Interlocked.Exchange(ref _connectCts, cts);
            try { previous?.Cancel(); } catch { }
            StartAbortPoll(cts, abortSeq);

            try
            {
                ConnectCore(channel, cts.Token);
            }
            finally
            {
                StopAbortPoll();
                // CTS не освобождаем: на его токен могут быть подписаны брошенные операции
                // (DNS, попытки рукопожатия), и Dispose под ними дал бы ObjectDisposedException.
                System.Threading.Interlocked.CompareExchange(ref _connectCts, null, cts);

                string outcome = _connectAborted ? "aborted" : IsConnected ? "up" : "failed";
                System.Threading.Interlocked.Decrement(ref ConnectInFlight);
                System.Threading.Interlocked.Increment(ref ConnectsFinished);
                FileLog.Important($"[VPN PLUGIN] Connect() вернул управление за {sw.ElapsedMilliseconds} мс: {outcome}");
            }
        }

        private void StartAbortPoll(System.Threading.CancellationTokenSource cts, long baselineSeq)
        {
            StopAbortPoll();
            try
            {
                _abortPoll = new System.Threading.Timer(_ =>
                {
                    if (cts.IsCancellationRequested) return;
                    long seq;
                    if (!TunnelContract.TryReadAbortSeq(out seq)) return;   // сбой чтения: пропустим тик
                    if (baselineSeq < 0) { baselineSeq = seq; return; }      // отсчёт не прочитался в начале
                    if (seq <= baselineSeq) return;
                    _connectAborted = true;
                    string at = "";
                    long atTicks = TunnelContract.ReadAbortAtTicks();
                    if (atTicks > 0)
                    {
                        try { at = ", " + new DateTime(atTicks, DateTimeKind.Utc).ToLocalTime().ToString("HH:mm:ss.fff"); }
                        catch { }
                    }
                    FileLog.Important($"[ABORT] отмена по просьбе приложения (№{seq}{at})");
                    try { cts.Cancel(); } catch { }
                }, null, AbortPollMs, AbortPollMs);
            }
            catch (Exception ex) { FileLog.Important($"[ABORT] Не удалось завести опрос флага отмены: {ex.Message}"); }
        }

        private void StopAbortPoll()
        {
            var t = _abortPoll;
            _abortPoll = null;
            try { t?.Dispose(); } catch { }
        }

        // Точка проверки между этапами Connect: отменённое или просроченное подключение
        // дальше не идёт. Текст исключения уходит пользователю в TerminateConnection.
        private void ThrowIfConnectCancelled(System.Threading.CancellationToken ct)
        {
            if (!ct.IsCancellationRequested) return;
            throw new Exception(_connectAborted
                ? "Подключение отменено приложением."
                : $"Подключение не уложилось в {ConnectBudgetMs / 1000} с.");
        }

        // Сколько бюджета Connect осталось, мс (не меньше нуля).
        private int RemainingBudgetMs()
        {
            long left = ConnectBudgetMs - _connectClock.ElapsedMilliseconds;
            return left <= 0 ? 0 : (int)left;
        }

        // ===================== ожидания внутри Connect =====================

        private const int MuxAttempts = 3;
        private const int MuxMinAttemptBudgetMs = 9000;   // TCP до 8 с + запас на рукопожатие
        private const int MuxPauseBetweenAttemptsMs = 1000;
        private const int ConnectHandshakeGateWaitMs = 8000;
        private const int LoopbackWaitMs = 3000;

        // MUX-соединение до подъёма TUN. Раньше это были три попытки без общего предела:
        // каждая — TCP до 8 с, очередь рукопожатий без срока и само рукопожатие до 8 с, плюс
        // полторы секунды ожидания даже после последней попытки. 7 октября цикл занял 30 с из
        // 38 с всего Connect. Теперь каждая попытка ограничена остатком бюджета и отменой,
        // новая начинается, только если на неё осталось хотя бы 9 с, а пауза в 1 с стоит
        // только МЕЖДУ попытками. DNS внутри цикла больше нет: адрес сервера к этому
        // моменту уже есть всегда, без него Connect сюда не доходит.
        private async Task<VlessConnection> PreEstablishMuxAsync(System.Threading.CancellationToken ct)
        {
            for (int attempt = 1; attempt <= MuxAttempts; attempt++)
            {
                if (ct.IsCancellationRequested) return null;

                try
                {
                    PhysicalIp = GetPhysicalIpHostName();
                    if (PhysicalIp != null && PhysicalIp.IPInformation != null)
                    {
                        PhysicalAdapter = PhysicalIp.IPInformation.NetworkAdapter;
                    }

                    // Очередь рукопожатий ждём не дольше 8 с и до отмены подключения: за
                    // местами могут стоять рукопожатия гаснущего движка прошлого сеанса.
                    // Соединения внутри сеанса ждут без срока (VlessConnection).
                    var conn = new VlessConnection(_config, _channel)
                    {
                        HandshakeGateWaitMs = ConnectHandshakeGateWaitMs,
                        HandshakeGateToken = ct,
                    };
                    var start = conn.StartAsync();
                    if (await Task.WhenAny(start, Task.Delay(RemainingBudgetMs(), ct)) != start)
                    {
                        // Закрытие сокетов обрывает зависшую попытку; её исход нам уже не
                        // нужен, но ошибку читаем, чтобы она не всплыла непрочитанной.
                        try { conn.Close(); } catch { }
                        ObserveAbandoned(start);
                        FileLog.W(ct.IsCancellationRequested
                            ? $"[VPN PLUGIN] [Попытка {attempt}] Прервана: подключение отменено."
                            : $"[VPN PLUGIN] [Попытка {attempt}] Не уложилась в бюджет подключения.");
                        return null;
                    }

                    if (await start) return conn;
                    conn.Close();
                }
                catch (Exception ex)
                {
                    FileLog.W($"[VPN PLUGIN] Попытка {attempt} завершилась ошибкой: {ex.Message}");
                }

                if (attempt == MuxAttempts) break;

                int left = RemainingBudgetMs();
                if (left < MuxPauseBetweenAttemptsMs + MuxMinAttemptBudgetMs)
                {
                    FileLog.W($"[VPN PLUGIN] [Попытка {attempt}] Бюджета на новую попытку не осталось ({left} мс).");
                    break;
                }

                FileLog.W($"[VPN PLUGIN] [Попытка {attempt}] Сеть не готова. Ожидаем 1 сек...");
                try { await Task.Delay(MuxPauseBetweenAttemptsMs, ct); }
                catch (OperationCanceledException) { return null; }
            }
            return null;
        }

        // Петля loopback поднимается за доли секунды, но ждали её без срока — прямо на
        // потоке платформы. Теперь не дольше 3 с на шаг, иначе честная ошибка.
        private static void WaitLoopback(Windows.Foundation.IAsyncAction op, string what)
        {
            var t = op.AsTask();
            bool done;
            try { done = t.Wait(LoopbackWaitMs); }
            catch (AggregateException ae) { throw ae.GetBaseException(); }

            if (!done)
            {
                try { op.Cancel(); } catch { }
                ObserveAbandoned(t);
                throw new Exception($"Петля loopback не поднялась за {LoopbackWaitMs / 1000} с ({what}).");
            }
        }

        // Последняя опубликованная фаза — чтобы не затереть причину неудачи (см. PublishEnding).
        private volatile string _publishedPhase = "";

        private void PublishState(string phase, string why)
        {
            _publishedPhase = phase ?? "";

            // Владельца замка пишут один раз, сразу после захвата, и сбой той записи молча
            // проглатывается. Тогда в s_LockPid навсегда оставался номер прежнего процесса, и
            // приложение принимало каждую запись этого процесса за чужую: живой туннель так
            // и висел «подключением». Каждая публикация заодно чинит владельца.
            long pid = TunnelContract.CurrentProcessId();
            if (pid != 0 && VpnBackgroundTask.HoldsPluginLock && TunnelContract.ReadLockOwnerPid() != pid)
            {
                TunnelContract.WriteLockOwner(pid);
                FileLog.Important($"[LOCK] владелец замка в настройках был неверен — записал pid {pid}");
            }
            TunnelContract.WriteState(new TunnelState
            {
                Sid = _sid,
                Gen = System.Threading.Volatile.Read(ref ConnectGeneration),
                Pid = pid,
                Phase = phase,
                Why = why ?? "",
                Host = _sessionHost ?? "",
                Name = _sessionName ?? "",
                Origin = _origin ?? "",
            });
        }

        private string SessionTag => $"[SESSION sid={_sid} origin={_origin}]";

        private const int ReviveGuardSeconds = 10;

        private void RefuseRevive(VpnChannel channel, double secondsAgo)
        {
            string why = "MetroBox только что сам отключил этот туннель, повторное подключение отклонено. Подключитесь снова из приложения.";
            FileLog.Important($"[END] Connect через {secondsAgo:0.0} с после отключения по закрытию приложения — отказываю");

            // Если это повторный набор поверх ещё не убранного сеанса, его остатки (петля,
            // таймеры, слежение за сетью) убираем: отказанный сеанс жить не должен.
            CleanupSession();

            // Канал — из ПАРАМЕТРА: поле _channel ещё от прошлого сеанса.
            try
            {
                channel.SetErrorMessage(why);
                FileLog.Important("[END] SetErrorMessage: отправлено.");
            }
            catch (Exception ex) { FileLog.Important($"[END] SetErrorMessage не удался: {ex.Message}"); }
            try
            {
                channel.TerminateConnection(why);
                FileLog.Important("[END] TerminateConnection: отправлено.");
            }
            catch (Exception ex) { FileLog.Important($"[END] TerminateConnection не удался: {ex.Message}"); }

            PublishState(TunnelContract.PhaseFailed, "отказ: повторный набор после закрытия приложения");
            VpnBackgroundTask.RequestRelease("отказ в повторном наборе");
        }

        private void ConnectCore(VpnChannel channel, System.Threading.CancellationToken ct)
        {
            FileLog.W("[VPN PLUGIN] Connect() запущен.");

            // Кто набрал это подключение: приложение (свежий номер набора) или система
            // (центр уведомлений, повторный набор). Только для журнала и подписей.
            int sid;
            bool fromApp = TunnelContract.ConsumeDial(out sid);
            _sid = sid;
            _origin = fromApp ? "app" : "system";
            try
            {
                var values = ApplicationData.Current.LocalSettings.Values;
                _sessionHost = (values["v_Address"] as string) ?? "";
                _sessionName = (values["v_Name"] as string) ?? "";
            }
            catch { _sessionHost = ""; _sessionName = ""; }

            // Жалоба от прошлой сессии не должна висеть в UI поверх нового подключения.
            NetDiag.ClearError();

            ServerIp = null;
            PhysicalAdapter = null;
            PhysicalIp = null;
            // Фоновая задача по этому номеру узнаёт, какая активация принесла подключение:
            // её отсрочка и держит процесс до конца сеанса.
            VpnBackgroundTask.NoteConnectStarted(System.Threading.Interlocked.Increment(ref ConnectGeneration));
            _disconnected = false;
            IsConnected = false;
            SetTunnelUp(false);

            // Повторный Connect() без Disconnect() оставлял движок прошлой сессии жить:
            // его таймеры продолжали тикать (в журнале строки [POOL] шли парами), соединения
            // висели на мёртвом канале, а брошенные задачи потом всплывали как непрочитанные
            // ошибки. Гасим всё старое до создания нового.
            var staleNat = _natEngine;
            _natEngine = null;
            if (staleNat != null)
            {
                FileLog.Important("[VPN PLUGIN] Найден движок прошлой сессии — останавливаю его.");
                try { staleNat.SignalStop(); } catch { }
            }
            var staleAwg = _awgEngine;
            _awgEngine = null;
            if (staleAwg != null)
            {
                FileLog.Important("[VPN PLUGIN] Найден туннель AmneziaWG прошлой сессии — останавливаю его.");
                try { staleAwg.SignalStop(); } catch { }
            }

            // Система сама переподключает туннель, не вызывая Disconnect: в журнале
            // Connect() приходит посреди работающего соединения. Отличать такой вызов
            // от холодного старта важно — при нём DNS спрашивать бесполезно.
            bool restartOverLiveTun = staleNat != null || staleAwg != null;
            try { H2MuxRegistry.Reset(); } catch { }
            try { Hy2Pool.Reset(); } catch { }

            // Защита от воскрешения. Плагин сам гасит сеанс, когда закрыли приложение, и
            // если система не прислала Disconnect, останавливает канал сам. По образцу
            // Microsoft такая остановка заставляет систему тут же набрать профиль заново —
            // и туннель, который пользователь закрыл вместе с приложением, вернулся бы
            // сиротой, без приложения. Поэтому системный Connect вскоре после такого конца
            // отклоняем. Набор из приложения — воля пользователя, его не трогаем.
            // Проверка стоит после остановки старого движка: отказ не должен оставить
            // работать движок прошлого сеанса.
            if (!fromApp)
            {
                long endAt = TunnelContract.ReadEndRequestedAtTicks();
                if (endAt > 0)
                {
                    double ago = (DateTime.UtcNow - new DateTime(endAt, DateTimeKind.Utc)).TotalSeconds;
                    if (ago >= 0 && ago < ReviveGuardSeconds)
                    {
                        RefuseRevive(channel, ago);
                        return;
                    }
                }
            }

            PublishState(TunnelContract.PhaseConnecting, "");
            FileLog.Important($"{SessionTag} connecting: '{_sessionName}' → {_sessionHost}");

            ResetAppWatchAtConnect(restartOverLiveTun);

            _channel = channel;

            PhysicalIp = GetPhysicalIpHostName();
            if (PhysicalIp != null && PhysicalIp.IPInformation != null)
            {
                PhysicalAdapter = PhysicalIp.IPInformation.NetworkAdapter;
            }

            FileLog.Important($"[VPN PLUGIN] Физический адрес для сокетов: {PhysicalIp?.RawName}"
                      + $" (тип интерфейса {PhysicalAdapter?.IanaInterfaceType.ToString() ?? "?"}): {LastPickNote}.");

            // Следим за сменой сети (Wi-Fi ↔ LTE). Без этого PhysicalIp определялся один раз
            // здесь и больше не обновлялся: после переключения все новые сокеты продолжали
            // привязываться к исчезнувшему локальному адресу, и туннель не восстанавливался
            // до ручного переподключения.
            // Подписываемся один раз: повторный Connect без Disconnect раньше добавлял ещё
            // один обработчик, а снимался при отключении только один — каждое событие сети
            // потом обрабатывалось столько раз, сколько было переподключений.
            if (!_netWatchActive)
            {
                try
                {
                    NetworkInformation.NetworkStatusChanged += OnNetworkStatusChanged;
                    _netWatchActive = true;
                }
                catch (Exception ex) { FileLog.Important($"[NET] Не удалось подписаться на смену сети: {ex.Message}"); }
            }

            try
            {
                var localSettings = Windows.Storage.ApplicationData.Current.LocalSettings;
                try { FileLog.Verbose = (localSettings.Values["v_DebugLog"] as bool?) ?? false; } catch { }
                _config = VlessConfig.FromSettings(localSettings.Values);
                // === AmneziaWG: полностью отдельный путь ===
                // WireGuard работает на уровне IP, поэтому пользовательский TCP-стек NatEngine
                // здесь не нужен: пакет от ОС шифруется и уходит в UDP как есть.
                string awgText = localSettings.Values["v_AwgConfig"] as string;
                bool wantAwg = !string.IsNullOrEmpty(awgText) &&
                               ((_config.Type ?? "").ToLowerInvariant() == "amneziawg" ||
                                (_config.Type ?? "").ToLowerInvariant() == "awg" ||
                                (_config.Type ?? "").ToLowerInvariant() == "wireguard");
                if (wantAwg)
                {
                    ConnectAmneziaWg(awgText, restartOverLiveTun, ct);
                    return;
                }

                if (string.IsNullOrEmpty(_config.Address))
                    throw new Exception("Конфигурация VLESS в LocalSettings не найдена.");

                if (_config.IsShadowsocks && !SsCipherSpec.IsSupported(_config.Method))
                    throw new Exception($"Шифр Shadowsocks '{_config.Method}' не поддерживается. " +
                                        "Нужен aes-128-gcm, aes-192-gcm, aes-256-gcm или chacha20-ietf-poly1305.");

                FileLog.Important($"[VPN PLUGIN] Type='{_config.Type}', IsXhttp={_config.IsXhttp}, IsGrpc={_config.IsGrpc}, Path='{_config.Path}'");
                // Резолвим ДО подъёма TUN и с повторами: сразу после переключения сети
                // (особенно на только что поднятом Wi-Fi) DNS часто ещё не готов, а одной
                // попытки с таймаутом 5 с не хватало. Если ServerIp останется пустым, дальше
                // код пойдёт подключаться ПО ИМЕНИ — но разрешать его будет уже некому, кроме
                // нашего же FakeDns внутри туннеля, который вернёт фиктивный 11.17.x.x, и
                // туннель начнёт ломиться сам в себя (в логе: таймауты подключения к туннелю
                // вперемешку с DNS-запросами имени сервера). Поэтому без адреса дальше не
                // идём вовсе. Правила выбора адреса — в ResolveServerForConnect.
                ServerIp = ResolveServerForConnect(_config.Address, restartOverLiveTun, ct, "[VPN PLUGIN]");
                ThrowIfConnectCancelled(ct);

                // === РАБОЧИЙ КОМПЛЕКТ TUN-ИНТЕРФЕЙСА ===
                var ipv4List = new List<HostName> { new HostName("11.16.1.1") };
                var ipv6List = new List<HostName> { new HostName("fd00:11:16::1") };

                var routes = new VpnRouteAssignment();
                routes.ExcludeLocalSubnets = true;

                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("0.0.0.0"), 2));
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("64.0.0.0"), 2));
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("128.0.0.0"), 2));
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("192.0.0.0"), 2));
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("11.17.0.0"), 16));

                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("::"), 3));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("2000::"), 3));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("4000::"), 3));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("6000::"), 3));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("8000::"), 3));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("a000::"), 3));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("c000::"), 3));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("e000::"), 3));

                if (!string.IsNullOrEmpty(ServerIp))
                    routes.Ipv4ExclusionRoutes.Add(new VpnRoute(new HostName(ServerIp), 32));

                var dnsAssignment = new VpnDomainNameAssignment();
                var dnsInfo = new VpnDomainNameInfo(
                    ".",
                    VpnDomainNameType.Suffix,
                    new List<HostName> { new HostName("11.16.1.254") },
                    new List<HostName>());
                dnsAssignment.DomainNameList.Add(dnsInfo);

                FileLog.W("[VPN PLUGIN] Настройка сокетов ядра...");
                var loHost = new HostName("127.0.0.1");

                // Повторный Connect без Disconnect: петлю прошлого сеанса закрываем, иначе
                // её сокеты (и тот, что был отдан системе в AssociateTransport) так и
                // оставались открытыми до конца процесса.
                DisposeLoopback();

                _dummyTrigger = new DatagramSocket();
                WaitLoopback(_dummyTrigger.BindEndpointAsync(loHost, ""), "привязка триггера");
                string triggerPort = _dummyTrigger.Information.LocalPort;

                _dummyTransport = new DatagramSocket();
                _channel.AssociateTransport(_dummyTransport, null);
                WaitLoopback(_dummyTransport.BindEndpointAsync(loHost, ""), "привязка транспорта");
                string transportPort = _dummyTransport.Information.LocalPort;

                WaitLoopback(_dummyTransport.ConnectAsync(loHost, triggerPort), "соединение транспорта");
                WaitLoopback(_dummyTrigger.ConnectAsync(loHost, transportPort), "соединение триггера");

                FileLog.W($"[VPN PLUGIN] Дамми-петля поднята: {transportPort}->{triggerPort}");

                _triggerWriter = new DataWriter(_dummyTrigger.OutputStream);

                // ИСПРАВЛЕНО: Режим переключается динамически в зависимости от конфига 
                // (xhttp требует DirectMode, стандартный tcp будет работать через MUX)
                // vision несовместим с MUX (xray запрещает mux при xtls-rprx-vision),
                // поэтому vision-профили тоже работают в per-flow DIRECT-режиме.
                // Shadowsocks мультиплексора не имеет вовсе — только per-flow соединения.
                // gRPC — как xhttp stream-one: каждый поток — свой стрим общего H2-туннеля.
                // Trojan/VMess — свой протокол на каждое соединение (mux.cool у них нет).
                // Шифрование VLESS — своё рукопожатие на соединение (билет 0-RTT общий).
                bool direct = _config.IsXhttp || _config.IsWs || _config.IsVision || _config.IsShadowsocks || _config.IsGrpc
                              || _config.HasProtoCodec || _config.IsHysteria2 || _config.HasVlessEncryption;

                FileLog.Important($"[VPN PLUGIN] Протокол: {_config.ProtocolLabel}. Выбран режим: " +
                                  $"{(direct ? "DIRECT (shadowsocks/trojan/vmess/xhttp/grpc/ws/vision без mux)" : "MUX")}");

                // Российские сервисы, не пускающие иностранные IP, — мимо VPN (NatEngine → BypassConn).
                bool bypassOn = true;
                try { if (localSettings.Values["v_BypassEnabled"] is bool bb) bypassOn = bb; } catch { }
                bool rulesFromSub = false;
                BypassRules.Current = bypassOn ? BypassRules.ForSession(_config.BypassDomains, out rulesFromSub) : null;
                FileLog.Important(!bypassOn
                    ? "[BYPASS] Выключено: весь трафик идёт через VPN."
                    : rulesFromSub
                        ? $"[BYPASS] Мимо VPN: {BypassRules.Current.Count} правил подписки (встроенный список не нужен — решает провайдер)."
                        : $"[BYPASS] Мимо VPN: встроенный список российских сервисов, {BypassRules.Current.Count} правил (у подписки своих нет).");

                _natEngine = new NatEngine();
                _natEngine.Channel = _channel;
                _natEngine.Config = _config;
                _natEngine.DirectMode = direct;
                _natEngine.TriggerDecapsulate = () =>
                {
                    Task.Run(async () =>
                    {
                        var writer = _triggerWriter;
                        if (writer == null || _natEngine == null) return;

                        await _triggerWriteLock.WaitAsync();
                        try
                        {
                            writer.WriteByte(1);
                            await writer.StoreAsync();
                        }
                        catch { }
                        finally { _triggerWriteLock.Release(); }
                    });
                };
                _natEngine.Start();

                if (!direct)
                {
                    FileLog.W("[VPN PLUGIN] Предустановка MUX-соединения до запуска TUN...");
                    VlessConnection preConn = null;
                    try
                    {
                        preConn = Task.Run(() => PreEstablishMuxAsync(ct)).GetAwaiter().GetResult();
                    }
                    catch (Exception ex)
                    {
                        FileLog.W($"[VPN PLUGIN ERROR] Исключение в задаче MUX: {ex.Message}");
                    }

                    if (preConn == null)
                    {
                        ThrowIfConnectCancelled(ct);
                        throw new Exception("Reality/MUX handshake до TUN не удался (все попытки исчерпаны).");
                    }

                    _natEngine.SetPreEstablishedMux(preConn);
                    FileLog.W("[VPN PLUGIN] MUX поднят ДО TUN успешно.");
                }
                else
                {
                    FileLog.Important("[VPN PLUGIN] DIRECT-режим (xhttp без mux): соединения открываются по требованию, пред-канал не нужен.");
                    // Hysteria 2: одно QUIC-соединение на все потоки — поднимаем его заранее, в фоне,
                    // чтобы первое соединение приложения не ждало рукопожатие QUIC и авторизацию.
                    if (_config.IsHysteria2) { var warm = Hy2Pool.GetAsync(_config); }
                }

                ThrowIfConnectCancelled(ct);
                _channel.StartWithMainTransport(
                    ipv4List, ipv6List, null, routes, dnsAssignment,
                    1400, 1400, true, _dummyTransport);

                FileLog.W("[VPN PLUGIN] TUN СЕТЬ ЗАПУЩЕНА СИСТЕМОЙ!");
                MarkUp(true);
            }
            catch (Exception ex)
            {
                FailConnect(channel, ex.Message, restartOverLiveTun);
            }
        }

        // Объявить сеанс поднятым — под замком, согласованно с Disconnect. Если пока TUN
        // поднимался, приложение отменило подключение или пришёл Disconnect, «up» не
        // публикуем: раньше в таком случае v_TunnelUp, таймеры и плитка «подключено»
        // появлялись уже ПОСЛЕ разрыва, и приложение видело живой туннель, которого нет.
        // Канал система к этому моменту уже запустила, поэтому отменённый сеанс завершаем
        // её же путём — отключением профиля.
        //
        // Под замком не только решение, но и сама публикация. Когда под замком было одно
        // решение, Disconnect (отмена задачи системой, запасной путь EndSession), пришедший
        // сразу после него, успевал разобрать сеанс, а публикация шла следом: процесс
        // уходил с v_TunnelUp=true, живыми таймерами, плиткой «подключено» и «up» в s_State
        // поверх «down». Disconnect и уборка после неудачи отмечают _disconnected под этим же
        // замком ДО разбора, поэтому теперь их разбор всегда идёт после публикации.
        // Под замком идут короткие синхронные вызовы: записи LocalSettings и одно обновление
        // плитки (TileUpdater.Update). Обратно в плагин они не ходят, так что взаимной
        // блокировки нет, но параллельный Disconnect ждёт их окончания. Тяжёлого сюда не
        // добавлять.
        private bool MarkUp(bool withWatchdog)
        {
            lock (_stateLock)
            {
                bool cancelled = _connectAborted || _disconnected;
                // Для системы канал поднят, даже если сеанс отменён: процесс должен дожить
                // до её Disconnect, а правило отпускания задачи смотрит на IsConnected.
                IsConnected = !_disconnected;

                if (!cancelled)
                {
                    SetTunnelUp(true);
                    if (withWatchdog) StartWatchdog();
                    PublishTile();
                    PublishState(TunnelContract.PhaseUp, "");
                    FileLog.Important($"{SessionTag} up");

                    // Наблюдение за приложением — последним: его первый тик идёт сразу (на
                    // другом потоке) и может тут же завершить сеанс — переподключение после
                    // закрытия приложения. Его «сеанс завершается» должно лечь в s_State
                    // после «up», а не перед ним.
                    StartAppWatch();
                    return true;
                }
            }

            // Вне замка: завершение сеанса уходит к службе VPN, держать замок незачем.
            FileLog.Important($"{SessionTag} TUN поднят, но подключение уже отменено — «up» не публикую, завершаю сеанс.");
            EndSessionFromPlugin("отмена из приложения");
            return false;
        }

        // Connect не удался. Раньше отсюда звался Disconnect(_channel): он останавливал
        // канал и поднимал событие отключения, то есть назначал выход процесса, пока вызов
        // платформы ещё стоял на стеке. Только после этого шёл TerminateConnection — без
        // try/catch, после остановки канала и по полю _channel, которое повторный Connect
        // мог уже переписать. Теперь:
        //  - ресурсы сеанса освобождаются без Stop() и без события отключения;
        //  - причина уходит в s_State и пользователю (SetErrorMessage);
        //  - первое подключение завершается штатно — TerminateConnection на канале из
        //    ПАРАМЕТРА; при повторном Connect поверх живого TUN документация
        //    TerminateConnection не велит, там старый канал ещё поднят — просим систему
        //    отключить профиль;
        //  - отпустить задачу просим в самом конце; правило отпускания дождётся, пока
        //    Connect вернёт управление.
        private void FailConnect(VpnChannel channel, string why, bool restartOverLiveTun)
        {
            FileLog.Important($"[VPN PLUGIN ERROR] {why}");
            CleanupSession();
            PublishState(TunnelContract.PhaseFailed, why);
            FileLog.Important($"{SessionTag} failed: {why}");

            try
            {
                channel.SetErrorMessage(why);
                FileLog.Important("[VPN PLUGIN] SetErrorMessage: отправлено.");
            }
            catch (Exception ex) { FileLog.Important($"[VPN PLUGIN] SetErrorMessage не удался: {ex.Message}"); }

            if (!restartOverLiveTun)
            {
                try
                {
                    channel.TerminateConnection(why);
                    FileLog.Important("[VPN PLUGIN] TerminateConnection: отправлено.");
                }
                catch (Exception ex) { FileLog.Important($"[VPN PLUGIN] TerminateConnection не удался: {ex.Message}"); }
            }
            else
            {
                EndSessionFromPlugin(why);
            }

            VpnBackgroundTask.RequestRelease("подключение не удалось");
        }

        // Disconnect без Stop() и без события отключения — для неудавшегося Connect.
        private void CleanupSession()
        {
            lock (_stateLock)
            {
                if (_disconnected) return;
                _disconnected = true;
            }
            FileLog.Important("[VPN PLUGIN] Connect не удался: освобождаю ресурсы сеанса (канал не трогаю).");
            ReleaseSessionResources();
            IsConnected = false;
        }

        public void Disconnect(VpnChannel channel)
        {
            // Если плагин сам попросил систему отключить профиль, вот он, ответ системы:
            // запасной путь с остановкой канала больше не нужен.
            try { _endSignal?.TrySetResult(true); } catch { }

            // Disconnect посреди Connect (отмена задачи системой, запасной путь EndSession):
            // подключение бросаем сразу, а не после всех его попыток.
            if (System.Threading.Volatile.Read(ref ConnectInFlight) > 0)
            {
                _connectAborted = true;
                FileLog.Important("[VPN PLUGIN] Disconnect посреди Connect — отменяю подключение.");
            }
            try { System.Threading.Volatile.Read(ref _connectCts)?.Cancel(); } catch { }

            bool reentrant;
            lock (_stateLock)
            {
                reentrant = _disconnected;
                _disconnected = true;
            }
            if (reentrant)
            {
                // Ресурсы уже освобождены (наш собственный Disconnect, уборка после
                // неудачного Connect). Раньше эта ветка молчала, и Disconnect системы,
                // пришедший после нашей уборки, в журнале не был виден вовсе.
                FileLog.Important("[VPN PLUGIN] Disconnect: сеанс уже закрыт — только останавливаю канал.");
                try { channel?.Stop(); } catch { }
                return;
            }

            FileLog.Important("[VPN PLUGIN] Disconnect: освобождаю ресурсы...");
            ReleaseSessionResources();

            try { channel?.Stop(); } catch { }

            IsConnected = false;
            PublishState(TunnelContract.PhaseDown, "");
            FileLog.Important($"{SessionTag} down");

            // Фоновая задача по этому событию отпускает отсрочки сеанса.
            try { Disconnected?.Invoke(); } catch { }
            FileLog.Important("[VPN PLUGIN] Disconnect: ресурсы освобождены.");
        }

        // Всё, что держит сеанс, кроме самого канала: общая часть Disconnect и уборки
        // после неудавшегося Connect.
        private void ReleaseSessionResources()
        {
            SetTunnelUp(false);
            try { LiveTile.ShowDisconnected(); } catch { }

            // Снимаем слежение за сетью раньше всего: иначе события, прилетающие уже во
            // время разрыва, дёргали бы сброс на гаснущем движке.
            if (_netWatchActive)
            {
                try { NetworkInformation.NetworkStatusChanged -= OnNetworkStatusChanged; } catch { }
                _netWatchActive = false;
            }

            StopWatchdog();
            StopAppWatch();

            try { H2MuxRegistry.Reset(); } catch { }
            try { Hy2Pool.Reset(); } catch { }
            try { _awgEngine?.SignalStop(); } catch { }
            _awgEngine = null;

            // Остановленный движок раньше оставался в поле: Encapsulate продолжал кормить его
            // пакетами (в журнале — строки ENCAP после Disconnect), а следующий Connect в том
            // же процессе принимал его за «живой TUN» и пропускал DNS.
            var nat = _natEngine;
            _natEngine = null;
            try { nat?.SignalStop(); } catch { }

            DisposeLoopback();
        }

        // Петля loopback сеанса: писатель триггера и оба сокета. Писатель — первым: он
        // пишет в поток сокета-триггера. Поля обнуляются до Dispose, чтобы триггер
        // Decapsulate, сработавший в этот момент, не взял уже закрытый объект.
        private void DisposeLoopback()
        {
            var writer = _triggerWriter;
            _triggerWriter = null;
            try { writer?.Dispose(); } catch { }

            var transport = _dummyTransport;
            _dummyTransport = null;
            try { transport?.Dispose(); } catch { }

            var trigger = _dummyTrigger;
            _dummyTrigger = null;
            try { trigger?.Dispose(); } catch { }
        }

        // ===================== плагин сам завершает сеанс =====================
        //
        // Раньше плагин, решив закончить сеанс сам (закрыли приложение, Connect не удался),
        // звал собственный Disconnect, то есть channel.Stop(). В образце Microsoft прямо
        // сказано, что так делать нельзя: после остановки канала самим плагином система
        // тут же набирает профиль заново. Плагин должен попросить систему отключить
        // ПРОФИЛЬ (VpnManagementAgent.DisconnectProfileAsync), и тогда система сама зовёт
        // наш Disconnect — штатный путь со всей уборкой.
        //
        // Ждать DisconnectProfileAsync на потоке платформы нельзя: отключая профиль,
        // система сама полезет в плагин, и вышла бы взаимная блокировка. Поэтому всё —
        // в Task.Run. Если за 6 с после просьбы Disconnect так и не пришёл, останавливаем
        // канал сами, как раньше; повторный набор после этого отсекает защита от
        // воскрешения в начале Connect.

        private const int EndProfileTimeoutMs = 8000;
        private const int EndFallbackMs = 6000;

        // «Отключить» в приложении (TunnelContract.RequestDisconnect). Профиль приложение
        // отключает само, поэтому здесь его не трогаем, а только ждём Disconnect службы VPN
        // AppDisconnectFallbackMs и, не дождавшись, останавливаем канал сами. Срок короче
        // обычного: приложение ждёт конца сеанса 8 с, и пользователь смотрит на кнопку.
        private const int AppDisconnectFallbackMs = 3000;
        private volatile bool _endForAppRequest;

        internal void EndSessionForAppRequest()
        {
            _endForAppRequest = true;
            EndSessionFromPlugin("«Отключить» в приложении");
        }

        private int _endingSession;                        // 0/1: идёт EndSessionFromPlugin
        private volatile TaskCompletionSource<bool> _endSignal;   // взводит Disconnect

        // Последняя просьба завершить сеанс: номер подключения, к которому она относится, и
        // повод. Пишется ДО попытки занять завершение, поэтому не теряется, даже если
        // завершение уже идёт. Раньше повторная просьба на это время просто отбрасывалась:
        // если пока плагин ждал ответа службы VPN, система успевала переподключить туннель,
        // идущее завершение видело новый номер, решало «это чужой сеанс» и уходило, а
        // просьба нового сеанса уже была выброшена — туннель оставался без приложения и
        // без наблюдения, а неудавшийся повторный Connect оставлял канал незакрытым.
        private int _endWantedGen;
        private volatile string _endWantedReason = "";
        private volatile bool _endWantedForApp;   // повод — закрытие приложения

        // Плагин ждёт, пока система отключит профиль. Отпускать задачу в это время рано:
        // процесс могли бы снять, и отключение профиля оборвалось бы на середине.
        internal bool EndingSession => System.Threading.Volatile.Read(ref _endingSession) == 1;

        // appClosed — повод в том, что приложения больше нет. Такую просьбу для следующего
        // сеанса доводим, только если приложение так и не вернулось.
        internal void EndSessionFromPlugin(string reason, bool appClosed = false)
        {
            int gen = System.Threading.Volatile.Read(ref ConnectGeneration);
            _endWantedReason = reason ?? "";
            _endWantedForApp = appClosed;
            RaiseEndWantedGen(gen);

            if (System.Threading.Interlocked.Exchange(ref _endingSession, 1) == 1)
            {
                FileLog.Important($"[END] Сеанс уже завершается — повторный запрос ({reason}, подключение #{gen}) запомнил: доведу его, когда кончится текущий.");
                return;
            }

            // Сразу, здесь же, а не в задаче: каждая миллисекунда с «up» в s_State — окно,
            // в которое перезапущенное приложение подхватит кончающийся сеанс.
            PublishEnding(reason);
            Task.Run(() => EndSessionRunAsync(gen));
        }

        // Сеанс решено завершить — публикуем это до первой просьбы к службе VPN. Раньше
        // s_State говорила «up» всё время, пока плагин ждал ответа службы (до 8 с, а с
        // запасным путём и дольше), и быстро перезапущенное приложение подхватывало сеанс,
        // который вот-вот кончится, а через секунду само закрывалось, увидев его конец. С
        // фазой down приложение видит «процесс доживает» и ждёт его ухода. После неудачного
        // Connect фаза уже failed, и её причину не затираем.
        private void PublishEnding(string reason)
        {
            if (string.Equals(_publishedPhase, TunnelContract.PhaseFailed, StringComparison.Ordinal)) return;
            PublishState(TunnelContract.PhaseDown, "сеанс завершается: " + reason);
        }

        // Номер подключения в просьбе только растёт: более ранняя просьба не должна затирать
        // более позднюю, если потоки записали их в обратном порядке.
        private void RaiseEndWantedGen(int gen)
        {
            while (true)
            {
                int seen = System.Threading.Volatile.Read(ref _endWantedGen);
                if (seen >= gen) return;
                if (System.Threading.Interlocked.CompareExchange(ref _endWantedGen, gen, seen) == seen) return;
            }
        }

        // Довести просьбу о новом сеансе можно, если её повод в силе: просьба «приложение
        // закрыто» теряет силу, когда приложение снова открыто.
        private bool EndReasonStillHolds()
        {
            return !_endWantedForApp ||
                   TunnelContract.ProbeLock(TunnelContract.AppLockName) != LockState.Held;
        }

        // Само завершение. Круг: попросить систему отключить профиль, ждать её Disconnect до
        // 6 с, не дождались — остановить канал самим. Если пока ждали, система пришла с новым
        // подключением, его канал не наш, и трогать его можно, только если и его просили
        // завершить — тогда идёт следующий круг уже для него.
        private async Task EndSessionRunAsync(int firstGen)
        {
            int handledGen = firstGen;
            TaskCompletionSource<bool> signal = null;
            try
            {
                for (int round = 1; ; round++)
                {
                    // Первый круг — для того подключения, о котором просили; следующие — для
                    // того, что идёт сейчас (их просили завершить, иначе круга бы не было).
                    int gen = round == 1 ? firstGen : System.Threading.Volatile.Read(ref ConnectGeneration);
                    handledGen = gen;
                    string reason = _endWantedReason;
                    signal = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _endSignal = signal;

                    FileLog.Important(round == 1
                        ? $"[END] Завершаю сеанс ({reason}): прошу систему отключить профиль."
                        : $"[END] Завершаю и новый сеанс ({reason}, подключение #{gen}, круг {round}): прошу систему отключить профиль.");

                    // Первый круг опубликовал это ещё в EndSessionFromPlugin; новый сеанс
                    // успел записать о себе connecting или up.
                    if (round > 1) PublishEnding(reason);

                    // По просьбе приложения профиль оно отключает само — второй такой вызов из
                    // плагина повис бы на той же службе VPN.
                    bool appAsked = round == 1 && _endForAppRequest;
                    _endForAppRequest = false;
                    if (!appAsked)
                    {
                        try { await DisconnectOwnProfilesAsync(); }
                        catch (Exception ex) { FileLog.Important($"[END] Отключение профилей не удалось: {ex.Message}"); }
                    }

                    TunnelContract.MarkEndRequested();

                    int fallbackMs = appAsked ? AppDisconnectFallbackMs : EndFallbackMs;
                    if (await Task.WhenAny(signal.Task, Task.Delay(fallbackMs)) == signal.Task)
                    {
                        // Disconnect системы закрывает тот сеанс, что идёт сейчас, каким бы ни
                        // был его номер.
                        handledGen = System.Threading.Volatile.Read(ref ConnectGeneration);
                        FileLog.Important("[END] Система прислала Disconnect — сеанс завершён штатно.");
                        return;
                    }

                    if (System.Threading.Volatile.Read(ref ConnectGeneration) == gen)
                    {
                        FileLog.Important($"[END] fallback: система не прислала Disconnect за {fallbackMs / 1000} с — останавливаю канал сам");
                        // Отметку обновляем: на остановку канала система может ответить новым
                        // набором, и защита от воскрешения должна считать время от этого момента,
                        // а не от просьбы, сделанной до 14 с назад.
                        TunnelContract.MarkEndRequested();
                        try { Disconnect(_channel); }
                        catch (Exception ex) { FileLog.Important($"[END] fallback: Disconnect не удался: {ex.Message}"); }
                        return;
                    }

                    // Пока ждали, система пришла с новым подключением: его канал не наш.
                    if (System.Threading.Volatile.Read(ref _endWantedGen) <= gen)
                    {
                        FileLog.Important("[END] Disconnect не пришёл, но началось новое подключение — канал не трогаю.");
                        return;
                    }
                    if (!EndReasonStillHolds())
                    {
                        // Наблюдение за приложением вернёт finally.
                        FileLog.Important("[END] Новый сеанс тоже просили завершить (приложение закрыто), но приложение снова открыто — сеанс не трогаю.");
                        return;
                    }
                    FileLog.Important("[END] Пока ждали, началось новое подключение, и его тоже просили завершить — завершаю и его.");
                }
            }
            catch (Exception ex)
            {
                FileLog.Important($"[END] Ошибка завершения сеанса: {ex.Message}");
            }
            finally
            {
                if (signal != null && ReferenceEquals(_endSignal, signal)) _endSignal = null;
                System.Threading.Volatile.Write(ref _endingSession, 0);

                // Просьба могла прийти между последней проверкой и снятием флага: её автор
                // увидел «уже завершается» и ушёл, рассчитывая на нас. Доводим её сами.
                bool newerWanted = System.Threading.Volatile.Read(ref _endWantedGen) > handledGen;
                if (newerWanted && EndReasonStillHolds())
                {
                    FileLog.Important("[END] Пока шло завершение, сеанс просили завершить ещё раз — начинаю снова.");
                    EndSessionFromPlugin(_endWantedReason, _endWantedForApp);
                }
                else
                {
                    // Просьбу нового сеанса сняло возвращение приложения: тик, который её
                    // подал, наблюдение остановил, и его надо вернуть.
                    if (newerWanted) RearmAppWatchIfUp();

                    // Просьба отпустить задачу от Disconnect могла прийти, пока мы ждали
                    // ответа службы VPN, и тогда её отложили. Просим снова: правило само
                    // откажется, если в процессе уже идёт новый сеанс.
                    VpnBackgroundTask.RequestRelease("сеанс завершён плагином");
                }
            }
        }

        // Наблюдение за приложением остановил тик, который попросил завершить сеанс. Если
        // просьба отменилась (приложение вернулось), а сеанс жив, наблюдение нужно снова —
        // иначе следующее закрытие приложения никто бы не заметил.
        private void RearmAppWatchIfUp()
        {
            if (_disconnected || !IsConnected) return;
            FileLog.Important("[APP WATCH] Возобновляю наблюдение за приложением.");
            StartAppWatch();
        }

        // Наши профили — те, что привязаны к этому пакету. На W10M профиль, созданный в
        // настройках вручную, показывает пустое имя пакета плагина, поэтому пустое тоже
        // считаем своим (то же правило, что и в приложении). Профили отключаем
        // параллельно, каждый не дольше 8 с: служба VPN выполняет такие вызовы по очереди,
        // и один зависший не должен держать остальные.
        private static async Task DisconnectOwnProfilesAsync()
        {
            string family = "";
            try { family = Windows.ApplicationModel.Package.Current.Id.FamilyName; } catch { }

            var agent = new VpnManagementAgent();
            var profiles = await agent.GetProfilesAsync();

            var calls = new List<Task>();
            foreach (var p in profiles)
            {
                var plug = p as VpnPlugInProfile;
                if (plug == null) continue;
                string pfn = plug.VpnPluginPackageFamilyName;
                if (!string.IsNullOrEmpty(pfn) && !string.Equals(pfn, family, StringComparison.OrdinalIgnoreCase))
                    continue;
                calls.Add(DisconnectProfileLoggedAsync(agent, plug));
            }

            if (calls.Count == 0)
            {
                FileLog.Important("[END] Своих профилей VPN не найдено — отключать нечего.");
                return;
            }
            await Task.WhenAll(calls);
        }

        private static async Task DisconnectProfileLoggedAsync(VpnManagementAgent agent, VpnPlugInProfile profile)
        {
            string name = profile.ProfileName;
            var sw = Stopwatch.StartNew();
            try
            {
                var call = agent.DisconnectProfileAsync(profile).AsTask();
                if (await Task.WhenAny(call, Task.Delay(EndProfileTimeoutMs)) != call)
                {
                    ObserveAbandoned(call);
                    FileLog.Important($"[END] DisconnectProfileAsync('{name}') = нет ответа за {sw.ElapsedMilliseconds} мс");
                    return;
                }
                var status = await call;
                FileLog.Important($"[END] DisconnectProfileAsync('{name}') = {status} за {sw.ElapsedMilliseconds} мс");
            }
            catch (Exception ex)
            {
                FileLog.Important($"[END] DisconnectProfileAsync('{name}') — ошибка за {sw.ElapsedMilliseconds} мс: {ex.Message}");
            }
        }

        public void Encapsulate(VpnChannel channel, VpnPacketBufferList packets, VpnPacketBufferList encapulatedPackets)
        {
            var awg = _awgEngine;
            if (awg != null)
            {
                uint n = packets.Size;
                for (uint i = 0; i < n; i++)
                {
                    var pkt = packets.RemoveAtBegin();
                    awg.ProcessPacketFromOs(pkt);
                    packets.Append(pkt);
                }
                return;
            }

            var engine = _natEngine;
            if (engine == null) return;

            uint count = packets.Size;
            if (FileLog.Verbose) FileLog.W($"[ENCAP] Вызван, пакетов от ОС: {count}");
            for (uint i = 0; i < count; i++)
            {
                var packet = packets.RemoveAtBegin();
                engine.ProcessPacketFromOs(packet);
                packets.Append(packet);
            }
        }

        public void Decapsulate(VpnChannel channel, VpnPacketBuffer encapBuffer, VpnPacketBufferList decapsulatedPackets, VpnPacketBufferList controlPacketsToSend)
        {
            var awg = _awgEngine;
            if (awg != null)
            {
                awg.ResetTriggerPending();
                int done = 0;
                while (done < 256 && awg.HasPendingOsRx())
                {
                    VpnPacketBuffer buf;
                    try { buf = channel.GetVpnReceivePacketBuffer(); }
                    catch (Exception ex) { FileLog.W($"[AWG DECAP] Пул буферов исчерпан: {ex.Message}"); break; }
                    if (buf == null) break;

                    byte[] raw;
                    if (!awg.TryDequeueOsRx(out raw)) break;
                    try
                    {
                        uint safe = (uint)Math.Min(raw.Length, buf.Buffer.Capacity);
                        System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions.CopyTo(raw, 0, buf.Buffer, 0, (int)safe);
                        buf.Buffer.Length = safe;
                        decapsulatedPackets.Append(buf);
                        done++;
                    }
                    catch (Exception ex) { FileLog.W($"[AWG DECAP ERROR] {ex.Message}"); }
                }
                if (awg.HasPendingOsRx()) awg.KickDecapsulate();
                return;
            }

            var engine = _natEngine;
            if (engine == null) return;

            engine.ResetTriggerPending();

            const int MaxPerCall = 256;
            int injected = 0;

            while (injected < MaxPerCall && engine.HasPendingOsRx())
            {
                VpnPacketBuffer outBuf;
                try
                {
                    outBuf = channel.GetVpnReceivePacketBuffer();
                }
                catch (Exception ex)
                {
                    FileLog.W($"[VPN DECAPSULATE] Пул буферов исчерпан: {ex.Message}");
                    break;
                }
                if (outBuf == null) break;

                if (!engine.TryDequeueOsRx(out byte[] rawPacket)) break;

                try
                {
                    uint safeLength = (uint)Math.Min(rawPacket.Length, outBuf.Buffer.Capacity);
                    System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions.CopyTo(rawPacket, 0, outBuf.Buffer, 0, (int)safeLength);
                    outBuf.Buffer.Length = safeLength;
                    decapsulatedPackets.Append(outBuf);
                    injected++;
                }
                catch (Exception ex)
                {
                    FileLog.W($"[VPN DECAPSULATE ERROR] Сбой копирования буфера: {ex.Message}");
                }
            }

            if (_natEngine != null && engine.HasPendingOsRx())
                engine.KickDecapsulate();
        }

        public void GetKeepAlivePayload(VpnChannel channel, out VpnPacketBuffer keepAlivePacket)
        {
            keepAlivePacket = null;
        }

        // Подъём AmneziaWG. Отличия от VLESS-пути: адрес TUN и DNS берутся из .conf,
        // FakeDns не нужен (DNS-пакеты идут в туннель как обычный IP-трафик), а хендшейк
        // делается ДО StartWithMainTransport — чтобы не поднимать TUN, если сервер недоступен.
        private void ConnectAmneziaWg(string confText, bool restartOverLiveTun, System.Threading.CancellationToken ct)
        {
            string reason;
            _awgConfig = AwgConfig.Parse(confText, out reason);
            if (_awgConfig == null)
                throw new Exception("Конфиг AmneziaWG некорректен: " + reason);

            // Сервер AmneziaWG — endpoint из .conf; в s_State пишем его.
            if (!string.IsNullOrEmpty(_awgConfig.EndpointHost)) _sessionHost = _awgConfig.EndpointHost;

            FileLog.Important($"[AWG] Профиль: endpoint={_awgConfig.EndpointHost}:{_awgConfig.EndpointPort}, " +
                              $"MTU={_awgConfig.Mtu}, Jc={_awgConfig.Jc}, Jmin={_awgConfig.Jmin}, Jmax={_awgConfig.Jmax}, " +
                              $"S1={_awgConfig.Padding[0]}, S2={_awgConfig.Padding[1]}, S4={_awgConfig.Padding[3]}, " +
                              $"H1={_awgConfig.HeaderMin[0]}..{_awgConfig.HeaderMax[0]}, " +
                              $"H4={_awgConfig.HeaderMin[3]}..{_awgConfig.HeaderMax[3]}");

            // Те же правила, что и у VLESS. Раньше здесь адрес писался в общий кэш без имени
            // и брался оттуда же — после переключения с VLESS-сервера на AmneziaWG туннель
            // мог пойти на адрес прежнего сервера.
            ServerIp = ResolveServerForConnect(_awgConfig.EndpointHost, restartOverLiveTun, ct, "[AWG]");
            FileLog.Important($"[AWG] IP сервера: {ServerIp}");
            ThrowIfConnectCancelled(ct);

            string tunIp = _awgConfig.FirstIpv4Address();
            if (string.IsNullOrEmpty(tunIp))
                throw new Exception("В [Interface] нет IPv4-адреса (Address).");

            var ipv4List = new List<HostName> { new HostName(tunIp) };

            var routes = new VpnRouteAssignment();
            routes.ExcludeLocalSubnets = true;
            routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("0.0.0.0"), 2));
            routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("64.0.0.0"), 2));
            routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("128.0.0.0"), 2));
            routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("192.0.0.0"), 2));
            // Сам сервер обязан идти мимо туннеля, иначе получится петля.
            routes.Ipv4ExclusionRoutes.Add(new VpnRoute(new HostName(ServerIp), 32));

            var dnsAssignment = new VpnDomainNameAssignment();
            var dnsServers = new List<HostName>();
            foreach (var d in _awgConfig.Dns)
            {
                if (d.IndexOf(':') >= 0) continue;               // IPv6-DNS пока не назначаем
                try { dnsServers.Add(new HostName(d)); } catch { }
            }
            if (dnsServers.Count == 0) dnsServers.Add(new HostName("1.1.1.1"));
            dnsAssignment.DomainNameList.Add(new VpnDomainNameInfo(
                ".", VpnDomainNameType.Suffix, dnsServers, new List<HostName>()));

            FileLog.W("[VPN PLUGIN] Настройка сокетов ядра (AWG)...");
            var loHost = new HostName("127.0.0.1");

            // Петлю прошлого сеанса закрываем — см. тот же шаг в Connect.
            DisposeLoopback();

            _dummyTrigger = new DatagramSocket();
            WaitLoopback(_dummyTrigger.BindEndpointAsync(loHost, ""), "привязка триггера");
            string triggerPort = _dummyTrigger.Information.LocalPort;

            _dummyTransport = new DatagramSocket();
            _channel.AssociateTransport(_dummyTransport, null);
            WaitLoopback(_dummyTransport.BindEndpointAsync(loHost, ""), "привязка транспорта");
            string transportPort = _dummyTransport.Information.LocalPort;

            WaitLoopback(_dummyTransport.ConnectAsync(loHost, triggerPort), "соединение транспорта");
            WaitLoopback(_dummyTrigger.ConnectAsync(loHost, transportPort), "соединение триггера");
            _triggerWriter = new DataWriter(_dummyTrigger.OutputStream);
            FileLog.W($"[VPN PLUGIN] Дамми-петля поднята: {transportPort}->{triggerPort}");

            var engine = new AwgEngine(_awgConfig);
            engine.Channel = _channel;
            engine.TriggerDecapsulate = () =>
            {
                Task.Run(async () =>
                {
                    var writer = _triggerWriter;
                    if (writer == null) return;
                    await _triggerWriteLock.WaitAsync();
                    try { writer.WriteByte(1); await writer.StoreAsync(); }
                    catch { }
                    finally { _triggerWriteLock.Release(); }
                });
            };

            // Хендшейк ДО подъёма TUN: если сервер не отвечает, лучше честно упасть здесь,
            // чем поднять туннель, через который ничего не пойдёт. Ждём не дольше остатка
            // бюджета Connect и до отмены: UDP-сокет открывается без срока, а три попытки
            // рукопожатия — это ещё до 15 с.
            var start = engine.StartAsync(ServerIp);
            if (Task.WhenAny(start, Task.Delay(RemainingBudgetMs(), ct)).GetAwaiter().GetResult() != start)
            {
                try { engine.SignalStop(); } catch { }
                ObserveAbandoned(start);
                FileLog.Important("[AWG] Хендшейк прерван: " + (ct.IsCancellationRequested && _connectAborted
                    ? "подключение отменено." : "не уложился в бюджет подключения."));
                ThrowIfConnectCancelled(ct);
                throw new Exception($"Хендшейк AmneziaWG не уложился в {ConnectBudgetMs / 1000} с.");
            }
            if (!start.GetAwaiter().GetResult())
            {
                // Движок ещё не записан в _awgEngine, и его UDP-сокет без этого остался бы открытым.
                try { engine.SignalStop(); } catch { }
                throw new Exception("Хендшейк AmneziaWG не удался (проверьте ключи, endpoint и параметры обфускации).");
            }

            // Отменённый после рукопожатия туннель гасим здесь же: в _awgEngine он ещё не
            // записан, и Disconnect о нём не узнал бы.
            if (ct.IsCancellationRequested)
            {
                try { engine.SignalStop(); } catch { }
                ThrowIfConnectCancelled(ct);
            }
            _awgEngine = engine;

            _channel.StartWithMainTransport(
                ipv4List, null, null, routes, dnsAssignment,
                _awgConfig.Mtu, (uint)_awgConfig.Mtu, false, _dummyTransport);

            FileLog.Important($"[AWG] TUN поднят: адрес {tunIp}, MTU {_awgConfig.Mtu}, DNS {string.Join(",", _awgConfig.Dns)}");

            // AmneziaWG держит себя сам (keepalive и рехендшейк), сторож ему не нужен.
            MarkUp(false);
        }

        // Живая плитка: имя профиля + чем и куда подключились.
        private void PublishTile()
        {
            try
            {
                string name = null;
                try { name = Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_Name"] as string; }
                catch { }

                string proto = _config == null ? "" :
                               _config.IsShadowsocks ? "shadowsocks" :
                               _config.IsTrojan ? "trojan" :
                               _config.IsVmess ? "vmess" :
                               _config.IsHysteria2 ? "hysteria2" :
                               (_config.Type ?? "").ToLowerInvariant() == "amneziawg" ? "amneziawg" :
                               (_config.Type ?? "").ToLowerInvariant() == "wireguard" ? "wireguard" :
                               "vless";

                string host = _config?.Address ?? "";
                string details = host.Length > 0 ? $"{proto} · {host}" : proto;

                LiveTile.ShowConnected(name, details);
            }
            catch (Exception ex) { FileLog.W($"[TILE] {ex.Message}"); }
        }

        // Приложение живёт в другом процессе и о состоянии туннеля судило по наличию
        // адреса 11.16.1.1 у машины. Адрес этот после отключения исчезает не сразу, и
        // приложение продолжало считать себя подключённым — кнопка отключения нажималась
        // впустую. Здесь плагин прямо говорит, поднят туннель или нет.
        private const string TunnelUpKey = "v_TunnelUp";

        // Номер подключения. Фоновая задача по нему понимает, что пока прежний сеанс
        // дозакрывался, система пришла с новым подключением, и отпускать задачу нельзя.
        internal static int ConnectGeneration;

        private static void SetTunnelUp(bool up)
        {
            try { ApplicationData.Current.LocalSettings.Values[TunnelUpKey] = up; } catch { }
        }

        // 11.16.x.x — адрес самого TUN, 11.17.x.x — пул FakeDns. Если DNS вернул такое,
        // значит запрос ушёл в наш собственный туннель: брать этот адрес нельзя.
        private static bool IsTunnelFakeIp(string ip)
        {
            return !string.IsNullOrEmpty(ip) && (ip.StartsWith("11.16.") || ip.StartsWith("11.17."));
        }

        // Адрес сервера для Connect. Кэш адресов теперь хранится при имени хоста
        // (TunnelContract.CacheServerIp). Прежний v_LastServerIp был один на всех, и запасной
        // путь брал его, не глядя, чей он: 7 октября туннель к cz.2xvpn.icu пошёл на
        // 153.52.69.135, хотя ни в одном журнале этот адрес для cz не разрешался. Правила:
        //  - переподключение поверх живого TUN: обычный DNS сейчас уходит в наш же туннель,
        //    поэтому сразу берём сохранённый адрес ЭТОГО хоста, если он есть;
        //  - адрес этого хоста сохранён: одна попытка DNS (адрес мог смениться), потом он;
        //  - не сохранён: до трёх попыток, а потом честный отказ. Чужой адрес не берём
        //    никогда: туннель к чужому серверу хуже понятной ошибки.
        private string ResolveServerForConnect(string host, bool restartOverLiveTun,
                                               System.Threading.CancellationToken ct, string tag)
        {
            if (string.IsNullOrEmpty(host))
                throw new Exception("Не задан адрес сервера.");

            string cached = TunnelContract.ReadCachedServerIp(host);
            if (IsTunnelFakeIp(cached)) cached = null;

            if (restartOverLiveTun && !string.IsNullOrEmpty(cached))
            {
                FileLog.Important($"{tag} Переподключение поверх живого TUN — беру сохранённый IP {host}: {cached} (DNS сейчас всё равно уходит в туннель).");
                return cached;
            }

            int attempts = string.IsNullOrEmpty(cached) ? 3 : 1;
            string ip = ResolveServerIpAsync(host, attempts, 2000, ct).GetAwaiter().GetResult();
            if (!string.IsNullOrEmpty(ip))
            {
                FileLog.Important($"{tag} DNS: {host} → {ip}");
                TunnelContract.CacheServerIp(host, ip);
                return ip;
            }

            ThrowIfConnectCancelled(ct);

            if (!string.IsNullOrEmpty(cached))
            {
                FileLog.Important($"{tag} DNS не ответил — беру сохранённый IP {host}: {cached}");
                return cached;
            }

            string legacy = ReadLegacyServerIpCandidate(host);
            if (legacy != null)
            {
                FileLog.Important($"{tag} DNS не ответил, в новом кэше адреса {host} нет — пробую адрес из прежней версии ({legacy}), только для этого подключения.");
                return legacy;
            }

            throw new Exception($"DNS не разрешил {host}, сохранённого адреса нет");
        }

        // Адрес этого хоста из кэша прежней версии — последний шанс, когда DNS не ответил, а
        // в новом кэше по именам пусто (так бывает сразу после обновления с версии до 1.4.0.5).
        //
        // Верить ему до конца нельзя. Прежний ключ v_LastServerIpFor записывал только путь
        // VLESS, а путь AmneziaWG писал v_LastServerIp и имя не обновлял — пара «имя → адрес»
        // могла разойтись. Поэтому адрес не считается «сохранённым» (DNS успевает три
        // попытки, а не одну) и в новый кэш не попадает никогда: подтвердить его нечем — в
        // прямом режиме (xhttp, ws, Vision, Shadowsocks) туннель поднимается, вообще не
        // обращаясь к серверу. Новый кэш наполнит первый же удачный ответ DNS.
        private static string ReadLegacyServerIpCandidate(string host)
        {
            string legacy = TunnelContract.ReadLegacyServerIp(host);
            if (!IsUsableServerIp(legacy)) return null;

            legacy = legacy.Trim();
            if (TunnelContract.IsServerIpCachedForOtherHost(host, legacy))
            {
                FileLog.Important($"[DNS] сохранённый адрес прежней версии ({legacy}) известен как адрес другого сервера — для {host} не беру");
                return null;
            }
            return legacy;
        }

        private static bool IsUsableServerIp(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip) || IsTunnelFakeIp(ip.Trim())) return false;
            System.Net.IPAddress addr;
            if (!System.Net.IPAddress.TryParse(ip.Trim(), out addr)) return false;
            if (addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
            return !System.Net.IPAddress.IsLoopback(addr) &&
                   !addr.Equals(System.Net.IPAddress.Any) &&
                   !addr.Equals(System.Net.IPAddress.Broadcast);
        }

        // Запрос DNS, брошенный по таймауту, всё равно когда-нибудь завершается — обычно
        // ошибкой «No such host is known». Её никто не читал, и она всплывала как
        // непрочитанная: в журнале туннеля и даже в applog (обработчик приложения работает
        // и в этом процессе). Читаем её сами.
        private static void ObserveAbandoned(Task t)
        {
            if (t == null) return;
            try { t.ContinueWith(x => { var ignored = x.Exception; }, TaskContinuationOptions.OnlyOnFaulted); }
            catch { }
        }

        private static async Task<string> ResolveServerIpAsync(string host, int attempts, int perTryMs,
                                                               System.Threading.CancellationToken ct)
        {
            if (string.IsNullOrEmpty(host)) return null;

            for (int i = 1; i <= attempts; i++)
            {
                if (ct.IsCancellationRequested) return null;
                try
                {
                    var t = System.Net.Dns.GetHostAddressesAsync(host);
                    if (await Task.WhenAny(t, Task.Delay(perTryMs, ct)) != t)
                    {
                        ObserveAbandoned(t);
                        if (ct.IsCancellationRequested)
                        {
                            FileLog.Important($"[VPN PLUGIN] Резолв '{host}': прерван — подключение отменено.");
                            return null;
                        }
                        FileLog.Important($"[VPN PLUGIN] Резолв '{host}': таймаут попытки {i}/{attempts}.");
                    }
                    else
                    {
                        foreach (var ip in await t)
                        {
                            if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                            string s = ip.ToString();
                            if (IsTunnelFakeIp(s))
                            {
                                FileLog.Important($"[VPN PLUGIN] DNS вернул адрес туннеля ({s}) — игнорирую, это ответ нашего же FakeDns.");
                                continue;
                            }
                            return s;
                        }
                    }
                }
                catch (Exception ex)
                {
                    FileLog.Important($"[VPN PLUGIN] Резолв '{host}', попытка {i}/{attempts}: {ex.Message}");
                }

                if (i < attempts)
                {
                    try { await Task.Delay(500, ct); }
                    catch (OperationCanceledException) { return null; }
                }
            }
            return null;
        }

        // NetworkStatusChanged прилетает пачками и из произвольного потока: при переключении
        // Wi-Fi ↔ LTE система дёргает его несколько раз подряд, плюс отдельно — на подъём
        // нашего же TUN. Поэтому вся работа уходит в фон под флагом-защёлкой, а решение
        // принимается по ФАКТУ смены физического IP, а не по самому событию.
        // ===================== сторож туннеля =====================
        //
        // Туннель умел умирать молча: процесс жив, таймеры тикают, а трафик не ходит —
        // и так до тех пор, пока пользователь сам не переподключится. Причин две:
        // событие смены сети приходит не всегда, а мёртвый общий H2-туннель никто не
        // проверяет. Сторож раз в полторы минуты сверяет адрес интерфейса и раз в три
        // минуты пропускает через сервер настоящий запрос.

        private System.Threading.Timer _watchdog;
        private int _watchdogBusy;
        private int _probeFails;
        private bool _probeLogged;

        private const int WatchdogPeriodMs = 90 * 1000;
        private const int ProbeBudgetMs = 8000;

        // Проба стоит рукопожатия и пары килобайт, а на телефоне трафик считают.
        // Адрес интерфейса смотрим каждый тик, туннель прощупываем раз в три минуты.
        private const int ProbeMinIntervalMs = 3 * 60 * 1000;

        // Когда была последняя проба — по секундомеру процесса (0 — ещё не было). По часам
        // шаг системного времени назад откладывал следующую пробу на величину шага.
        private long _lastProbeTimestamp;

        // Две цели: одна может быть закрыта у самого сервера, и тогда здоровый
        // туннель выглядел бы мёртвым, а сторож рвал бы живые соединения.
        private static readonly byte[][] ProbeTargets =
        {
            new byte[] { 1, 1, 1, 1 },
            new byte[] { 8, 8, 8, 8 },
        };

        // ===================== туннель гаснет вместе с приложением =====================
        //
        // Закрытое крестиком приложение оставляло туннель работать, и следующее
        // подключение после нового запуска натыкалось на него — отсюда ошибка 691.
        // Приложение держит файл app.alive монопольно открытым всю свою жизнь;
        // освободиться он может только со смертью процесса. Мы раз в две секунды
        // пробуем его открыть: не открывается — приложение живо, открылся — его закрыли.
        //
        // Взводимся, только увидев приложение живым хотя бы раз: это наблюдение гасит
        // туннель сразу, на первом же тике, а сразу можно гасить только то, что закрыли у
        // нас на глазах. Туннель, при котором приложения не было с самого начала (подняли
        // из центра уведомлений, не открывая приложение), здесь не трогаем — его завершает
        // сторож приложения в VpnBackgroundTask, с отсрочкой в полминуты.
        //
        // И видеть его живым надо, когда туннель УЖЕ поднят: первый тик наблюдения идёт
        // сразу после подъёма. Одно время взвод делался ещё в начале Connect, и это гасило
        // свежий туннель, если W10M выгружал приостановленное приложение, пока пользователь
        // нажимал «Подключить» в настройках: процесс, убитый системой ради памяти, от
        // закрытия крестиком не отличить. Теперь закрытие (и выгрузку) в те несколько
        // секунд, пока туннель поднимается, это наблюдение не замечает; такой туннель тоже
        // достаётся сторожу — он гаснет не сразу, а если приложение не вернулось за его
        // отсрочку. При повторном Connect поверх живого TUN (система переподключает сама)
        // взвод не сбрасываем: это тот же сеанс, и приложение, которое мы уже видели,
        // никуда не делось от переподключения.
        //
        // Закрытие приложения завершает сеанс через систему (EndSessionFromPlugin), а не
        // остановкой канала: после Stop() система тут же набирала профиль заново.

        private const int AppWatchPeriodMs = 2000;

        private System.Threading.Timer _appWatch;
        private int _appWatchBusy;
        private volatile bool _appSeenAlive;
        private volatile bool _appWatchFirstTick;   // следующий тик — первый после запуска наблюдения

        // Номер «приложение закрывают» на начало сеанса (см. TunnelContract.MarkAppClosing).
        // -1 — в начале сеанса не прочитался: точкой отсчёта станет первое удачное чтение.
        private long _appClosingBaseline = -1;

        // То же для «Отключить» в приложении (TunnelContract.RequestDisconnect).
        private long _disconnectBaseline = -1;

        // В начале Connect. Холодный старт начинает наблюдение с чистого листа; взвод будет
        // только после подъёма. Что видно о приложении сейчас, пишем в журнал: по нему
        // отличают закрытие во время подключения от закрытия после.
        private void ResetAppWatchAtConnect(bool restartOverLiveTun)
        {
            if (!restartOverLiveTun)
            {
                _appSeenAlive = false;
                long closingNow;
                _appClosingBaseline = TunnelContract.TryReadAppClosingSeq(out closingNow) ? closingNow : -1;
                long disconnectNow;
                _disconnectBaseline = TunnelContract.TryReadDisconnectSeq(out disconnectNow) ? disconnectNow : -1;
            }
            var app = TunnelContract.ProbeLock(TunnelContract.AppLockName);
            string seen = app == LockState.Held ? "открыто" : app == LockState.Free ? "не запущено" : "не видно";
            FileLog.Important($"[APP WATCH] При подключении приложение {seen}"
                              + (_appSeenAlive
                                  ? " — наблюдение уже взведено: это переподключение того же сеанса."
                                  : " — взведу наблюдение, только если увижу его после подъёма туннеля."));
        }

        private void StartAppWatch()
        {
            StopAppWatch();
            _appWatchFirstTick = true;
            try
            {
                _appWatch = new System.Threading.Timer(_ => AppWatchTick(), null, 0, AppWatchPeriodMs);
            }
            catch (Exception ex) { FileLog.Important($"[APP WATCH] Не удалось завести таймер: {ex.Message}"); }
        }

        private void StopAppWatch()
        {
            var t = _appWatch;
            _appWatch = null;
            try { t?.Dispose(); } catch { }
        }

        private void AppWatchTick()
        {
            if (_disconnected || !IsConnected) return;
            if (System.Threading.Interlocked.Exchange(ref _appWatchBusy, 1) == 1) return;
            try
            {
                // Пользователь нажал «Отключить». Служба VPN может не донести своё Disconnect
                // (14 октября, второй HP), поэтому сеанс завершаем и отсюда.
                long disc;
                bool discRead = TunnelContract.TryReadDisconnectSeq(out disc);
                if (discRead && _disconnectBaseline < 0) _disconnectBaseline = disc;
                if (discRead && disc > _disconnectBaseline)
                {
                    _disconnectBaseline = disc;
                    FileLog.Important($"[APP WATCH] Приложение просит отключиться — жду Disconnect службы VPN {AppDisconnectFallbackMs / 1000} с, потом остановлю канал сам");
                    StopAppWatch();
                    try { EndSessionForAppRequest(); }
                    catch (Exception ex) { FileLog.Important($"[APP WATCH] Отключение не удалось: {ex.Message}"); }
                    return;
                }

                // Приложение само сказало, что его закрывают. Замок при этом может оставаться
                // занятым: процесс закрытого приложения система снимает не сразу.
                // Сигнал — только рост номера; несчитавшийся номер пропускаем.
                long closing;
                bool closingRead = TunnelContract.TryReadAppClosingSeq(out closing);
                if (closingRead && _appClosingBaseline < 0) _appClosingBaseline = closing;
                if (closingRead && closing > _appClosingBaseline)
                {
                    _appClosingBaseline = closing;
                    FileLog.Important("[APP WATCH] Приложение сообщило, что его окно закрыли, — прошу систему отключить профиль");
                    StopAppWatch();
                    try { EndSessionFromPlugin("приложение закрыто пользователем"); }
                    catch (Exception ex) { FileLog.Important($"[APP WATCH] Отключение не удалось: {ex.Message}"); }
                    return;
                }

                var state = TunnelContract.ProbeLock(TunnelContract.AppLockName);
                bool firstTick = _appWatchFirstTick;
                _appWatchFirstTick = false;

                if (state == LockState.Held)
                {
                    if (!_appSeenAlive)
                    {
                        _appSeenAlive = true;
                        FileLog.Important("[APP WATCH] Приложение открыто при поднятом туннеле — туннель погаснет вместе с ним.");
                    }
                    return;
                }

                if (state == LockState.Free && !_appSeenAlive && firstTick)
                {
                    FileLog.Important("[APP WATCH] Туннель поднят, а приложения нет (его не открывали, выгрузила система или закрыли, пока туннель поднимался) — наблюдение не взвожу; сеанс завершит сторож, если приложение не появится.");
                    return;
                }

                if (state == LockState.Free && _appSeenAlive)
                {
                    FileLog.Important("[APP WATCH] Приложение закрыто — прошу систему отключить профиль");
                    StopAppWatch();
                    try { EndSessionFromPlugin("приложение закрыто", true); }
                    catch (Exception ex) { FileLog.Important($"[APP WATCH] Отключение не удалось: {ex.Message}"); }
                }
            }
            finally
            {
                System.Threading.Volatile.Write(ref _appWatchBusy, 0);
            }
        }

        private void StartWatchdog()
        {
            StopWatchdog();
            _probeFails = 0;
            _probeLogged = false;
            _lastProbeTimestamp = 0;   // новое подключение проверяем на первом же тике
            try
            {
                _watchdog = new System.Threading.Timer(
                    _ => { var ignore = WatchdogTickAsync(); }, null, WatchdogPeriodMs, WatchdogPeriodMs);
            }
            catch (Exception ex) { FileLog.Important($"[WATCHDOG] Не удалось завести таймер: {ex.Message}"); }
        }

        private void StopWatchdog()
        {
            var t = _watchdog;
            _watchdog = null;
            try { t?.Dispose(); } catch { }
        }

        private async Task WatchdogTickAsync()
        {
            if (_disconnected || !IsConnected) return;
            if (System.Threading.Interlocked.Exchange(ref _watchdogBusy, 1) == 1) return;

            try
            {
                // Адрес интерфейса мог смениться без события системы — проверка дешёвая,
                // делаем её на каждом тике.
                var fresh = GetPhysicalIpHostName(PhysicalIp);
                string freshIp = fresh?.RawName;
                string knownIp = PhysicalIp?.RawName;
                if (freshIp != null && knownIp != null && !string.Equals(freshIp, knownIp, StringComparison.Ordinal))
                {
                    FileLog.Important($"[WATCHDOG] Адрес интерфейса сменился без события системы: {knownIp} → {freshIp}.");
                    OnNetworkStatusChanged(null);   // тот же путь восстановления, что и у события
                    return;
                }

                // AmneziaWG держит себя сам (keepalive + рехендшейк), пробовать нечего.
                if (_config == null || _awgEngine != null) return;
                long now = Stopwatch.GetTimestamp();
                if (_lastProbeTimestamp != 0 &&
                    (now - _lastProbeTimestamp) * 1000 / Stopwatch.Frequency < ProbeMinIntervalMs) return;
                _lastProbeTimestamp = now;

                var sw = System.Diagnostics.Stopwatch.StartNew();
                bool alive = false;
                foreach (var target in ProbeTargets)
                {
                    if (_disconnected) return;
                    if (await ProbeTunnelAsync(target)) { alive = true; break; }
                }
                if (alive)
                {
                    // Первую удачную пробу записываем всегда: в присланном журнале должно
                    // быть видно, что сторож работает, а туннель проверен на деле.
                    if (_probeFails > 0) FileLog.Important($"[WATCHDOG] Туннель снова отвечает ({sw.ElapsedMilliseconds} мс).");
                    else if (!_probeLogged) FileLog.Important($"[WATCHDOG] Туннель проверен: ответ через сервер за {sw.ElapsedMilliseconds} мс.");
                    else FileLog.W($"[WATCHDOG] Туннель отвечает ({sw.ElapsedMilliseconds} мс).");
                    _probeLogged = true;
                    _probeFails = 0;
                    return;
                }

                _probeFails++;
                FileLog.Important($"[WATCHDOG] Проверка не прошла ({_probeFails} подряд): туннель не пропускает трафик.");

                // Одна неудача бывает и на живом туннеле (сервер придушил соединение,
                // сеть моргнула). Пересобираем на второй подряд.
                if (_probeFails >= 2)
                {
                    FileLog.Important("[WATCHDOG] Пересоздаю соединения, не дожидаясь пользователя.");
                    try { H2MuxRegistry.Reset(); } catch { }
                    try { Hy2Pool.Reset(); } catch { }
                    try { _natEngine?.ResetForNetworkChange(); } catch { }
                    _probeFails = 0;
                }
            }
            catch (Exception ex)
            {
                FileLog.Important($"[WATCHDOG] Ошибка проверки: {ex.Message}");
            }
            finally
            {
                System.Threading.Volatile.Write(ref _watchdogBusy, 0);
            }
        }

        /// Открывает через сервер поток к внешнему адресу и ждёт от него ответ.
        /// Проверяется весь путь целиком, а не доступность узла: при нерабочем ключе
        /// или мёртвом общем туннеле ответа не будет.
        private async Task<bool> ProbeTunnelAsync(byte[] targetIp)
        {
            VlessConnection conn = null;
            try
            {
                conn = new VlessConnection(_config, _channel);
                conn.ConfigureDirectIp(targetIp, false, 80);

                var start = conn.StartAsync();
                if (await Task.WhenAny(start, Task.Delay(ProbeBudgetMs)) != start || !start.Result) return false;

                byte[] req = System.Text.Encoding.ASCII.GetBytes(
                    "HEAD / HTTP/1.1\r\nHost: " + string.Join(".", targetIp) + "\r\nConnection: close\r\n\r\n");
                await conn.WriteUnderlyingAsync(req);

                var waited = Stopwatch.StartNew();
                var read = conn.ReadPayloadAsync();
                while (!_disconnected)
                {
                    long left = ProbeBudgetMs - waited.ElapsedMilliseconds;
                    if (left <= 0) return false;

                    // Одно чтение в работе за раз: брошенное чтение унесло бы с собой
                    // уже полученный ответ и потом всплыло непрочитанной ошибкой.
                    if (await Task.WhenAny(read, Task.Delay((int)left)) != read) return false;

                    byte[] payload = read.Result;
                    if (payload == null) return false;          // поток закрыт — ответа нет
                    if (payload.Length > 0) return true;        // цель ответила: путь жив
                    read = conn.ReadPayloadAsync();             // пустой блок — данных пока нет
                }
                return false;
            }
            catch (Exception ex)
            {
                FileLog.W($"[WATCHDOG] Проба оборвалась: {ex.Message}");
                return false;
            }
            finally
            {
                try { conn?.Close(); } catch { }
            }
        }

        private void OnNetworkStatusChanged(object sender)
        {
            if (_disconnected) return;
            if (System.Threading.Interlocked.Exchange(ref _netChangeBusy, 1) == 1) return;

            Task.Run(async () =>
            {
                try { await HandleNetworkChangeAsync(); }
                catch (Exception ex) { FileLog.Important($"[NET] Ошибка обработки смены сети: {ex.Message}"); }
                finally { System.Threading.Volatile.Write(ref _netChangeBusy, 0); }
            });
        }

        private async Task HandleNetworkChangeAsync()
        {
            string oldIp = PhysicalIp?.RawName;

            // Новый интерфейс адрес получает не мгновенно: сразу после переключения
            // GetHostNames() может вернуть пусто. Ждём появления адреса до ~10 секунд.
            HostName fresh = null;
            for (int i = 0; i < 20 && !_disconnected; i++)
            {
                fresh = GetPhysicalIpHostName(PhysicalIp);
                if (fresh != null) break;
                await Task.Delay(500);
            }
            if (_disconnected) return;

            string newIp = fresh?.RawName;
            if (newIp == null)
            {
                FileLog.Important("[NET] Сеть пропала: физический IP не найден. Жду следующего события.");
                return;
            }

            // Событий много, реальная смена адреса — редкость. Молча выходим, если ничего
            // не изменилось, иначе рвали бы живые соединения на ровном месте.
            if (string.Equals(newIp, oldIp, StringComparison.Ordinal)) return;

            PhysicalIp = fresh;
            PhysicalAdapter = fresh.IPInformation?.NetworkAdapter;
            FileLog.Important($"[NET] Сменилась сеть: {(oldIp ?? "<нет>")} → {newIp} ({LastPickNote}). Пересоздаю соединения.");

            // IP сервера от нашей сети не зависит, поэтому НЕ перерезолвим его без нужды:
            // после подъёма TUN обычный DNS ушёл бы в туннель, который в этот момент как раз
            // и сломан. Резолвим только если адреса у нас так и нет.
            // Сервер этого сеанса: у VLESS — адрес из настроек, у AmneziaWG — endpoint.
            string serverHost = !string.IsNullOrEmpty(_sessionHost) ? _sessionHost : _config?.Address;
            if (string.IsNullOrEmpty(ServerIp) && !string.IsNullOrEmpty(serverHost))
            {
                // Тот же резолвер с отбраковкой фиктивных адресов: TUN уже поднят, поэтому
                // обычный DNS-запрос уйдёт в туннель и вернёт 11.17.x.x от нашего FakeDns.
                string ip = await ResolveServerIpAsync(serverHost, 2, 2000, System.Threading.CancellationToken.None);
                if (!string.IsNullOrEmpty(ip))
                {
                    ServerIp = ip;
                    FileLog.Important($"[NET] IP сервера разрешён после смены сети: {serverHost} → {ServerIp}");
                    TunnelContract.CacheServerIp(serverHost, ServerIp);
                }
                else
                {
                    // Только адрес ЭТОГО хоста: чужой из общего кэша увёл бы туннель к
                    // другому серверу.
                    string cachedIp = TunnelContract.ReadCachedServerIp(serverHost);
                    if (!string.IsNullOrEmpty(cachedIp) && !IsTunnelFakeIp(cachedIp))
                    {
                        ServerIp = cachedIp;
                        FileLog.Important($"[NET] Беру сохранённый IP {serverHost}: {ServerIp}");
                    }
                }
            }

            // Общие H2-туннели держат сокеты на старом интерфейсе — гасим весь пул,
            // иначе новые потоки цеплялись бы к мёртвым туннелям.
            try { H2MuxRegistry.Reset(); } catch { }
            try { Hy2Pool.Reset(); } catch { }
            try { _natEngine?.ResetForNetworkChange(); } catch { }

            // AmneziaWG: UDP-сокет привязан к исчезнувшему адресу, поэтому туннель
            // пересобираем целиком — с новым хендшейком через новый интерфейс.
            var awg = _awgEngine;
            if (awg != null && !string.IsNullOrEmpty(ServerIp))
            {
                FileLog.Important("[AWG] Смена сети — пересобираю туннель.");
                try
                {
                    if (await awg.RestartAsync(ServerIp))
                        FileLog.Important("[AWG] Туннель восстановлен после смены сети.");
                    else
                        FileLog.Important("[AWG] Восстановить туннель не удалось — жду следующего события сети.");
                }
                catch (Exception ex) { FileLog.Important($"[AWG] Ошибка пересборки: {ex.Message}"); }
            }
        }

        public static HostName GetPhysicalIpHostName()
        {
            return GetPhysicalIpHostName(null);
        }

        /// <param name="keepIfAlive">
        /// Адрес, на котором мы уже работаем. Пока он есть у машины, менять его нельзя.
        /// Когда TUN поднят, система начинает считать «выходом в интернет» другой
        /// интерфейс: на телефоне при живом Wi-Fi профилем интернета становилась
        /// сотовая сеть, плагин перепривязывал сокеты на её адрес, и после этого
        /// ни одно соединение с сервером уже не открывалось. Смена адреса имеет
        /// смысл только тогда, когда прежнего у машины больше нет — или когда мы
        /// сидим на сотовой сети, а рядом есть Wi-Fi/кабель с интернетом (см. ниже).
        /// </param>
        public static HostName GetPhysicalIpHostName(HostName keepIfAlive)
        {
            try
            {
                // Адаптер, через который система реально ходит в интернет. На настольной
                // машине рядом живут виртуальные адаптеры VirtualBox, VMware и Hyper-V. Раньше
                // брался первый попавшийся адрес, и сокет, привязанный к 192.168.56.1
                // (VirtualBox), падал с ошибкой «сделана попытка выполнить операцию на сокете
                // при отключённой сети».
                Guid wanted = Guid.Empty;
                try
                {
                    var profile = NetworkInformation.GetInternetConnectionProfile();
                    var adapter = profile?.NetworkAdapter;
                    if (adapter != null) wanted = adapter.NetworkAdapterId;
                }
                catch { }

                // Доступ в интернет по каждому адаптеру — из его профиля подключения.
                var internet = new HashSet<Guid>();
                try
                {
                    foreach (var cp in NetworkInformation.GetConnectionProfiles())
                    {
                        var a = cp?.NetworkAdapter;
                        if (a == null) continue;
                        try
                        {
                            if (cp.GetNetworkConnectivityLevel() == NetworkConnectivityLevel.InternetAccess)
                                internet.Add(a.NetworkAdapterId);
                        }
                        catch { }
                    }
                }
                catch { }

                string keepIp = keepIfAlive?.RawName;
                HostName keepMatch = null;
                HostName wantedMatch = null;
                HostName fallback = null;
                HostName wiredOrWifiOnline = null;   // Wi-Fi или кабель с доступом в интернет
                var seen = new List<string>();
                foreach (var hn in NetworkInformation.GetHostNames())
                {
                    if (hn.Type != HostNameType.Ipv4 || hn.IPInformation?.NetworkAdapter == null)
                        continue;

                    string ip = hn.RawName;

                    if (ip.StartsWith("11.16.") || ip.StartsWith("11.17."))
                        continue;

                    if (ip == "127.0.0.1" || ip.StartsWith("169.254."))
                        continue;

                    var ad = hn.IPInformation.NetworkAdapter;
                    bool online = internet.Contains(ad.NetworkAdapterId);
                    seen.Add(ip + " " + InterfaceKind(ad.IanaInterfaceType) + (online ? "+интернет" : "")
                             + (ad.NetworkAdapterId == wanted ? "*" : ""));

                    if (keepIp != null && string.Equals(ip, keepIp, StringComparison.Ordinal))
                        keepMatch = hn;

                    if (wantedMatch == null && wanted != Guid.Empty && ad.NetworkAdapterId == wanted)
                        wantedMatch = hn;

                    if (wiredOrWifiOnline == null && online && !IsWwan(ad.IanaInterfaceType))
                        wiredOrWifiOnline = hn;

                    if (fallback == null) fallback = hn;
                }

                HostName pick;
                string why;
                // Сотовая сеть при живом Wi-Fi с интернетом — это не выбор системы, а сбой её
                // выбора: пока поднят (или только что погашен) наш TUN, профилем интернета на
                // W10M становится сотовая сеть. Так туннель сел на LTE рядом с домашним Wi-Fi,
                // и оператор не пустил к серверу ни одного соединения.
                if (keepMatch != null && !(IsWwan(keepMatch) && wiredOrWifiOnline != null))
                { pick = keepMatch; why = "прежний адрес жив"; }
                else if (wantedMatch != null && !(IsWwan(wantedMatch) && wiredOrWifiOnline != null))
                { pick = wantedMatch; why = "выход в интернет по мнению системы"; }
                else if (wiredOrWifiOnline != null)
                { pick = wiredOrWifiOnline; why = "Wi-Fi/кабель с интернетом вместо сотовой сети"; }
                else
                { pick = fallback; why = "профиль интернета не определился — первый подходящий адрес"; }

                LastPickNote = why + "; кандидаты: " + (seen.Count > 0 ? string.Join(", ", seen) : "нет")
                               + " (* — выход по мнению системы)";
                return pick;
            }
            catch { }
            return null;
        }

        // Почему GetPhysicalIpHostName выбрал этот адрес — для журнала при подключении и смене сети.
        internal static string LastPickNote { get; private set; } = "";

        // Туннель сейчас привязан к сотовой сети (для нарезки ClientHello «в мобильной сети»).
        internal static bool PhysicalIsCellular
        {
            get { var a = PhysicalAdapter; return a != null && IsWwan(a.IanaInterfaceType); }
        }

        // IANA ifType: 243 — WWAN (GSM/LTE), 244 — WWAN (CDMA).
        private static bool IsWwan(uint ifType) { return ifType == 243 || ifType == 244; }
        private static bool IsWwan(HostName hn) { return hn?.IPInformation?.NetworkAdapter != null && IsWwan(hn.IPInformation.NetworkAdapter.IanaInterfaceType); }

        private static string InterfaceKind(uint ifType)
        {
            switch (ifType)
            {
                case 71: return "Wi-Fi";
                case 6: return "Ethernet";
                case 243:
                case 244: return "сотовая";
                default: return "тип " + ifType;
            }
        }
    }
}