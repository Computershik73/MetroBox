using System;
using System.IO;
using Windows.Storage;

namespace VlessVpnTask
{
    // Что видно о замке-файле из другого процесса.
    public enum LockState
    {
        // Проверить не удалось. По этому значению ничего не решаем — только откатываемся
        // к прежним признакам.
        Unknown = 0,

        // Файл держит живой процесс.
        Held = 1,

        // Файла нет, или его никто не держит: процесс-хозяин мёртв.
        Free = 2,
    }

    // Снимок сеанса туннеля, который плагин публикует для приложения.
    public sealed class TunnelState
    {
        public int Sid { get; set; }
        public int Gen { get; set; }
        public long Pid { get; set; }

        // connecting | up | failed | down — см. TunnelContract.Phase*.
        public string Phase { get; set; } = "";
        public string Why { get; set; } = "";
        public string Host { get; set; } = "";
        public string Name { get; set; } = "";

        // app — подключение набрано из приложения; system — всё остальное (центр
        // уведомлений, повторный набор системой). Только для журнала и подписей.
        public string Origin { get; set; } = "";
        public long AtUtcTicks { get; set; }
    }

    // Договор между приложением и процессом туннеля. Это два разных процесса одного
    // пакета; общего у них только папка LocalFolder и LocalSettings, поэтому весь обмен
    // идёт через них.
    //
    // Главный признак жизни — замки-файлы. Каждый процесс держит свой файл открытым с
    // FileShare.None всю свою жизнь и никогда не закрывает его явно, так что освободиться
    // файл может только со смертью процесса. Другой процесс пробует его открыть: не
    // открывается — хозяин жив, открылся — хозяина нет. Флагам в LocalSettings верить так
    // нельзя: убитый процесс не успевает их снять.
    public static class TunnelContract
    {
        public static string AppLockName => "app.alive";
        public static string PluginLockName => "plugin.alive";

        public static string PhaseConnecting => "connecting";
        public static string PhaseUp => "up";
        public static string PhaseFailed => "failed";
        public static string PhaseDown => "down";

        private const string StateKey = "s_State";
        private const string AbortAtKey = "s_AbortAt";
        private const string AbortSeqKey = "s_AbortSeq";
        private const string DialSidKey = "s_DialSid";
        private const string DialAtKey = "s_DialAt";
        private const string ConsumedSidKey = "s_ConsumedSid";
        private const string EndRequestedAtKey = "s_EndRequestedAt";
        private const string LockPidKey = "s_LockPid";
        private const string LockAtKey = "s_LockAt";
        private const string IdleReleasesKey = "s_IdleReleases";
        private const string IdleExitSeqKey = "s_IdleExitSeq";
        private const string IdleExitsKey = "s_IdleExits";
        private const string AppClosingSeqKey = "s_AppClosingSeq";
        private const string IpCacheKey = "v_IpCache";

        // Кэш адреса до 1.4.0.5: один адрес на всех и имя, для которого он разрешён.
        private const string LegacyServerIpKey = "v_LastServerIp";
        private const string LegacyServerHostKey = "v_LastServerIpFor";

        // Набор из приложения считается своим, если плагин дошёл до Connect не позже
        // этого срока: дальше пользователь мог уже уйти, а система — набрать сама.
        private static readonly TimeSpan DialFreshness = TimeSpan.FromSeconds(120);

        private static Windows.Foundation.Collections.IPropertySet Settings
        {
            get { return ApplicationData.Current.LocalSettings.Values; }
        }

        // ===================== замки-файлы =====================

        public static LockState ProbeLock(string fileName)
        {
            string path;
            try { path = Path.Combine(ApplicationData.Current.LocalFolder.Path, fileName); }
            catch { return LockState.Unknown; }

            try
            {
                // Только на чтение и никому не мешая: если хозяин держит файл монопольно,
                // открытие упадёт с нарушением совместного доступа.
                using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    return LockState.Free;
                }
            }
            catch (FileNotFoundException) { return LockState.Free; }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) == 32)   // ERROR_SHARING_VIOLATION
            {
                return LockState.Held;
            }
            catch { return LockState.Unknown; }
        }

        // Занять свой замок на всю жизнь процесса. Возвращённый поток нельзя закрывать:
        // его закроет только смерть процесса. Null — занять не удалось (например, другой
        // процесс как раз проверял файл); вызывающий повторит позже.
        internal static FileStream TryHoldLock(string fileName)
        {
            try
            {
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, fileName);
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch { return null; }
        }

        // Номер процесса, который держит plugin.alive. Пишет плагин сразу после захвата замка.
        //
        // s_State переживает процессы. Новый процесс туннеля, уже занявший замок, но ещё не
        // дошедший до Connect, показывал приложению запись прежнего: «down» — и сверка при
        // запуске отключала свежее подключение как доживающий процесс, — или даже «up» от
        // процесса, убитого системой, — и приложение подхватывало несуществующий туннель.
        // Сравнив Pid записи с владельцем замка, приложение видит, что запись чужая.
        internal static void WriteLockOwner(long pid)
        {
            try
            {
                Settings[LockAtKey] = DateTime.UtcNow.Ticks;
                Settings[LockPidKey] = pid;
            }
            catch { }
        }

        // Когда (UTC) владелец замка его занял. Запись s_State с чужим номером процесса,
        // сделанная ПОСЛЕ этого, — не от прежнего процесса, а от нового, который ещё ждёт
        // замок: такой процесс уже публикует свой сеанс, хотя замком пока владеет старый.
        // 0 — неизвестно.
        public static long ReadLockOwnerSinceTicks()
        {
            try { return (Settings[LockAtKey] as long?) ?? 0; } catch { return 0; }
        }

        // 0 — неизвестно: не записан, или номер процесса узнать не удалось.
        public static long ReadLockOwnerPid()
        {
            try { return (Settings[LockPidKey] as long?) ?? 0; } catch { return 0; }
        }

        // ===================== состояние сеанса (пишет плагин) =====================

        public static TunnelState ReadState()
        {
            try
            {
                var c = Settings[StateKey] as ApplicationDataCompositeValue;
                if (c == null) return null;
                return new TunnelState
                {
                    Sid = (c["Sid"] as int?) ?? 0,
                    Gen = (c["Gen"] as int?) ?? 0,
                    Pid = (c["Pid"] as long?) ?? 0,
                    Phase = (c["Phase"] as string) ?? "",
                    Why = (c["Why"] as string) ?? "",
                    Host = (c["Host"] as string) ?? "",
                    Name = (c["Name"] as string) ?? "",
                    Origin = (c["Origin"] as string) ?? "",
                    AtUtcTicks = (c["AtUtcTicks"] as long?) ?? 0,
                };
            }
            catch { return null; }
        }

        // Одним присваиванием составного значения: читатель в другом процессе не увидит
        // половину старого состояния и половину нового.
        public static void WriteState(TunnelState s)
        {
            if (s == null) return;
            try
            {
                var c = new ApplicationDataCompositeValue();
                c["Sid"] = s.Sid;
                c["Gen"] = s.Gen;
                c["Pid"] = s.Pid;
                c["Phase"] = s.Phase ?? "";
                c["Why"] = s.Why ?? "";
                c["Host"] = s.Host ?? "";
                c["Name"] = s.Name ?? "";
                c["Origin"] = s.Origin ?? "";
                c["AtUtcTicks"] = s.AtUtcTicks != 0 ? s.AtUtcTicks : DateTime.UtcNow.Ticks;
                Settings[StateKey] = c;
            }
            catch { }
        }

        // ===================== отмена (пишет приложение) =====================

        // «Брось подключение, которое идёт сейчас». Пишется ДО просьбы к системе отключить
        // профиль: пока плагин сидит внутри Connect, система своё Disconnect ему не
        // передаёт, и без флага он дожидался бы конца всех попыток.
        //
        // Сам сигнал — номер s_AbortSeq, который только растёт. Плагин запоминает его в
        // начале Connect и бросает подключение, когда номер вырос; устаревшая просьба новый
        // сеанс поэтому не трогает. Раньше сигналом было время записи, и его сравнивали со
        // временем начала Connect — часами двух разных процессов. Шаг часов назад
        // (синхронизация времени по сети оператора, ручная правка) заставлял свежие
        // подключения отменять себя, а шаг вперёд — пропускать настоящую отмену. Время
        // s_AbortAt пишется по-прежнему, но только для журналов. Номер увеличивает одно
        // приложение, поэтому прочитать-прибавить-записать здесь достаточно.
        public static void RequestAbort()
        {
            try
            {
                long seq = ((Settings[AbortSeqKey] as long?) ?? 0) + 1;
                Settings[AbortAtKey] = DateTime.UtcNow.Ticks;
                Settings[AbortSeqKey] = seq;
            }
            catch { }
        }

        public static long ReadAbortSeq()
        {
            try { return (Settings[AbortSeqKey] as long?) ?? 0; } catch { return 0; }
        }

        // То же, но сбой чтения отличим от отсутствия ключа. ReadAbortSeq на сбое отдаёт 0,
        // и если так прочитать точку отсчёта, первая же удачная проверка увидит «рост»
        // счётчика и отменит подключение, которое никто не отменял.
        internal static bool TryReadAbortSeq(out long seq)
        {
            seq = 0;
            try { seq = (Settings[AbortSeqKey] as long?) ?? 0; return true; }
            catch { return false; }
        }

        // Только для журнала: когда (по часам приложения) пришла последняя просьба.
        public static long ReadAbortAtTicks()
        {
            try { return (Settings[AbortAtKey] as long?) ?? 0; } catch { return 0; }
        }

        // ===================== номер набора (пишет приложение) =====================

        // Записывается последним, после всех v_*: плагин, увидевший новый номер, видит и
        // настройки, к которым он относится.
        public static int BeginDial()
        {
            try
            {
                int sid = ((Settings[DialSidKey] as int?) ?? 0) + 1;
                Settings[DialAtKey] = DateTime.UtcNow.Ticks;
                Settings[DialSidKey] = sid;
                return sid;
            }
            catch { return 0; }
        }

        public static int ReadDialSid()
        {
            try { return (Settings[DialSidKey] as int?) ?? 0; } catch { return 0; }
        }

        // Плагин в начале Connect: набирало ли это подключение приложение. Набор
        // «расходуется» — второй Connect по тому же номеру уже считается системным.
        public static bool ConsumeDial(out int sid)
        {
            sid = 0;
            try
            {
                int dial = (Settings[DialSidKey] as int?) ?? 0;
                int consumed = (Settings[ConsumedSidKey] as int?) ?? 0;
                long at = (Settings[DialAtKey] as long?) ?? 0;
                sid = dial;
                if (dial <= consumed) return false;
                Settings[ConsumedSidKey] = dial;
                return DateTime.UtcNow - new DateTime(at, DateTimeKind.Utc) < DialFreshness;
            }
            catch { return false; }
        }

        // ===================== конец сеанса по закрытию приложения (пишет плагин) =====================

        public static void MarkEndRequested()
        {
            try { Settings[EndRequestedAtKey] = DateTime.UtcNow.Ticks; } catch { }
        }

        public static long ReadEndRequestedAtTicks()
        {
            try { return (Settings[EndRequestedAtKey] as long?) ?? 0; } catch { return 0; }
        }

        // ===================== приложение закрывают (пишет приложение) =====================

        // Приложение пишет это, когда система сообщает ему, что его окно закрыли. Процесс
        // приложения после этого может жить ещё долго (14 октября его замок оставался
        // занят до конца сеанса), так что по одному app.alive закрытия не увидеть. Номер
        // только растёт; плагин запоминает его в начале сеанса и завершает сеанс, когда
        // номер вырос.
        public static void MarkAppClosing()
        {
            try { Settings[AppClosingSeqKey] = ((Settings[AppClosingSeqKey] as long?) ?? 0) + 1; }
            catch { }
        }

        // Сбой чтения отличим от отсутствия ключа — по той же причине, что и у
        // TryReadAbortSeq: ноль вместо настоящего номера выглядел бы как перемена, и плагин
        // погасил бы туннель, который никто не закрывал.
        internal static bool TryReadAppClosingSeq(out long seq)
        {
            seq = 0;
            try { seq = (Settings[AppClosingSeqKey] as long?) ?? 0; return true; }
            catch { return false; }
        }

        // ===================== процесс туннеля без дела уходит (пишут оба) =====================

        // Приложение просит процесс туннеля, оставшийся без сеанса, уйти — перед тем как
        // открыть настройки VPN для нового подключения. Номер только растёт; процесс
        // запоминает его при первом чтении и уходит, когда номер вырос.
        public static void RequestIdleExit()
        {
            try { Settings[IdleExitSeqKey] = ((Settings[IdleExitSeqKey] as long?) ?? 0) + 1; }
            catch { }
        }

        // Сбой чтения отличим от отсутствия ключа: ноль вместо номера выглядел бы как
        // перемена и выгнал бы процесс посреди дела.
        internal static bool TryReadIdleExitSeq(out long seq)
        {
            seq = 0;
            try { seq = (Settings[IdleExitSeqKey] as long?) ?? 0; return true; }
            catch { return false; }
        }

        // Сколько раз подряд, без единого Connect, процесс туннеля ушёл сам. По этому счёту
        // он замечает круг «ушёл — система подняла новый — тот ушёл».
        internal static int ReadIdleExits()
        {
            try { return (Settings[IdleExitsKey] as int?) ?? 0; } catch { return 0; }
        }

        internal static void WriteIdleExits(int count)
        {
            try { Settings[IdleExitsKey] = count; } catch { }
        }

        // ===================== активации без подключения (пишет плагин) =====================

        // Сколько активаций без подключения отпущено подряд, через все процессы туннеля, с
        // последнего Connect. По этому счёту плагин замечает круг «система подняла процесс —
        // плагин отпустил активации — система подняла снова» (см. VpnBackgroundTask).
        internal static int ReadIdleReleases()
        {
            try { return (Settings[IdleReleasesKey] as int?) ?? 0; } catch { return 0; }
        }

        internal static void WriteIdleReleases(int count)
        {
            try { Settings[IdleReleasesKey] = count; } catch { }
        }

        // ===================== адреса серверов по имени хоста =====================

        // Раньше кэш был один на всех: при смене сервера в нём лежал адрес прежнего, и
        // когда DNS не отвечал, туннель шёл не туда. Теперь адрес хранится при своём имени.
        public static void CacheServerIp(string host, string ip)
        {
            if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(ip)) return;
            try
            {
                var c = Settings[IpCacheKey] as ApplicationDataCompositeValue ?? new ApplicationDataCompositeValue();
                c[host.Trim().ToLowerInvariant()] = ip;
                Settings[IpCacheKey] = c;
            }
            catch { }
        }

        public static string ReadCachedServerIp(string host)
        {
            if (string.IsNullOrEmpty(host)) return null;
            try
            {
                var c = Settings[IpCacheKey] as ApplicationDataCompositeValue;
                if (c == null) return null;
                return c[host.Trim().ToLowerInvariant()] as string;
            }
            catch { return null; }
        }

        // Адрес из кэша прежних версий — только если он был разрешён для этого же имени.
        // Общий v_LastServerIp без имени брать нельзя: 7 октября туннель к cz пошёл на адрес
        // другого сервера. Годится ли сам адрес, решает вызывающий.
        internal static string ReadLegacyServerIp(string host)
        {
            if (string.IsNullOrEmpty(host)) return null;
            try
            {
                string forHost = Settings[LegacyServerHostKey] as string;
                if (string.IsNullOrEmpty(forHost) ||
                    !string.Equals(forHost.Trim(), host.Trim(), StringComparison.OrdinalIgnoreCase))
                    return null;
                return Settings[LegacyServerIpKey] as string;
            }
            catch { return null; }
        }

        // Известен ли этот адрес как адрес ДРУГОГО хоста. Прежняя версия писала общий адрес
        // и при подключении AmneziaWG, не обновляя имени при нём, так что совпавшее имя ещё
        // не гарантирует, что адрес его. Если адрес уже лежит в кэше под другим именем,
        // переносить его нельзя.
        internal static bool IsServerIpCachedForOtherHost(string host, string ip)
        {
            if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(ip)) return false;
            try
            {
                var c = Settings[IpCacheKey] as ApplicationDataCompositeValue;
                if (c == null) return false;
                string self = host.Trim().ToLowerInvariant();
                foreach (var kv in c)
                {
                    if (string.Equals(kv.Key, self, StringComparison.Ordinal)) continue;
                    if (string.Equals((kv.Value as string ?? "").Trim(), ip.Trim(), StringComparison.Ordinal)) return true;
                }
                return false;
            }
            catch { return false; }
        }

        // ===================== прочее =====================

        // Номер процесса — чтобы в журналах было видно, какой процесс что делал.
        //
        // Номер запоминается при первом удачном чтении. На телефоне ProcessDiagnosticInfo
        // отвечает при старте процесса, а позже, из вызовов платформы, начинает падать: в
        // журнале 9 октября [PROC] pid=3840 при старте, а уже «Активация #3 (pid 0)». Записи
        // сеанса уходили с Pid=0, и запись умершего процесса нельзя было отличить от живой.
        // Номер процесса за его жизнь не меняется, так что кэш верен всегда.
        private static long _pid;

        public static long CurrentProcessId()
        {
            long pid = System.Threading.Interlocked.Read(ref _pid);
            if (pid != 0) return pid;
            try { pid = Windows.System.Diagnostics.ProcessDiagnosticInfo.GetForCurrentProcess().ProcessId; }
            catch { return 0; }
            if (pid != 0) System.Threading.Interlocked.Exchange(ref _pid, pid);
            return pid;
        }
    }
}
