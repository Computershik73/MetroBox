using System;
using System.Diagnostics;
using System.Text;
using System.Threading.Tasks;
using Windows.Networking.Vpn;
using VlessVpnTask;

namespace VlessApp
{
    // Сторона приложения в договоре с процессом туннеля (VlessVpnTask/TunnelContract.cs).
    //
    // Процесс туннеля и сеанс туннеля — разные вещи. Плагин держит plugin.alive всю жизнь
    // процесса, но временем жизни процесса распоряжается система: после конца сеанса он
    // может жить сколько угодно (так устроен и эталонный пример Microsoft) — по крайней
    // мере пока живо приложение: без него процесс через полминуты гасит собственный сторож
    // (VpnBackgroundTask), но система тут же может поднять новый. 1.4.0.5 ждала
    // именно смерти процесса — и каждое подключение упиралось в 30-секундный отсчёт с
    // ошибкой в конце, а «замок занят, сеанс кончен» показывалось как «ОТКЛЮЧЕНИЕ…».
    //
    // Поэтому решения принимаются по сеансу: он активен, если процесс-владелец замка сам
    // записал фазу up или свежий connecting. Замок нужен только для того, чтобы отличить
    // запись живого процесса от записи умершего. Ждать имеет смысл одного — пока идущее
    // подключение бросит попытки (по флагу отмены это четверть секунды), а не ухода
    // процесса.
    internal static class TunnelClient
    {
        // Как часто смотреть на сеанс, пока ждём. Проверка — одна попытка открыть файл и
        // одно чтение настроек; чаще четверти секунды смысла нет.
        private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(250);

        // Пауза после того, как живой сеанс кончился: система ещё разбирает его у себя
        // (адаптер, маршруты), и набор в эту долю секунды рискует попасть в недоделанное
        // состояние. Если ждать было нечего, паузы нет.
        private static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(500);

        // Подключение старше этого считается брошенным: плагин сам ограничивает Connect
        // 25 секундами, записи connecting старше полуминуты верить нельзя.
        public static readonly TimeSpan ActiveConnectingAge = TimeSpan.FromSeconds(30);

        // Сколько запись «up» ещё считается живой после того, как адаптер туннеля пропал:
        // система разбирает туннель секунду-две, и всё это время плагин ещё не успел
        // записать «down». Дольше — запись устарела: туннель погашен без Disconnect.
        public static readonly TimeSpan AdapterGrace = TimeSpan.FromSeconds(3);

        public static LockState ProbePlugin()
        {
            return TunnelContract.ProbeLock(TunnelContract.PluginLockName);
        }

        public static bool IsPhase(TunnelState state, string phase)
        {
            return state != null && string.Equals(state.Phase, phase, StringComparison.Ordinal);
        }

        // Сколько прошло с последней записи сеанса. Без записи — бесконечно давно.
        public static TimeSpan AgeOf(TunnelState state)
        {
            if (state == null || state.AtUtcTicks <= 0) return TimeSpan.MaxValue;
            try { return DateTime.UtcNow - new DateTime(state.AtUtcTicks, DateTimeKind.Utc); }
            catch { return TimeSpan.MaxValue; }
        }

        // Номер процесса, который держит plugin.alive (его пишет плагин). 0 — неизвестно.
        public static long LockOwnerPid()
        {
            return TunnelContract.ReadLockOwnerPid();
        }

        // Запись сеанса сделана не тем процессом, что держит замок: новый процесс туннеля
        // уже занял замок, но своего сеанса ещё не записал. Запись тогда говорит о прежнем
        // процессе — его «down» нельзя принимать за доживающий процесс, а «up» — за живой
        // туннель. Номер владельца или записи неизвестен (0) — судим по записи, как раньше.
        public static bool IsPreviousProcessRecord(LockState lockState, TunnelState state, long lockOwnerPid)
        {
            if (!(lockState == LockState.Held && lockOwnerPid != 0 &&
                  state != null && state.Pid != 0 && state.Pid != lockOwnerPid))
                return false;

            // Чужой номер бывает и у записи НОВЕЕ владельца: новый процесс туннеля, который
            // ещё ждёт замок (его держит доживающий старый), уже ведёт свой сеанс. Такая
            // запись — настоящая, судить по ней нужно по фазе. Прежней считаем только
            // запись, сделанную раньше, чем владелец занял замок.
            long since = TunnelContract.ReadLockOwnerSinceTicks();
            return since == 0 || state.AtUtcTicks < since;
        }

        // Активен ли СЕАНС туннеля: процесс-владелец замка сам записал фазу up или свежий
        // connecting. Запись прежнего процесса, конец сеанса (down/failed), брошенное
        // подключение и пустая запись — не сеанс, сколько бы процесс ни жил.
        public static bool IsSessionActive(LockState lockState, TunnelState state, long lockOwnerPid)
        {
            if (lockState != LockState.Held || state == null) return false;
            if (IsPreviousProcessRecord(lockState, state, lockOwnerPid)) return false;
            if (IsPhase(state, TunnelContract.PhaseUp)) return true;
            return IsPhase(state, TunnelContract.PhaseConnecting) && AgeOf(state) <= ActiveConnectingAge;
        }

        // Состояние туннеля для экрана. upCounts — подтверждает ли адаптер туннеля запись
        // «up»; это решает вызывающий по своему учёту адаптера (MainPage.UpCountsAsConnected).
        //   сеанса нет                    → Disconnected — даже если процесс туннеля ещё жив;
        //   сеанс up и адаптер это        → Connected;
        //   подтверждает
        //   сеанс up без подтверждения     → Disconnected: система погасила туннель, не дав
        //                                   плагину дойти до Disconnect, и запись осталась
        //                                   висеть «up» — раньше это показывалось «ПОДКЛЮЧЕН»;
        //   свежий connecting             → Connecting.
        // Unknown сюда не передают: по нему ничего не решаем, вызывающий откатывается к
        // прежнему опросу профиля.
        public static VpnManagementConnectionStatus StatusOf(LockState lockState, TunnelState state,
                                                             long lockOwnerPid, bool upCounts)
        {
            if (!IsSessionActive(lockState, state, lockOwnerPid)) return VpnManagementConnectionStatus.Disconnected;
            if (IsPhase(state, TunnelContract.PhaseUp))
                return upCounts ? VpnManagementConnectionStatus.Connected : VpnManagementConnectionStatus.Disconnected;
            return VpnManagementConnectionStatus.Connecting;
        }

        // Строка для журнала: что видно о туннеле. Номер процесса — чтобы сопоставить с
        // [PROC] в vpnlog.txt, номер сеанса — с «открываю настройки VPN (sid=N)».
        public static string Describe(LockState lockState, TunnelState state, long lockOwnerPid)
        {
            var sb = new StringBuilder();
            sb.Append("замок ").Append(lockState);
            if (lockState == LockState.Held && lockOwnerPid != 0) sb.Append(" (pid ").Append(lockOwnerPid).Append(')');
            if (state == null) return sb.Append(", сеанса нет").ToString();

            sb.Append(", фаза ").Append(string.IsNullOrEmpty(state.Phase) ? "?" : state.Phase);
            sb.Append(", sid=").Append(state.Sid);
            if (!string.IsNullOrEmpty(state.Origin)) sb.Append(" (").Append(state.Origin).Append(')');
            if (state.Pid != 0) sb.Append(", pid ").Append(state.Pid);
            if (IsPreviousProcessRecord(lockState, state, lockOwnerPid)) sb.Append(" — запись прежнего процесса");
            if (!string.IsNullOrEmpty(state.Name)) sb.Append(", '").Append(state.Name).Append('\'');
            if (!string.IsNullOrEmpty(state.Why)) sb.Append(" — ").Append(state.Why);
            return sb.ToString();
        }

        // Дождаться, пока активного сеанса не станет. Сеанса нет с самого начала — true
        // сразу, без паузы и без строки про ожидание: это обычный случай, и он не должен
        // стоить пользователю ни секунды. Шло подключение — флаг отмены (его пишет
        // DisconnectOwnProfilesAsync) обрывает его за четверть секунды; был поднят туннель —
        // система разбирает его за секунду-две. false — за max сеанс не кончился.
        // secondsLeft получает оставшиеся секунды при каждой их смене — для отсчёта на
        // кнопке; вызывается на потоке интерфейса.
        //
        // Замок не читается (Unknown) — судить нечем: true сразу, с записью в журнал.
        //
        // adapterMissingFor — общий учёт адаптера туннеля: сколько его уже нет применительно к
        // этой записи сеанса (null — проверка не ответила). Запись «up», у которой адаптера нет
        // дольше AdapterGrace, — не сеанс: туннель погашен без Disconnect, и запись так и
        // висела бы, а ожидание кончалось бы отсчётом и ошибкой на каждое подключение.
        public static async Task<bool> WaitSessionInactiveAsync(TimeSpan max, Action<int> secondsLeft,
                                                                Func<TunnelState, Task<TimeSpan?>> adapterMissingFor)
        {
            var sw = Stopwatch.StartNew();
            bool waited = false;
            int lastShown = -1;
            while (true)
            {
                LockState lockState = ProbePlugin();
                if (lockState == LockState.Unknown)
                {
                    AppLog.W("  замок процесса туннеля не читается — сеанс не проверить, иду дальше");
                    return true;
                }

                var state = TunnelContract.ReadState();
                long owner = LockOwnerPid();
                if (!IsSessionActive(lockState, state, owner))
                {
                    if (!waited) return true;
                    AppLog.W($"  сеанс туннеля кончился за {sw.ElapsedMilliseconds} мс");
                    await Task.Delay(SettleDelay);
                    return true;
                }

                if (adapterMissingFor != null && IsPhase(state, TunnelContract.PhaseUp))
                {
                    TimeSpan? missing = await adapterMissingFor(state);
                    if (missing != null && missing.Value >= AdapterGrace)
                    {
                        AppLog.W($"  запись «up» есть, а адаптера туннеля нет уже {(int)missing.Value.TotalSeconds} с — туннеля на деле нет, иду дальше");
                        return true;
                    }
                }

                if (!waited)
                {
                    waited = true;
                    AppLog.W("  жду конца сеанса туннеля: " + Describe(lockState, state, owner));
                }

                TimeSpan left = max - sw.Elapsed;
                if (left <= TimeSpan.Zero)
                {
                    AppLog.W($"  сеанс туннеля не кончился за {(int)max.TotalSeconds} с: " + Describe(lockState, state, owner));
                    return false;
                }

                int seconds = (int)Math.Ceiling(left.TotalSeconds);
                if (seconds != lastShown)
                {
                    lastShown = seconds;
                    try { secondsLeft?.Invoke(seconds); } catch { }
                }

                await Task.Delay(PollInterval);
            }
        }
    }
}
