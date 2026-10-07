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
    // Главный вопрос, который приложению надо уметь задать, — жив ли ещё процесс
    // туннеля. Ответ системы «Ok» на DisconnectProfileAsync этого не значит: в журнале
    // 7 октября «Ok» пришёл в 15:54:08.5, а прежний процесс доделывал попытки и вышел
    // только в 15:54:12.9. Настройки VPN открывались через 700 мс после «Ok», и нажатие
    // «Подключить» могло попасть в умирающий процесс — вероятный источник 691.
    //
    // Плагин держит plugin.alive монопольно всю свою жизнь и никогда не закрывает:
    // освободить файл может только смерть процесса. Поэтому «файл свободен» —
    // единственный честный признак ухода.
    internal static class TunnelClient
    {
        // Как часто смотреть на замок, пока ждём. Проверка — одна попытка открыть файл,
        // она дешёвая; чаще четверти секунды смысла нет.
        private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(250);

        // Пауза после того, как замок освободился. Процесса уже нет, но система ещё
        // разбирает сеанс у себя (адаптер, маршруты); набор сразу в эту долю секунды
        // рискует попасть в её недоделанное состояние.
        private static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(500);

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

        // Состояние туннеля по замку его процесса и сеансу, который плагин публикует сам.
        //   замок свободен            → Disconnected: процесса нет, что бы ни лежало в s_State;
        //   занят, запись прежнего
        //   процесса                  → Connecting: новый процесс только запущен;
        //   занят, фаза up            → Connected;
        //   занят, фаза connecting    → Connecting (в том числе повторный набор системой
        //                               поверх живого туннеля — это не обрыв);
        //   занят, фаза down/failed   → Disconnecting: сеанс кончился (или кончается),
        //                               процесс доделывает выход;
        //   занят, сеанса не видно    → Connecting: процесс запущен, но до Connect не дошёл.
        // Unknown сюда не передают: по нему ничего не решаем, вызывающий откатывается к
        // прежнему опросу профиля.
        public static VpnManagementConnectionStatus StatusOf(LockState lockState, TunnelState state, long lockOwnerPid)
        {
            if (lockState != LockState.Held) return VpnManagementConnectionStatus.Disconnected;
            if (IsPreviousProcessRecord(lockState, state, lockOwnerPid)) return VpnManagementConnectionStatus.Connecting;
            if (IsPhase(state, TunnelContract.PhaseUp)) return VpnManagementConnectionStatus.Connected;
            if (IsPhase(state, TunnelContract.PhaseDown) || IsPhase(state, TunnelContract.PhaseFailed))
                return VpnManagementConnectionStatus.Disconnecting;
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

        // Ждать, пока процесс туннеля завершится. true — его нет (и выдержана пауза после
        // ухода); false — за max он так и не ушёл. secondsLeft получает оставшиеся секунды
        // при каждой их смене — для обратного отсчёта на экране; вызывается в том же
        // контексте, из которого ждут, то есть на потоке интерфейса.
        //
        // Если замок прочитать нельзя (Unknown), ждать нечего и нечем: возвращаем true
        // сразу и пишем об этом в журнал. Вызывающий, которому важна разница, проверяет
        // ProbePlugin() сам до вызова и откатывается к прежним признакам.
        public static async Task<bool> WaitPluginGoneAsync(TimeSpan max, Action<int> secondsLeft)
        {
            var sw = Stopwatch.StartNew();
            AppLog.W("  жду ухода процесса туннеля…");

            int lastShown = -1;
            while (true)
            {
                LockState state = ProbePlugin();

                if (state == LockState.Unknown)
                {
                    AppLog.W("  замок процесса туннеля не читается — дождаться ухода нечем, иду дальше");
                    return true;
                }

                if (state == LockState.Free)
                {
                    AppLog.W($"  ушёл за {sw.ElapsedMilliseconds} мс");
                    await Task.Delay(SettleDelay);
                    return true;
                }

                TimeSpan left = max - sw.Elapsed;
                if (left <= TimeSpan.Zero)
                {
                    AppLog.W($"  процесс туннеля не ушёл за {(int)max.TotalSeconds} с");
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
