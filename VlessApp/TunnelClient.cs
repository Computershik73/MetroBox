using System;
using System.Diagnostics;
using System.Threading.Tasks;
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
