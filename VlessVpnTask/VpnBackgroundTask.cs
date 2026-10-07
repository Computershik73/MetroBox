using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Windows.ApplicationModel.Background;
using Windows.Networking.Vpn;

namespace VlessVpnTask
{
    public sealed class VpnBackgroundTask : IBackgroundTask
    {
        

        private static readonly VlessVpnPlugin _plugin = new VlessVpnPlugin();
        private static readonly object _gate = new object();
        private static bool _wired;
        private static volatile bool _exiting;

        // Отсрочки ВСЕХ активаций процесса. Раньше была одна статическая переменная, и
        // каждая новая активация затирала прежнюю отсрочку: та так и оставалась
        // незавершённой, а при выходе завершалась только последняя. Теперь при выходе
        // завершаются все. Доступ только под _gate.
        private static readonly List<BackgroundTaskDeferral> _deferrals = new List<BackgroundTaskDeferral>();
        private static int _activations;

        public void Run(IBackgroundTaskInstance taskInstance)
        {
            FileLog.Init();

            // Deferral берём на КАЖДУЮ активацию и держим до выхода процесса.
            var deferral = taskInstance.GetDeferral();
            lock (_gate) _deferrals.Add(deferral);
            taskInstance.Canceled += OnCanceled;

            // Каждая активация — событие платформы (подключение, отключение, повторный
            // набор). Раньше они уходили только в Debug.WriteLine, и по журналу телефона
            // нельзя было понять, сколько раз система поднимала плагин и в каком процессе.
            int n = System.Threading.Interlocked.Increment(ref _activations);
            FileLog.Important($"[BG TASK] Активация #{n} (pid {TunnelContract.CurrentProcessId()}).");

            // Замок жизни процесса — до того, как плагин начнёт работу: приложение должно
            // видеть процесс туннеля с самого его рождения. Повторные вызовы ничего не делают.
            HoldPluginLock();

            // Подписку на Disconnected делаем один раз на процесс.
            lock (_gate)
            {
                if (!_wired)
                {
                    _plugin.Disconnected += OnPluginDisconnected;

                    // Событие срабатывает не в момент сбоя, а когда сборщик мусора забирает
                    // задачу, чью ошибку никто не прочитал. В движке полно задач «запустили
                    // и забыли», и любой оборванный сервером поток рано или поздно всплывает
                    // здесь. Раньше на это гасился весь туннель вместе с процессом: связь
                    // внезапно умирала, и приходилось перезапускать приложение. Теперь
                    // исключение записывается целиком, а туннель продолжает работать.
                    System.Threading.Tasks.TaskScheduler.UnobservedTaskException += (s, e) =>
                    {
                        try { e.SetObserved(); } catch { }
                        try
                        {
                            var ex = e.Exception?.GetBaseException();
                            FileLog.Important("[BG TASK] Непрочитанная ошибка фоновой задачи (туннель продолжает работу): "
                                              + (ex?.ToString() ?? "<нет объекта исключения>"));
                        }
                        catch { }
                    };

                    // Глобального перехвата для фоновой задачи в UWP нет: AppDomain здесь
                    // недоступен, а Application.UnhandledException живёт только в приложении.
                    // Настоящие сбои плагина ловятся в его собственных ветках ошибок.

                    _wired = true;
                }
            }

            try
            {
                // ProcessEventAsync здесь возвращает void: метод сам запускает цикл событий,
                // а процесс держится живым за счёт удержания deferral. Сессию завершают
                // OnPluginDisconnected (штатное/ошибочное отключение) и OnCanceled (Cancel).
                VpnChannel.ProcessEventAsync(_plugin, taskInstance.TriggerDetails);
            }
            catch (Exception ex)
            {
                FileLog.Important($"[BG TASK ERROR] ProcessEventAsync кинул исключение: {ex.Message}");
                TearDownAndExit();
            }
        }

        private void OnCanceled(IBackgroundTaskInstance sender, BackgroundTaskCancellationReason reason)
        {
            FileLog.Important($"[BG TASK] Отмена задачи системой, причина: {reason}");
            try { _plugin.Disconnect(null); } catch { }
            TearDownAndExit();
        }

        private void OnPluginDisconnected()
        {
            FileLog.Important("[BG TASK] Плагин сообщил об отключении — завершаем процесс.");
            TearDownAndExit();
        }

        // Единственная точка выхода. Гарантирует, что процесс умрёт чисто и
        // освободит ResourceGroup 'tunnel' + loopback-транспорт, чтобы СЛЕДУЮЩЕЕ
        // подключение поднялось без ошибки 691.
        private static void TearDownAndExit()
        {
            if (_exiting) return;
            _exiting = true;

            try { FileLog.Important("[BG TASK] TearDown: гашу плагин."); } catch { }

            // Запоминаем, какое подключение гасим: если за время ожидания придёт новое
            // подключение, выходить будет нельзя.
            int generation = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration);

            // 1) синхронно освобождаем ресурсы плагина (сокеты, движок, loopback)
            try { _plugin.Disconnect(null); } catch { }

            // 2) выход уводим в сторону от потока, на котором система вызвала Disconnect:
            //    пока мы на нём спим, платформа ждёт возврата из собственного вызова.
            //
            //    И deferral завершаем ПОСЛЕДНИМ. Complete() — это разрешение системе убить
            //    процесс, а до него нужно успеть закрыть сокеты и дописать журнал. Прежний
            //    порядок (сначала Complete, потом ожидание) процесс переживал не всегда: в
            //    журнале телефона видно, как запись обрывается на середине Disconnect, и
            //    следующее подключение падало с ошибкой 691 — ресурсы туннеля остались за
            //    убитым процессом.
            System.Threading.Tasks.Task.Run(async () =>
            {
                try { await System.Threading.Tasks.Task.Delay(1250); } catch { }

                // Пока процесс дозакрывался, система пришла с новым подключением — в тот
                // же процесс. Выход сейчас убил бы свежий туннель на середине подъёма.
                // Туннель закрыли приложением и сразу открыли снова — ровно так и бывает.
                if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration) != generation)
                {
                    try { FileLog.Important("[BG TASK] TearDown отменён: пока процесс закрывался, пришло новое подключение."); } catch { }

                    // Отсрочки не трогаем: они все завершатся при настоящем выходе.
                    _exiting = false;
                    return;
                }

                try { FileLog.Important("[BG TASK] TearDown: отпускаю задачу и выхожу."); } catch { }

                CompleteAllDeferrals();

                try { Windows.ApplicationModel.Core.CoreApplication.Exit(); }
                catch (Exception ex)
                {
                    try { FileLog.Important($"[BG TASK] CoreApplication.Exit не удался: {ex.Message}"); } catch { }
                }
            });
        }

        // ===================== plugin.alive: процесс туннеля жив =====================
        //
        // Приложение не может спросить у системы, жив ли процесс туннеля: статус профиля
        // говорит «отключено» раньше, чем процесс на самом деле уходит (7 октября — на
        // 4.4 с, а в худшем случае на минуту). Подключение, набранное в это окно, попадало
        // в умирающий процесс. Поэтому процесс держит plugin.alive монопольно открытым всю
        // свою жизнь и НИКОГДА не закрывает его сам: освободить файл может только смерть
        // процесса. «Свободен» для приложения значит ровно «процесса больше нет».
        //
        // С первого раза файл может не открыться: его как раз проверяет приложение, или
        // ещё жив прежний процесс туннеля. Тогда повторяем каждые 500 мс, пока не займём.

        private static readonly object _lockGate = new object();
        private static System.IO.FileStream _pluginLock;      // не закрывается никогда
        private static System.Threading.Timer _lockRetry;
        private static int _lockAttempts;

        private const int LockRetryMs = 500;

        private static void HoldPluginLock()
        {
            lock (_lockGate)
            {
                if (_pluginLock != null || _lockRetry != null) return;
                if (TryTakePluginLock()) return;
                try
                {
                    _lockRetry = new System.Threading.Timer(_ => RetryPluginLock(), null, LockRetryMs, LockRetryMs);
                }
                catch (Exception ex) { FileLog.Important($"[LOCK] Не удалось завести таймер повторов: {ex.Message}"); }
            }
        }

        private static void RetryPluginLock()
        {
            lock (_lockGate)
            {
                if (_pluginLock != null) return;
                if (!TryTakePluginLock()) return;
                try { _lockRetry?.Dispose(); } catch { }
                _lockRetry = null;
            }
        }

        // Только под _lockGate.
        private static bool TryTakePluginLock()
        {
            int attempt = ++_lockAttempts;
            var fs = TunnelContract.TryHoldLock(TunnelContract.PluginLockName);
            if (fs != null)
            {
                _pluginLock = fs;
                FileLog.Important($"[LOCK] plugin.alive занят (pid {TunnelContract.CurrentProcessId()})"
                                  + (attempt > 1 ? $" с попытки {attempt}." : "."));
                return true;
            }

            // Первую неудачу пишем сразу, дальше — раз в пять секунд: если файл держит
            // прежний процесс туннеля, это видно по журналу, но строки не льются потоком.
            if (attempt == 1)
                FileLog.Important($"[LOCK] plugin.alive занять не удалось — файл держит другой процесс или его проверяет приложение. Повторяю каждые {LockRetryMs} мс.");
            else if (attempt % 10 == 0)
                FileLog.Important($"[LOCK] plugin.alive всё ещё не занят (попытка {attempt}).");
            return false;
        }

        // Complete() — разрешение системе снять задачу. Завершаем все накопленные
        // отсрочки разом, по одной копии списка: вызывать чужой код под замком незачем.
        private static void CompleteAllDeferrals()
        {
            BackgroundTaskDeferral[] all;
            lock (_gate)
            {
                all = _deferrals.ToArray();
                _deferrals.Clear();
            }
            foreach (var d in all)
            {
                try { d.Complete(); } catch { }
            }
        }
    }
}