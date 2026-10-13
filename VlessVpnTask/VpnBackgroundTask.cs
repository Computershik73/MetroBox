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

        // Активации процесса, чьи отсрочки ещё удерживаются. Раньше была одна статическая
        // переменная, и каждая новая активация затирала прежнюю отсрочку: та так и
        // оставалась незавершённой, а при выходе завершалась только последняя. Теперь при
        // выходе завершаются все. Доступ только под _gate.
        private sealed class Activation
        {
            public int Number;
            public BackgroundTaskDeferral Deferral;
            public int GenAtStart;  // номер подключения на момент активации
            public bool Released;   // отсрочка завершена; только под _gate
        }

        private static readonly List<Activation> _held = new List<Activation>();
        private static int _activations;

        // Момент последней активации по секундомеру процесса (Stopwatch.GetTimestamp), а не
        // по часам: шаг системного времени назад (синхронизация по сети оператора) делал
        // «прошло с активации» отрицательным, и выход откладывался на величину шага — всё это
        // время процесс держал plugin.alive, а приложение ждало его ухода. long на ARM
        // пишется не атомарно — только через Interlocked.
        private static long _lastActivationTicks;

        public void Run(IBackgroundTaskInstance taskInstance)
        {
            FileLog.Init();
            System.Threading.Interlocked.Exchange(ref _lastActivationTicks, Stopwatch.GetTimestamp());

            // Deferral берём на КАЖДУЮ активацию и держим до выхода процесса — если только
            // система не отменит саму эту активацию (см. OnCanceled).
            int n = System.Threading.Interlocked.Increment(ref _activations);
            var activation = new Activation
            {
                Number = n,
                Deferral = taskInstance.GetDeferral(),
                GenAtStart = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration),
            };
            lock (_gate) _held.Add(activation);
            taskInstance.Canceled += (sender, reason) => OnCanceled(activation, reason);

            // Каждая активация — событие платформы (подключение, отключение, повторный
            // набор). Раньше они уходили только в Debug.WriteLine, и по журналу телефона
            // нельзя было понять, сколько раз система поднимала плагин и в каком процессе.
            FileLog.Important($"[BG TASK] Активация #{n} (pid {TunnelContract.CurrentProcessId()}).");

            // Замок жизни процесса — до того, как плагин начнёт работу: приложение должно
            // видеть процесс туннеля с самого его рождения. Повторные вызовы ничего не делают.
            HoldPluginLock();
            StartReaper();
            StartAppGuard();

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
                // Живой сеанс из-за сбоя одного события не гасим: если туннель поднят,
                // правило выхода само откажется.
                FileLog.Important($"[BG TASK ERROR] ProcessEventAsync кинул исключение: {ex.Message}");
                RequestExit("ошибка ProcessEventAsync");
            }

            Task.Delay(IdleActivationMs).ContinueWith(_ => ReleaseIfIdle(activation));
        }

        // ===================== активация без подключения =====================
        //
        // Connect приходит через 16–94 мс после своей активации, Disconnect — в ту же
        // миллисекунду. Активация, за которой при поднятом туннеле не последовало ни того,
        // ни другого, туннелю ничего не даёт, но её отсрочка числится за работающей задачей,
        // и через 25 с система отменяет её с причиной ExecutionTimeExceeded (14 октября в
        // 01:03 — после этого процесс исчез меньше чем за секунду). Не доводим до этого:
        // через IdleActivationMs завершаем такую отсрочку сами. Процесс при этом держат
        // активации самого сеанса, поэтому отпускаем, только если удерживаются и другие.
        //
        // Без туннеля ничего не меняем: активации, с которыми система поднимает процесс
        // вхолостую, она не отменяет часами, а держится такой процесс только на них.
        private const int IdleActivationMs = 10000;

        private static void ReleaseIfIdle(Activation activation)
        {
            try
            {
                int others;
                lock (_gate)
                {
                    if (activation.Released || _exitStarted) return;
                    others = _held.Count - 1;
                }
                if (others <= 0) return;

                // После активации начался Connect — возможно, её собственный: такую держим.
                if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration) != activation.GenAtStart) return;
                if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) > 0) return;
                if (!_plugin.IsConnected || _plugin.SessionEnded) return;

                Release(activation);
                FileLog.Important($"[BG TASK] Активация #{activation.Number} за {IdleActivationMs / 1000} с не принесла ни подключения, ни отключения — её отсрочку завершил. Туннель держат остальные активации ({others}).");
            }
            catch (Exception ex)
            {
                try { FileLog.Important($"[BG TASK] Не удалось отпустить активацию #{activation.Number}: {ex.Message}"); } catch { }
            }
        }

        // Система отменяет не процесс, а одну активацию, и причины бывают двух родов.
        // Terminating, LoggingOff, ServicingUpdate, Uninstall — процессу конец (обновление
        // пакета, выключение телефона): отмена приходит каждой активации, и туннель надо
        // закрыть штатно. Остальные — претензия к самой активации. 14 октября активация без
        // Connect и Disconnect, пришедшая на шестом часу работы туннеля, через 25 с была
        // отменена с причиной ExecutionTimeExceeded; прежний обработчик на любую отмену
        // останавливал канал, и рабочий туннель гас из-за активации, которая его не
        // держала. Теперь такой активации завершаем её собственную отсрочку (у отменённой
        // задачи на это 5 с), а туннель и остальные активации не трогаем. Если отменённая —
        // последняя из удерживаемых, процесс держать больше нечем, и идём прежним путём.
        private static void OnCanceled(Activation activation, BackgroundTaskCancellationReason reason)
        {
            bool processEnds = reason == BackgroundTaskCancellationReason.Terminating
                            || reason == BackgroundTaskCancellationReason.LoggingOff
                            || reason == BackgroundTaskCancellationReason.ServicingUpdate
                            || reason == BackgroundTaskCancellationReason.Uninstall;

            int others;
            lock (_gate) others = _held.Count - (activation.Released ? 0 : 1);

            FileLog.Important($"[BG TASK] Отмена задачи системой, причина: {reason} (активация #{activation.Number}, других удерживается: {others})");

            if (!processEnds && others > 0)
            {
                Release(activation);
                FileLog.Important($"[BG TASK] Отменена только активация #{activation.Number} — её отсрочку завершил, туннель и процесс не трогаю.");
                return;
            }

            // Раньше сюда передавался null, и канал оставался нетронутым: система узнавала
            // о конце сеанса только по смерти процесса. Останавливаем канал текущего сеанса.
            try { _plugin.Disconnect(_plugin.CurrentChannel); }
            catch (Exception ex) { FileLog.Important($"[BG TASK] Disconnect при отмене не удался: {ex.Message}"); }
            RequestExit("отмена системой");
        }

        // Завершить отсрочку одной активации. Повторный вызов ничего не делает.
        private static void Release(Activation activation)
        {
            lock (_gate)
            {
                if (activation.Released) return;
                activation.Released = true;
                _held.Remove(activation);
            }
            try { activation.Deferral.Complete(); } catch { }
        }

        private void OnPluginDisconnected()
        {
            // Ресурсы плагин к этому моменту уже освободил сам — остаётся только выход.
            FileLog.Important("[BG TASK] Плагин сообщил об отключении — прошу выход процесса.");
            RequestExit("отключение");
        }

        // ===================== выход процесса =====================
        //
        // Процесс должен уйти, как только туннеля в нём больше нет: пока он жив, он держит
        // ресурсы туннеля и plugin.alive, и следующее подключение упиралось в него
        // (ошибка 691). Но уйти не вовремя ещё хуже — убить подключение, которое система
        // как раз привела в этот же процесс.
        //
        // Прежняя схема (флаг _exiting + номер подключения) имела дыру: второй запрос
        // выхода в окне ожидания молча отбрасывался, первый потом «отступал» из-за нового
        // подключения, и выход не назначался уже никогда — процесс оставался висеть без
        // туннеля. Теперь решение принимается только по состоянию в момент срабатывания:
        // RequestExit взводит (или перевзводит) один таймер, а таймер выходит, только если
        // Connect не выполняется, туннель не поднят, новых подключений с момента запроса не
        // было и последняя активация была больше 2 с назад. Иначе — запись в журнал и
        // ничего: кто поднимет новый сеанс, тот при его конце и попросит выход снова.
        // Выход по просьбе сторожа приложения в силе, только пока приложения нет: если за
        // время ожидания его открыли, процесс остаётся.
        //
        // Порядок выхода проверен на телефоне в 1.4.0.2 и не меняется: запись в журнал,
        // затем Complete() ВСЕХ отсрочек, затем CoreApplication.Exit(). Complete() — это
        // разрешение системе убить процесс, поэтому оно идёт последним перед выходом:
        // прежний порядок (сначала Complete, потом ожидание) процесс переживал не всегда,
        // запись в журнале обрывалась на середине Disconnect.
        //
        // Всё это идёт на потоке таймера, а не на потоке платформы: пока мы держим её
        // вызов, она ждёт его возврата.

        private const int ExitDelayMs = 1250;
        private const int ActivationQuietMs = 2000;

        private static System.Threading.Timer _exitTimer;
        private static bool _exitPending;     // таймер взведён и ещё не сработал
        private static bool _exitStarted;     // решение выйти принято, назад дороги нет
        private static string _exitReason;
        private static int _exitGeneration;   // номер подключения в момент запроса
        private static int _exitGuardStreak;  // >0: выход просил сторож приложения, и это его такой выход подряд

        internal static void RequestExit(string reason)
        {
            ArmExit(reason, 0);
        }

        // Последний запрос переписывает прежний целиком: выход, о котором после сторожа
        // попросил кто-то ещё, от приложения уже не зависит. Сам сторож чужой запрос не
        // переписывает — иначе тот выход стал бы зависеть от приложения. false — выход не
        // назначен.
        private static bool ArmExit(string reason, int guardStreak)
        {
            lock (_gate)
            {
                if (_exitStarted) return false;
                if (guardStreak > 0 && _exitPending) return false;
                _exitReason = reason;
                _exitGuardStreak = guardStreak;
                _exitGeneration = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration);
                _exitPending = true;
                try
                {
                    if (_exitTimer == null)
                        _exitTimer = new System.Threading.Timer(_ => OnExitTimer(), null, ExitDelayMs, System.Threading.Timeout.Infinite);
                    else
                        _exitTimer.Change(ExitDelayMs, System.Threading.Timeout.Infinite);
                }
                catch (Exception ex)
                {
                    _exitPending = false;
                    FileLog.Important($"[BG TASK] Не удалось завести таймер выхода: {ex.Message}");
                    return false;
                }
            }
            FileLog.Important($"[BG TASK] Запрошен выход ({reason}) — решу через {ExitDelayMs} мс.");
            return true;
        }

        private static void OnExitTimer()
        {
            string reason;
            string why = null;
            int recheckMs = 0;
            int guardStreak = 0;
            bool guardDropped = false;

            // До замка: это открытие файла, а нужно оно только выходу по просьбе сторожа.
            // Такой выход в силе, только если приложения точно нет: «проверить не удалось»
            // сторож и сам за отсутствие не считает.
            LockState app = System.Threading.Volatile.Read(ref _exitGuardStreak) > 0
                ? TunnelContract.ProbeLock(TunnelContract.AppLockName)
                : LockState.Free;

            lock (_gate)
            {
                if (_exitStarted || !_exitPending) return;
                _exitPending = false;
                reason = _exitReason;

                long sinceActivationMs = (Stopwatch.GetTimestamp() - System.Threading.Interlocked.Read(ref _lastActivationTicks))
                                         * 1000 / Stopwatch.Frequency;

                if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) > 0)
                    why = "выполняется Connect";
                else if (_plugin.IsConnected)
                    why = "туннель поднят";
                else if (_plugin.EndingSession)
                    // Плагин попросил систему отключить профиль и ждёт её Disconnect: выход
                    // сейчас оборвал бы это на середине. Когда ожидание кончится, выход
                    // попросит Disconnect или сборщик простоя.
                    why = "плагин ждёт, пока система отключит профиль";
                else if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration) != _exitGeneration)
                    why = "после запроса пришло новое подключение";
                else if (_exitGuardStreak > 0 && app != LockState.Free)
                {
                    why = app == LockState.Held ? "приложение снова отвечает" : "приложение проверить не удалось";
                    guardDropped = true;
                }
                else if (sinceActivationMs < ActivationQuietMs)
                {
                    // Система только что подняла нас новым событием; его Connect, возможно,
                    // ещё не успел начаться. Но и бросать запрос нельзя: отключение само
                    // приходит активацией, и тогда этот случай — правило, а не исключение.
                    // Проверяем ещё раз, когда окно в 2 с закроется. Номер подключения
                    // остаётся прежним, так что пришедший за это время Connect выход отменит.
                    why = $"последняя активация {sinceActivationMs} мс назад";
                    // В пределах [100, 2100] мс, что бы ни показал счёт: перепроверка не должна
                    // откладывать выход дольше одного окна.
                    long wait = ActivationQuietMs - Math.Max(0, sinceActivationMs) + 100;
                    recheckMs = (int)Math.Max(100, Math.Min(ActivationQuietMs + 100, wait));
                    try
                    {
                        _exitTimer.Change(recheckMs, System.Threading.Timeout.Infinite);
                        _exitPending = true;
                    }
                    catch { recheckMs = 0; }
                }
                else
                {
                    _exitStarted = true;
                    guardStreak = _exitGuardStreak;
                }
            }

            if (why != null)
            {
                // Сторож должен узнать, что его просьбу сняли: приложение могло появиться и
                // исчезнуть между его тиками, и счёт «приложения нет» шёл бы дальше.
                if (guardDropped) System.Threading.Interlocked.Exchange(ref _guardExitDropped, 1);

                FileLog.Important($"[BG TASK] выход отложен: {why} ({reason})."
                                  + (recheckMs > 0 ? $" Проверю снова через {recheckMs} мс." : ""));
                return;
            }

            // Отметка для следующего процесса — в самый момент выхода, а не при просьбе:
            // просьбу могли отложить, и отметка осталась бы от выхода, которого не было.
            if (guardStreak > 0) TunnelContract.MarkGuardExit(guardStreak);

            try { FileLog.Important($"[BG TASK] TearDown: отпускаю задачу и выхожу ({reason})."); } catch { }

            CompleteAllDeferrals();

            try { Windows.ApplicationModel.Core.CoreApplication.Exit(); }
            catch (Exception ex)
            {
                try { FileLog.Important($"[BG TASK] CoreApplication.Exit не удался: {ex.Message}"); } catch { }
            }
        }

        // ===================== сборщик простоя =====================
        //
        // Подстраховка правила выхода: если процесс остался без туннеля, а выход так никто
        // и не попросил (или запрос отложили, а нового повода не нашлось), раз в секунду
        // смотрим на состояние и после трёх пустых тиков подряд просим выход сами.
        //
        // Только после хотя бы одного завершённого Connect: до него процесс только что
        // поднят системой ради подключения, которое вот-вот придёт, и «простой» в это
        // время — не повод выходить.

        private const int ReaperPeriodMs = 1000;
        private const int ReaperIdleTicks = 3;

        private static System.Threading.Timer _reaper;
        private static int _idleTicks;

        private static void StartReaper()
        {
            lock (_gate)
            {
                if (_reaper != null) return;
                try { _reaper = new System.Threading.Timer(_ => ReaperTick(), null, ReaperPeriodMs, ReaperPeriodMs); }
                catch (Exception ex) { FileLog.Important($"[BG TASK] Не удалось завести сборщик простоя: {ex.Message}"); }
            }
        }

        private static void ReaperTick()
        {
            if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectsFinished) == 0) return;

            lock (_gate)
            {
                bool idle = !_exitStarted && !_exitPending
                            && System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) == 0
                            && !_plugin.IsConnected
                            && !_plugin.EndingSession;
                if (!idle) { _idleTicks = 0; return; }
                if (++_idleTicks < ReaperIdleTicks) return;
                _idleTicks = 0;
            }

            RequestExit("простой");
        }

        // ===================== сторож приложения =====================
        //
        // Процесс туннеля не живёт без приложения. Раз в пять секунд смотрим на app.alive —
        // замок, который приложение держит всю свою жизнь, — и если он свободен
        // AppGuardGraceMs подряд, уходим: поднятый туннель завершаем через систему, как при
        // закрытии приложения, а процесс без туннеля просто выходит.
        //
        // «Ответ» приложения — именно замок, а не обмен сообщениями. Свёрнутое приложение
        // W10M замораживает: отвечать оно не может, а замок держит. С настоящим опросом
        // туннель гас бы через полминуты после перехода в браузер.
        //
        // До сторожа без приложения оставались жить:
        //  - процесс, поднятый системой без подключения (она делает это после каждого
        //    сеанса): сборщик простоя начинает работать только после первого Connect, и
        //    такой процесс висел часами — 13 октября девять часов подряд;
        //  - туннель, при котором приложения не было с самого начала (подняли из настроек
        //    системы; приложение выгрузили, пока туннель поднимался): наблюдение в плагине
        //    взводится, только увидев приложение живым.
        // Закрытие приложения при поднятом туннеле по-прежнему ловит наблюдение в плагине,
        // за 2 с; сторож — общая страховка с отсрочкой, за которую перезапущенное
        // приложение успевает вернуться.
        //
        // Система сама поднимает процесс заново, обычно через доли секунды после его
        // смерти: с 9 по 14 октября — после каждого из четырёх процессов, в которых был
        // сеанс. Если она делает так и после выхода сторожа, выходить снова и снова незачем
        // и вредно: каждый выход — окно, в которое подключение попадёт в умирающий процесс.
        // Поэтому свой выход сторож отмечает в настройках, и следующий процесс продолжает
        // счёт выходов подряд. Обнуляют счёт только настоящие события: появилось приложение
        // или пришло подключение. После AppGuardRespawnLimit выходов подряд процесс без
        // туннеля сторож больше не гасит — до такого события. Срока давности у счёта нет:
        // поднимай система процесс не сразу, а через минуту, круг «выход — подъём» был бы
        // тем же самым. Туннель без приложения сторож завершает всегда.

        private const int AppGuardPeriodMs = 5000;
        private const int AppGuardGraceMs = 30000;
        private const int AppGuardRefireMs = 15000;
        private const int AppGuardRespawnLimit = 2;

        private static System.Threading.Timer _appGuard;
        private static int _appGuardBusy;
        private static int _guardExitDropped;   // 0/1: правило выхода сняло просьбу сторожа

        // Дальше — только из тика сторожа (и из StartAppGuard до первого тика).
        private static readonly Stopwatch _noApp = new Stopwatch();            // сколько подряд приложения нет
        private static readonly Stopwatch _sinceGuardActed = new Stopwatch();  // чтобы не повторять просьбу каждый тик
        private static LockState _guardLastSeen = LockState.Unknown;
        private static int _guardStreak;     // выходов сторожа подряд перед этим процессом
        private static bool _guardGaveUp;
        private static bool _guardMarkCleared;
        private static int _guardSeenGen;    // подключение, которое сторож уже учёл

        private static void StartAppGuard()
        {
            lock (_gate)
            {
                if (_appGuard != null) return;

                long agoMs;
                _guardStreak = TunnelContract.ReadGuardExitStreak(out agoMs);
                if (_guardStreak > 0)
                    FileLog.Important($"[APP GUARD] Перед этим процессом сторож выходил подряд {_guardStreak} раз(а), последний — {agoMs} мс назад.");

                try { _appGuard = new System.Threading.Timer(_ => AppGuardTick(), null, 0, AppGuardPeriodMs); }
                catch (Exception ex) { FileLog.Important($"[APP GUARD] Не удалось завести сторожа: {ex.Message}"); }
            }
        }

        private static void AppGuardTick()
        {
            if (System.Threading.Interlocked.Exchange(ref _appGuardBusy, 1) == 1) return;
            try
            {
                // Подключение в этом процессе — настоящее событие: подъёмы вхолостую кончились,
                // а отсрочка для его туннеля считается заново, от конца Connect. Иначе она шла
                // бы от первого тика процесса: Connect из настроек длиной 20 с оставлял бы
                // туннелю десять секунд, а в процессе, простоявшем без приложения час, туннель
                // гас бы на первом же тике после подъёма.
                int gen = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration);
                bool connecting = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) > 0;
                bool newConnect = connecting || gen != _guardSeenGen;
                if (newConnect)
                {
                    _guardSeenGen = gen;
                    ResetGuardStreak();
                }

                // Правило выхода сняло просьбу сторожа: приложение было на месте.
                if (System.Threading.Interlocked.Exchange(ref _guardExitDropped, 0) == 1) _noApp.Reset();

                var app = TunnelContract.ProbeLock(TunnelContract.AppLockName);
                if (app != LockState.Free)
                {
                    // Held — приложение на месте. Unknown — проверить не удалось: по нему
                    // ничего не решаем, а «приложения нет» считаем заново.
                    _noApp.Reset();
                    if (app == LockState.Held)
                    {
                        if (_guardLastSeen != LockState.Held) FileLog.Important("[APP GUARD] Приложение отвечает.");
                        _guardLastSeen = LockState.Held;
                        ResetGuardStreak();
                    }
                    return;
                }

                if (_guardLastSeen != LockState.Free)
                {
                    _guardLastSeen = LockState.Free;
                    FileLog.Important($"[APP GUARD] Приложение не отвечает — жду его {AppGuardGraceMs / 1000} с.");
                }
                if (newConnect || !_noApp.IsRunning) _noApp.Restart();

                // Connect на стеке — его исход разберёт следующий тик.
                if (connecting) return;

                long ms = _noApp.ElapsedMilliseconds;
                if (ms < AppGuardGraceMs) return;
                if (_sinceGuardActed.IsRunning && _sinceGuardActed.ElapsedMilliseconds < AppGuardRefireMs) return;

                if (_plugin.IsConnected)
                {
                    if (_plugin.EndingSession) return;
                    _sinceGuardActed.Restart();
                    FileLog.Important($"[APP GUARD] Туннель поднят, а приложение не отвечает уже {ms / 1000} с — прошу систему отключить профиль.");
                    try { _plugin.EndSessionFromPlugin("приложение не отвечает", true); }
                    catch (Exception ex) { FileLog.Important($"[APP GUARD] Завершить сеанс не удалось: {ex.Message}"); }
                    return;
                }

                lock (_gate)
                {
                    // Выход уже назначен кем-то ещё — его правило разберётся само.
                    if (_exitStarted || _exitPending) return;
                }

                if (_guardStreak >= AppGuardRespawnLimit)
                {
                    if (!_guardGaveUp)
                    {
                        _guardGaveUp = true;
                        FileLog.Important($"[APP GUARD] Приложение не отвечает уже {ms / 1000} с, но система поднимает процесс после каждого выхода сторожа (подряд: {_guardStreak}) — больше не выхожу, жду приложение или подключение.");
                    }
                    return;
                }

                if (!ArmExit("приложение не отвечает", _guardStreak + 1)) return;
                _sinceGuardActed.Restart();
                FileLog.Important($"[APP GUARD] Приложение не отвечает уже {ms / 1000} с, туннеля нет — попросил выход.");
            }
            catch (Exception ex)
            {
                try { FileLog.Important($"[APP GUARD] Сбой проверки: {ex.Message}"); } catch { }
            }
            finally
            {
                System.Threading.Volatile.Write(ref _appGuardBusy, 0);
            }
        }

        // Настоящее событие — приложение или подключение. Отметку в настройках снимаем один
        // раз на процесс: снова её может записать только выход этого же процесса.
        private static void ResetGuardStreak()
        {
            _guardStreak = 0;
            _guardGaveUp = false;
            if (_guardMarkCleared) return;
            _guardMarkCleared = true;
            TunnelContract.ClearGuardExits();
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
        internal static bool HoldsPluginLock => _pluginLock != null;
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
                // Сразу за замком — чей он: до своего первого s_State приложение видит запись
                // прежнего процесса и по несовпадению номеров понимает, что она не про нас.
                long pid = TunnelContract.CurrentProcessId();
                TunnelContract.WriteLockOwner(pid);
                FileLog.Important($"[LOCK] plugin.alive занят (pid {pid})"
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
            Activation[] all;
            lock (_gate)
            {
                all = _held.ToArray();
                _held.Clear();
                foreach (var a in all) a.Released = true;
            }
            foreach (var a in all)
            {
                try { a.Deferral.Complete(); } catch { }
            }
        }
    }
}