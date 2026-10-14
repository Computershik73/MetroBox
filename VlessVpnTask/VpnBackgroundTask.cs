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

        // ===================== активации и их отсрочки =====================
        //
        // Каждое событие платформы приходит своей активацией фоновой задачи. До 1.4.0.9
        // отсрочка бралась на каждую активацию и держалась до выхода процесса, а выходил
        // процесс сам, через CoreApplication.Exit. Журналы с телефона показали, чем это
        // кончается:
        //  - активация, не принёсшая ни Connect, ни Disconnect, для системы — задача,
        //    которая числится работающей и ничего не делает. При поднятом туннеле такую
        //    отменили через 25 с (ExecutionTimeExceeded, 14 октября 01:03), и прежний
        //    обработчик погасил из-за неё туннель, работавший шестой час. Без туннеля —
        //    через пять минут (IdleTask, 14 октября 03:03);
        //  - после сеанса процесс исчезал раньше, чем успевал выйти сам, — с незавершёнными
        //    задачами, — и система тут же поднимала новый с двумя активациями без
        //    подключения. 14 октября подключение, набранное через 20 с после этого,
        //    кончилось ошибкой 691, не дойдя до плагина;
        //  - CoreApplication.Exit процесс не убивает: 14 октября в 03:03 «вышедший» процесс
        //    остался жить с plugin.alive в руках, а система подняла рядом второй, который
        //    больше восьми минут пытался занять этот замок.
        //
        // Теперь задача ведёт себя как обычная фоновая задача: отсрочка держится, только
        // пока она нужна. Активация, принёсшая Connect, держит процесс до конца сеанса.
        // Любая другая (Disconnect, событие без вызова плагина) отпускается через
        // ActivationSettleMs. После сеанса отпускается всё, что осталось, а через несколько
        // секунд без дела процесс завершает себя сам (см. раздел «процесс без дела уходит»).

        private sealed class Activation
        {
            public int Number;
            public BackgroundTaskDeferral Deferral;
            public long ArrivedTs;   // Stopwatch.GetTimestamp() на входе в Run
            public int ConnectGen;   // подключение, которое она держит; 0 — никакого. Под _gate
            public bool Released;    // отсрочка завершена. Под _gate
        }

        // Активации, чьи отсрочки ещё удерживаются. Доступ только под _gate.
        private static readonly List<Activation> _held = new List<Activation>();
        private static int _activations;

        // Connect приходит через 16–94 мс после своей активации, Disconnect — в ту же
        // миллисекунду. Секунда — десятикратный запас.
        private const int ActivationSettleMs = 1000;

        // Момент последней активации по секундомеру процесса (Stopwatch.GetTimestamp), а не
        // по часам: шаг системного времени назад (синхронизация по сети оператора) делал
        // «прошло с активации» отрицательным. long на ARM пишется не атомарно — только
        // через Interlocked.
        private static long _lastActivationTicks;

        private static long MsBetween(long fromTs, long toTs)
        {
            return (toTs - fromTs) * 1000 / Stopwatch.Frequency;
        }

        // Сеанс идёт: Connect на стеке или туннель поднят и ещё не разобран.
        private static bool SessionLive()
        {
            return System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) > 0
                   || (_plugin.IsConnected && !_plugin.SessionEnded);
        }

        public void Run(IBackgroundTaskInstance taskInstance)
        {
            FileLog.Init();
            long now = Stopwatch.GetTimestamp();
            System.Threading.Interlocked.Exchange(ref _lastActivationTicks, now);

            int n = System.Threading.Interlocked.Increment(ref _activations);
            var activation = new Activation { Number = n, Deferral = taskInstance.GetDeferral(), ArrivedTs = now };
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

            // Срок активации считаем от её прихода и заводим до ProcessEventAsync: если тот
            // не вернётся, решение об отсрочке всё равно будет принято.
            var settle = SettleActivationAsync(activation);

            var sw = Stopwatch.StartNew();
            try
            {
                // Плагин один на процесс; событие активации платформа передаёт ему сама.
                // Сеанс завершают OnPluginDisconnected (штатное или ошибочное отключение) и
                // OnCanceled (отмена задачи системой).
                VpnChannel.ProcessEventAsync(_plugin, taskInstance.TriggerDetails);
            }
            catch (Exception ex)
            {
                // Живой сеанс из-за сбоя одного события не гасим: если туннель поднят,
                // правило отпускания само откажется.
                FileLog.Important($"[BG TASK ERROR] ProcessEventAsync кинул исключение: {ex.Message}");
                RequestRelease("ошибка ProcessEventAsync");
            }

            // По этой строке видно, выполняется ли Connect внутри ProcessEventAsync: тогда
            // вызов длится столько же, сколько сам Connect. Быстрый возврат не пишем.
            if (sw.ElapsedMilliseconds >= 200)
                FileLog.Important($"[BG TASK] Активация #{n}: ProcessEventAsync вернулся через {sw.ElapsedMilliseconds} мс.");
        }

        // Плагин зовёт это в начале каждого Connect, сразу после смены номера подключения.
        // Подключение записываем за активациями, пришедшими за последнюю секунду: одна из
        // них его и принесла. Если таких нет (Connect пришёл позже обычного) — за самой
        // свежей из удерживаемых: у сеанса должна быть хоть одна своя отсрочка.
        internal static void NoteConnectStarted(int gen)
        {
            long now = Stopwatch.GetTimestamp();
            int owners = 0;
            lock (_gate)
            {
                Activation newest = null;
                foreach (var a in _held)
                {
                    if (newest == null || a.ArrivedTs > newest.ArrivedTs) newest = a;
                    if (MsBetween(a.ArrivedTs, now) <= ActivationSettleMs)
                    {
                        a.ConnectGen = gen;
                        owners++;
                    }
                }
                if (owners == 0 && newest != null)
                {
                    newest.ConnectGen = gen;
                    owners = 1;
                }
            }
            if (owners == 0)
                FileLog.Important($"[BG TASK] Подключение #{gen} началось без единой удерживаемой активации — процесс держит только система.");

            // Настоящее событие: счёт активаций без подключения начинается заново.
            ResetIdleReleases();
        }

        // ===================== активация без подключения =====================
        //
        // Через ActivationSettleMs после прихода активации решаем, держать ли её отсрочку.
        // Принесла Connect — держим до конца сеанса. Нет — завершаем: такой активации
        // делать больше нечего, и чем дольше она числится работающей, тем вернее система
        // отменит её сама (см. шапку раздела выше).
        //
        // Защита от круга. Система поднимает процесс с двумя активациями без подключения
        // всякий раз, когда прежний процесс исчез. Если бы она делала так и в ответ на
        // завершение этих активаций, получился бы круг «подняла — отпустили — подняла».
        // Поэтому отпущенные без сеанса активации считаем подряд, через все процессы (счёт
        // лежит в настройках и обнуляется только настоящим Connect), и после
        // IdleReleaseLimit перестаём отпускать: такие держим, как до 1.4.0.9. Активации,
        // отпущенные при поднятом туннеле, в счёт не идут: там процесс держит сеанс.

        private const int IdleReleaseLimit = 8;

        private static int _idleReleases = -1;   // -1 — ещё не прочитан. Под _gate
        private static bool _idleLimitLogged;    // под _gate

        private static async Task SettleActivationAsync(Activation a)
        {
            try
            {
                await Task.Delay(ActivationSettleMs).ConfigureAwait(false);

                bool sessionLive = SessionLive();
                int gen = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration);

                bool released = false, adopted = false, limited = false;
                int left = 0, idleCount = -1;
                lock (_gate)
                {
                    if (a.Released || a.ConnectGen != 0) return;

                    if (sessionLive && !AnyOwnerHeldLocked())
                    {
                        // Сеанс идёт, а своей отсрочки у него нет (его активацию уже
                        // отпустили или отменили) — процесс держать больше нечем.
                        a.ConnectGen = gen;
                        adopted = true;
                    }
                    else
                    {
                        if (!sessionLive)
                        {
                            if (_idleReleases < 0) _idleReleases = TunnelContract.ReadIdleReleases();
                            if (_idleReleases >= IdleReleaseLimit)
                            {
                                limited = !_idleLimitLogged;
                                _idleLimitLogged = true;
                                if (!limited) return;
                            }
                            else
                            {
                                // Запись — под тем же замком, что и обнуление в
                                // ResetIdleReleases: иначе запоздавшая запись легла бы поверх
                                // нуля, и следующий процесс начал бы счёт не с начала.
                                idleCount = ++_idleReleases;
                                TunnelContract.WriteIdleReleases(idleCount);
                            }
                        }

                        if (!limited)
                        {
                            a.Released = true;
                            _held.Remove(a);
                            released = true;
                            left = _held.Count;
                        }
                    }
                }

                if (released)
                {
                    try { a.Deferral.Complete(); } catch { }
                    FileLog.Important($"[BG TASK] Активация #{a.Number} подключения не принесла — её отсрочку завершил (удерживается ещё: {left})."
                                      + (idleCount >= 0 ? $" Без сеанса подряд: {idleCount}." : ""));
                }
                else if (adopted)
                {
                    FileLog.Important($"[BG TASK] У идущего сеанса нет своей удерживаемой активации — оставляю за ним активацию #{a.Number}.");
                }
                else if (limited)
                {
                    FileLog.Important($"[BG TASK] Активации без подключения идут одна за другой ({IdleReleaseLimit} подряд без единого Connect) — похоже на круг. Активацию #{a.Number} и следующие держу, как до 1.4.0.9.");
                }
            }
            catch (Exception ex)
            {
                try { FileLog.Important($"[BG TASK] Не удалось решить судьбу активации #{a.Number}: {ex.Message}"); } catch { }
            }
        }

        // Только под _gate.
        private static bool AnyOwnerHeldLocked()
        {
            foreach (var a in _held)
                if (a.ConnectGen != 0) return true;
            return false;
        }

        private static void ResetIdleReleases()
        {
            // Счёт уходов процесса без дела — туда же: подключение пришло, круга нет.
            if (TunnelContract.ReadIdleExits() != 0) TunnelContract.WriteIdleExits(0);
            _idleExitLimitLogged = false;

            lock (_gate)
            {
                _idleLimitLogged = false;
                if (_idleReleases == 0) return;
                _idleReleases = 0;
                TunnelContract.WriteIdleReleases(0);
            }
        }

        // ===================== отмена задачи системой =====================
        //
        // Система отменяет не процесс, а одну активацию. Terminating, LoggingOff,
        // ServicingUpdate, Uninstall значат, что процессу конец (обновление пакета,
        // выключение телефона): отмена приходит каждой активации, и туннель надо закрыть
        // штатно. С остальными причинами прежний обработчик поступал так же — и 14 октября
        // погасил рабочий туннель из-за активации, которая его не держала. Теперь туннель
        // закрываем, только если отменили активацию, на которой держится нынешний сеанс:
        // она единственная из удерживаемых принесла идущее подключение, или вообще последняя
        // удерживаемая. Система от сеанса отказалась, и закрыть его штатно лучше, чем ждать,
        // пока процесс снимут. Если подключение записано ещё за одной удерживаемой активацией
        // (в секунду перед Connect их могло прийти несколько), сеанс держит она, и отменённой
        // просто завершаем отсрочку — как и любой другой. У отменённой задачи на это пять
        // секунд, поэтому её отсрочку завершаем сразу и на пути с закрытием туннеля.
        // Решение и снятие — одним шагом под замком: две отмены разом иначе обе увидели бы
        // «есть ещё одна» и оставили бы поднятый туннель без единой отсрочки.
        private static void OnCanceled(Activation a, BackgroundTaskCancellationReason reason)
        {
            bool processEnds = reason == BackgroundTaskCancellationReason.Terminating
                            || reason == BackgroundTaskCancellationReason.LoggingOff
                            || reason == BackgroundTaskCancellationReason.ServicingUpdate
                            || reason == BackgroundTaskCancellationReason.Uninstall;

            bool sessionLive = SessionLive();
            int gen = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration);

            bool carriesSession, releasedNow = false, wasReleased;
            int held;
            lock (_gate)
            {
                wasReleased = a.Released;

                bool owns = gen != 0 && a.ConnectGen == gen;
                bool otherOwner = false;
                foreach (var b in _held)
                    if (!ReferenceEquals(b, a) && gen != 0 && b.ConnectGen == gen) { otherOwner = true; break; }

                carriesSession = sessionLive && !wasReleased
                                 && ((owns && !otherOwner) || _held.Count <= 1);

                if (!wasReleased)
                {
                    a.Released = true;
                    _held.Remove(a);
                    releasedNow = true;
                }
                held = _held.Count;
            }

            FileLog.Important($"[BG TASK] Отмена задачи системой, причина: {reason} (активация #{a.Number}"
                              + (carriesSession ? ", на ней нынешний сеанс" : "")
                              + $"; удерживается: {held}).");

            if (!processEnds && !carriesSession)
            {
                if (releasedNow)
                {
                    try { a.Deferral.Complete(); } catch { }
                    FileLog.Important($"[BG TASK] Активация #{a.Number} сеанс не держит — завершил только её отсрочку, туннель не трогаю.");
                }
                return;
            }

            // Канал останавливаем, только если есть что останавливать: в процессе без сеанса
            // этот вызов лишь затирал запись о последнем сеансе пустой «down, sid=0».
            if (sessionLive)
            {
                try { _plugin.Disconnect(_plugin.CurrentChannel); }
                catch (Exception ex) { FileLog.Important($"[BG TASK] Disconnect при отмене не удался: {ex.Message}"); }
            }

            // Отсрочку отменённой активации — сразу, после Disconnect: правило отпускания
            // может отказать (на остановку канала система отвечает новым набором), а держать
            // отменённую задачу дольше пяти секунд нельзя.
            if (releasedNow)
            {
                try { a.Deferral.Complete(); } catch { }
            }
            RequestRelease("отмена системой");
        }

        private void OnPluginDisconnected()
        {
            // Ресурсы плагин к этому моменту уже освободил сам — остаётся отпустить задачу.
            RequestRelease("отключение");
        }

        // ===================== когда отпускать задачу =====================
        //
        // Сеанс кончился — отсрочки его активаций больше не нужны. Отпустить не вовремя
        // нельзя: система может привести новое подключение в этот же процесс, и его
        // отсрочка должна уцелеть. Поэтому решение принимается не в момент просьбы, а по
        // состоянию через ReleaseDelayMs: RequestRelease взводит (или перевзводит) один
        // таймер, и таймер отпускает, только если Connect не выполняется, туннель не поднят,
        // плагин не ждёт отключения профиля, новых подключений с момента просьбы не было и
        // самой свежей активации больше ActivationSettleMs (её судьбу к этому времени уже
        // решил SettleActivationAsync). Иначе — запись в журнал и ничего: кто поднимет
        // новый сеанс, тот при его конце попросит снова.
        //
        // Всё это идёт на потоке таймера, а не на потоке платформы: пока мы держим её
        // вызов, она ждёт его возврата.

        private const int ReleaseDelayMs = 500;

        private static System.Threading.Timer _releaseTimer;
        private static bool _releasePending;     // таймер взведён и ещё не сработал
        private static string _releaseReason;
        private static int _releaseGeneration;   // номер подключения в момент просьбы

        internal static void RequestRelease(string reason)
        {
            lock (_gate)
            {
                if (_held.Count == 0) return;   // отпускать нечего
                _releaseReason = reason;
                _releaseGeneration = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration);
                _releasePending = true;
                try
                {
                    if (_releaseTimer == null)
                        _releaseTimer = new System.Threading.Timer(_ => OnReleaseTimer(), null, ReleaseDelayMs, System.Threading.Timeout.Infinite);
                    else
                        _releaseTimer.Change(ReleaseDelayMs, System.Threading.Timeout.Infinite);
                }
                catch (Exception ex)
                {
                    _releasePending = false;
                    FileLog.Important($"[BG TASK] Не удалось завести таймер отпускания: {ex.Message}");
                    return;
                }
            }
            FileLog.Important($"[BG TASK] Сеанса больше нет ({reason}) — отпущу задачу через {ReleaseDelayMs} мс, если не придёт новое подключение.");
        }

        private static void OnReleaseTimer()
        {
            string reason;
            string why = null;
            int recheckMs = 0;
            Activation[] all = null;

            lock (_gate)
            {
                if (!_releasePending) return;
                _releasePending = false;
                reason = _releaseReason;

                long sinceActivationMs = MsBetween(System.Threading.Interlocked.Read(ref _lastActivationTicks), Stopwatch.GetTimestamp());

                if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) > 0)
                    why = "выполняется Connect";
                else if (_plugin.IsConnected)
                    why = "туннель поднят";
                else if (_plugin.EndingSession)
                    // Плагин попросил систему отключить профиль и ждёт её Disconnect. Когда
                    // ожидание кончится, отпустить попросит Disconnect или сборщик простоя.
                    why = "плагин ждёт, пока система отключит профиль";
                else if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration) != _releaseGeneration)
                    why = "после просьбы пришло новое подключение";
                else if (sinceActivationMs < ActivationSettleMs)
                {
                    // Система только что прислала новое событие; его Connect, возможно, ещё
                    // не начался. Проверяем снова, когда срок активации выйдет. В пределах
                    // [100, срок + 100] мс, что бы ни показал счёт.
                    why = $"последняя активация {sinceActivationMs} мс назад";
                    long wait = ActivationSettleMs - Math.Max(0, sinceActivationMs) + 100;
                    recheckMs = (int)Math.Max(100, Math.Min(ActivationSettleMs + 100, wait));
                    try
                    {
                        _releaseTimer.Change(recheckMs, System.Threading.Timeout.Infinite);
                        _releasePending = true;
                    }
                    catch { recheckMs = 0; }
                }
                else
                {
                    all = _held.ToArray();
                    _held.Clear();
                    foreach (var a in all) a.Released = true;
                }
            }

            if (why != null)
            {
                FileLog.Important($"[BG TASK] задачу пока не отпускаю: {why} ({reason})."
                                  + (recheckMs > 0 ? $" Проверю снова через {recheckMs} мс." : ""));
                return;
            }

            // Complete() — разрешение системе снять задачу; чужой код под замком не зовём.
            foreach (var a in all)
            {
                try { a.Deferral.Complete(); } catch { }
            }
            if (all.Length > 0)
                FileLog.Important($"[BG TASK] Задачу отпустил ({reason}): завершено отсрочек — {all.Length}. Дальше процессом распоряжается система.");
        }

        // ===================== сборщик простоя =====================
        //
        // Подстраховка правила отпускания: если процесс остался без туннеля, а отпустить
        // задачу так никто и не попросил (или просьбу отложили, а нового повода не нашлось),
        // раз в секунду смотрим на состояние и после трёх пустых тиков подряд просим сами.
        //
        // Только после хотя бы одного завершённого Connect и только пока удерживается
        // активация, принёсшая подключение: судьбу активаций без подключения решает
        // SettleActivationAsync, и те, что он оставил из-за защиты от круга, сборщик не
        // трогает — иначе он сам замкнул бы этот круг.

        private const int ReaperPeriodMs = 1000;
        private const int ReaperIdleTicks = 3;

        private static System.Threading.Timer _reaper;
        private static int _idleTicks;

        private static void StartReaper()
        {
            lock (_gate)
            {
                if (_reaper != null) return;

                // Точка отсчёта просьб приложения «уйди» — с рождения процесса: просьба,
                // пришедшая до его первого тика, иначе стала бы точкой отсчёта и пропала.
                long seq;
                if (TunnelContract.TryReadIdleExitSeq(out seq)) _idleExitBaseline = seq;

                try { _reaper = new System.Threading.Timer(_ => ReaperTick(), null, ReaperPeriodMs, ReaperPeriodMs); }
                catch (Exception ex) { FileLog.Important($"[BG TASK] Не удалось завести сборщик простоя: {ex.Message}"); }
            }
        }

        private static void ReaperTick()
        {
            TryIdleExit();

            if (System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectsFinished) == 0) return;

            lock (_gate)
            {
                bool idle = AnyOwnerHeldLocked() && !_releasePending
                            && System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) == 0
                            && !_plugin.IsConnected
                            && !_plugin.EndingSession;
                if (!idle) { _idleTicks = 0; return; }
                if (++_idleTicks < ReaperIdleTicks) return;
                _idleTicks = 0;
            }

            RequestRelease("простой");
        }

        // ===================== процесс без дела уходит =====================
        //
        // Процесс туннеля без сеанса система считает частью приложения и замораживает
        // вместе с ним. 14 октября (1.5.0.1) после «Отключить» приложение осталось открытым,
        // пользователь выбрал другой сервер и ушёл в настройки VPN — приложение заморозили,
        // а с ним и этот процесс (Suspending с его номером в applife.txt в ту же
        // миллисекунду). «Подключить» в настройках упёрлось в замороженный процесс и
        // кончилось ошибкой 691, до плагина вызов не дошёл. В 1.5.0.0 приложение после
        // отключения закрывалось, система снимала вместе с ним и этот процесс, и следующее
        // подключение поднимало свежий — поэтому там 691 не было.
        //
        // Теперь процесс, которому делать нечего (сеанса нет, ни одной отсрочки,
        // последняя активация — IdleExitAfterMs назад), завершает себя сам. Приложение,
        // собираясь открыть настройки VPN, может попросить об этом сразу
        // (TunnelContract.RequestIdleExit) и ждёт, пока замок освободится.
        //
        // Завершаемся TerminateProcess, а не CoreApplication.Exit: тот процесс не убивает
        // (14 октября, 03:03, — см. шапку раздела об активациях).
        //
        // Защита от круга: если система в ответ на уход поднимает новый процесс без
        // подключения, тот через пять секунд уйдёт снова. Такие уходы считаем подряд, через
        // все процессы; счёт обнуляет только Connect. После IdleExitLimit сами больше не
        // уходим — кроме случая, когда об этом просит приложение.

        private const int IdleExitAfterMs = 5000;
        private const int IdleExitLimit = 3;

        private static int _idleExitBusy;
        private static long _idleExitBaseline = -1;   // номер просьбы на момент первого чтения; -1 — ещё не прочитан
        private static bool _idleExitLimitLogged;

        [DllImport("api-ms-win-core-processthreads-l1-1-0.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("api-ms-win-core-processthreads-l1-1-0.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        // С таймера сборщика простоя, раз в секунду.
        private static void TryIdleExit()
        {
            if (System.Threading.Interlocked.Exchange(ref _idleExitBusy, 1) == 1) return;
            try
            {
                bool asked = false;
                long seq;
                if (TunnelContract.TryReadIdleExitSeq(out seq))
                {
                    if (_idleExitBaseline < 0) _idleExitBaseline = seq;
                    else if (seq > _idleExitBaseline) asked = true;
                }

                lock (_gate)
                {
                    if (_held.Count > 0 || _releasePending) return;
                }
                if (SessionLive() || _plugin.EndingSession) return;

                // Свежая активация ещё может принести Connect — её срок не трогаем никогда.
                long sinceActivationMs = MsBetween(System.Threading.Interlocked.Read(ref _lastActivationTicks), Stopwatch.GetTimestamp());
                if (sinceActivationMs < (asked ? ActivationSettleMs : IdleExitAfterMs)) return;

                int exits = TunnelContract.ReadIdleExits();
                if (!asked && exits >= IdleExitLimit)
                {
                    if (!_idleExitLimitLogged)
                    {
                        _idleExitLimitLogged = true;
                        FileLog.Important($"[BG TASK] Процесс без дела, но уходить сам больше не буду: {exits} ухода подряд без единого подключения — похоже на круг.");
                    }
                    return;
                }
                TunnelContract.WriteIdleExits(exits + 1);

                FileLog.Important(asked
                    ? "[BG TASK] Приложение просит процесс без дела уйти — завершаю его, следующее подключение поднимет свежий."
                    : $"[BG TASK] Процесс без дела {sinceActivationMs / 1000} с — завершаю его сам, следующее подключение поднимет свежий (уход подряд: {exits + 1}).");
                FileLog.Drain(500);

                try { TerminateProcess(GetCurrentProcess(), 0); }
                catch (Exception ex)
                {
                    FileLog.Important($"[BG TASK] TerminateProcess недоступен ({ex.Message}) — пробую CoreApplication.Exit.");
                    try { Windows.ApplicationModel.Core.CoreApplication.Exit(); } catch { }
                }
            }
            catch (Exception ex)
            {
                try { FileLog.Important($"[BG TASK] Уход процесса без дела не удался: {ex.Message}"); } catch { }
            }
            finally
            {
                System.Threading.Volatile.Write(ref _idleExitBusy, 0);
            }
        }

        // ===================== сторож приложения =====================
        //
        // Туннель не живёт без приложения. Раз в пять секунд смотрим на app.alive — замок,
        // который приложение держит всю свою жизнь, — и если при поднятом туннеле он
        // свободен AppGuardGraceMs подряд, завершаем сеанс через систему, как при закрытии
        // приложения.
        //
        // «Ответ» приложения — именно замок, а не обмен сообщениями. Свёрнутое приложение
        // W10M замораживает: отвечать оно не может, а замок держит. С настоящим опросом
        // туннель гас бы через полминуты после перехода в браузер.
        //
        // Закрытие приложения, которое наблюдение в плагине видело живым, ловит оно само,
        // за 2 с. Сторож закрывает остальное: туннель, при котором приложения не было с
        // самого начала (подняли из настроек системы; приложение выгрузили, пока туннель
        // поднимался). Отсрочка считается от конца Connect — за неё перезапущенное
        // приложение успевает вернуться и подхватить туннель.
        //
        // Процесс без туннеля сторож не трогает: такой процесс уходит сам, когда ему нечего
        // делать (см. раздел «процесс без дела уходит»), с приложением или без него.

        private const int AppGuardPeriodMs = 5000;
        private const int AppGuardGraceMs = 30000;
        private const int AppGuardRefireMs = 15000;

        private static System.Threading.Timer _appGuard;
        private static int _appGuardBusy;

        // Дальше — только из тика сторожа.
        private static readonly Stopwatch _noApp = new Stopwatch();            // сколько подряд приложения нет
        private static readonly Stopwatch _sinceGuardActed = new Stopwatch();  // чтобы не повторять просьбу каждый тик
        private static LockState _guardLastSeen = LockState.Unknown;
        private static int _guardSeenGen;    // подключение, которое сторож уже учёл

        private static void StartAppGuard()
        {
            lock (_gate)
            {
                if (_appGuard != null) return;
                try { _appGuard = new System.Threading.Timer(_ => AppGuardTick(), null, 0, AppGuardPeriodMs); }
                catch (Exception ex) { FileLog.Important($"[APP GUARD] Не удалось завести сторожа: {ex.Message}"); }
            }
        }

        private static void AppGuardTick()
        {
            if (System.Threading.Interlocked.Exchange(ref _appGuardBusy, 1) == 1) return;
            try
            {
                // Отсрочка для туннеля считается от конца его Connect, а не от первого тика
                // процесса: иначе Connect из настроек длиной 20 с оставлял бы туннелю десять
                // секунд, а в процессе, простоявшем без приложения час, туннель гас бы на
                // первом же тике после подъёма.
                int gen = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectGeneration);
                bool connecting = System.Threading.Volatile.Read(ref VlessVpnPlugin.ConnectInFlight) > 0;
                bool newConnect = connecting || gen != _guardSeenGen;
                if (newConnect) _guardSeenGen = gen;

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
                    }
                    return;
                }

                if (_guardLastSeen != LockState.Free)
                {
                    _guardLastSeen = LockState.Free;
                    FileLog.Important("[APP GUARD] Приложение не отвечает.");
                }
                if (newConnect || !_noApp.IsRunning) _noApp.Restart();

                // Connect на стеке — его исход разберёт следующий тик. Без туннеля сторожу
                // делать нечего.
                if (connecting || !_plugin.IsConnected) return;

                long ms = _noApp.ElapsedMilliseconds;
                if (ms < AppGuardGraceMs) return;
                if (_sinceGuardActed.IsRunning && _sinceGuardActed.ElapsedMilliseconds < AppGuardRefireMs) return;
                if (_plugin.EndingSession) return;

                _sinceGuardActed.Restart();
                FileLog.Important($"[APP GUARD] Туннель поднят, а приложение не отвечает уже {ms / 1000} с — прошу систему отключить профиль.");
                try { _plugin.EndSessionFromPlugin("приложение не отвечает", true); }
                catch (Exception ex) { FileLog.Important($"[APP GUARD] Завершить сеанс не удалось: {ex.Message}"); }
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

        // ===================== plugin.alive: процесс туннеля жив =====================
        //
        // Приложение не может спросить у системы, жив ли процесс туннеля: статус профиля
        // говорит «отключено» раньше, чем процесс на самом деле уходит (7 октября — на
        // 4.4 с, а в худшем случае на минуту). Поэтому процесс держит plugin.alive
        // монопольно открытым всю свою жизнь и НИКОГДА не закрывает его сам: освободить
        // файл может только смерть процесса. «Свободен» для приложения значит ровно
        // «процесса больше нет». Обратное неверно: процесс без сеанса живёт ещё несколько
        // секунд, пока не уйдёт сам, и замок при этом занят — о туннеле приложение судит по
        // записи сеанса, а не по одному замку.
        //
        // С первого раза файл может не открыться: его как раз проверяет приложение, или
        // ещё жив прежний процесс туннеля. Десять секунд повторяем каждые 500 мс, дальше —
        // раз в пять секунд: 14 октября второй процесс пробовал занять замок, который
        // держал первый, дважды в секунду больше восьми минут.

        private static readonly object _lockGate = new object();
        internal static bool HoldsPluginLock => _pluginLock != null;
        private static System.IO.FileStream _pluginLock;      // не закрывается никогда
        private static System.Threading.Timer _lockRetry;
        private static int _lockAttempts;

        private const int LockRetryMs = 500;
        private const int LockRetrySlowMs = 5000;
        private const int LockFastAttempts = 20;
        private const int LockSlowLogEvery = 60;   // при редких попытках — строка раз в пять минут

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
                if (TryTakePluginLock())
                {
                    try { _lockRetry?.Dispose(); } catch { }
                    _lockRetry = null;
                    return;
                }
                if (_lockAttempts == LockFastAttempts)
                {
                    try { _lockRetry?.Change(LockRetrySlowMs, LockRetrySlowMs); } catch { }
                }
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

            // Строки не должны литься потоком: первая неудача, конец частых попыток и дальше
            // раз в пять минут.
            if (attempt == 1)
                FileLog.Important("[LOCK] plugin.alive занять не удалось — файл держит другой процесс туннеля или его проверяет приложение. Повторяю.");
            else if (attempt == LockFastAttempts)
                FileLog.Important($"[LOCK] plugin.alive всё ещё не занят (попытка {attempt}) — дальше пробую раз в {LockRetrySlowMs / 1000} с.");
            else if (attempt > LockFastAttempts && (attempt - LockFastAttempts) % LockSlowLogEvery == 0)
                FileLog.Important($"[LOCK] plugin.alive всё ещё не занят (попытка {attempt}).");
            return false;
        }
    }
}
