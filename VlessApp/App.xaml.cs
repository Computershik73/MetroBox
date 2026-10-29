using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading.Tasks; // Добавлено для работы с Task
using Windows.ApplicationModel;
using Windows.Storage;
using Windows.ApplicationModel.Activation;
using Windows.Foundation;
using Windows.Foundation.Collections;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Controls.Primitives;
using Windows.UI.Xaml.Data;
using Windows.UI.Xaml.Input;
using Windows.UI.Xaml.Media;
using Windows.UI.Xaml.Navigation;
using Windows.UI.ViewManagement;

namespace VlessApp
{
    sealed partial class App : Application
    {
        public App()
        {
            this.InitializeComponent();
            this.Suspending += OnSuspending;

            // Здесь, а не в HookLifecycle: конструктор выполняется и в процессе туннеля, и по
            // applife.txt видно, когда система замораживает и будит его вместе с приложением.
            this.Resuming += (s, e) => Life("Resuming");

            // Падение приложения иначе видно только в системном журнале ошибок, и то
            // одним кодом 0x80131500 без текста. Записываем исключение к себе, чтобы
            // пользователь мог прислать его вместе с остальным журналом.
            //
            // Номер процесса в заголовке нужен потому, что этот конструктор выполняется
            // и в процессе туннеля (см. HookUnobservedTaskExceptions): без номера запись
            // нельзя приписать ни приложению, ни туннелю.
            this.UnhandledException += (s, e) =>
            {
                try
                {
                    AppLog.W("──── НЕОБРАБОТАННОЕ ИСКЛЮЧЕНИЕ (pid " + VlessVpnTask.TunnelContract.CurrentProcessId() + ") ────");
                    AppLog.W("  " + e.Message);
                    AppLog.W("  " + (e.Exception == null ? "<нет объекта исключения>" : e.Exception.ToString()));
                }
                catch { }
            };
        }

        // Фоновая задача VPN объявлена в манифесте с Executable="VlessApp.exe": система
        // запускает для неё отдельный процесс того же exe, и в нём тоже создаётся App —
        // то есть отрабатывает конструктор выше. Обработчик непрочитанных исключений,
        // подписанный там, ловил исключения туннеля (брошенные поиски DNS сервера) и
        // писал их в applog.txt вперемешку с записями самого приложения. В журнале это
        // выглядело так, будто DNS не работал у приложения. OnLaunched вызывается только
        // в процессе интерфейса, поэтому подписываемся здесь — и один раз: OnLaunched
        // повторяется при каждом нажатии на плитку уже запущенного приложения.
        private static bool _unobservedHooked;

        private static void HookUnobservedTaskExceptions()
        {
            if (_unobservedHooked) return;
            _unobservedHooked = true;

            TaskScheduler.UnobservedTaskException += (s, e) =>
            {
                try
                {
                    AppLog.W("──── ИСКЛЮЧЕНИЕ В ФОНОВОЙ ЗАДАЧЕ (pid " + VlessVpnTask.TunnelContract.CurrentProcessId() + ") ────");
                    AppLog.W("  " + e.Exception);
                }
                catch { }
                e.SetObserved();
            };
        }

        // Туннель живёт в отдельном процессе и о закрытии приложения ничего не знает:
        // на телефоне закрытие крестиком в переключателе задач не приносит приложению
        // никакого события — к этому моменту оно уже приостановлено, и система его
        // просто убивает. Поэтому приложение всю свою жизнь держит этот файл открытым
        // монопольно, а туннель время от времени проверяет, не освободился ли он.
        // Освобождается файл только со смертью процесса — это и есть сигнал.
        //
        // Замок берём, пока не возьмём. Раньше после десяти попыток (2 с) приложение
        // сдавалось, и цена была невелика: туннель просто не узнавал о его закрытии. Теперь
        // процесс туннеля, не видя замка полминуты, гасит туннель и выходит сам — без замка
        // живое приложение для него неотличимо от закрытого.
        // ===================== журнал жизни приложения =====================
        //
        // applife.txt: запуск, уход в фон, возврат, закрытие окна. Отдельно от applog.txt:
        // тот начинается заново на каждый запуск, а вопрос как раз в том, что происходит с
        // приложением между запусками. 14 октября, по словам пользователя, приложение
        // закрыли при поднятом туннеле, а замок app.alive оставался занят до конца сеанса:
        // процесс закрытого приложения система не сняла, и туннель не погас. По этому
        // журналу видно, какие события приложение при закрытии получает на самом деле.
        private const string LifeLogName = "applife.txt";
        private const long LifeLogMaxBytes = 64 * 1024;

        internal static void Life(string what)
        {
            try
            {
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, LifeLogName);
                try
                {
                    var info = new FileInfo(path);
                    if (info.Exists && info.Length > LifeLogMaxBytes) File.Delete(path);
                }
                catch { }
                File.AppendAllText(path, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "  pid="
                                         + VlessVpnTask.TunnelContract.CurrentProcessId() + "  " + what + "\r\n");
            }
            catch { }
        }

        // Окно закрыли — говорим об этом туннелю сразу, одной записью в настройки: на
        // большее времени может не быть, процесс вот-вот заморозят.
        private static void SayClosing(string source)
        {
            VlessVpnTask.TunnelContract.MarkAppClosing();
            Life(source + " → сообщил туннелю, что окно закрыли");
        }

        private static bool _lifeHooked;

        // Только из OnLaunched: конструктор выполняется и в процессе туннеля, а окна там нет.
        private void HookLifecycle()
        {
            if (_lifeHooked) return;
            _lifeHooked = true;

            this.EnteredBackground += (s, e) => Life("EnteredBackground");
            this.LeavingBackground += (s, e) => Life("LeavingBackground");
            try
            {
                Window.Current.VisibilityChanged += (s, e) => Life("Window.VisibilityChanged visible=" + e.Visible);
                Window.Current.Closed += (s, e) => SayClosing("Window.Closed");

                // Consolidated бывает и не по воле пользователя; гасить туннель по такому
                // событию нельзя, но в журнал оно попадает.
                ApplicationView.GetForCurrentView().Consolidated += (s, e) =>
                {
                    if (e.IsUserInitiated) SayClosing("View.Consolidated (пользователь)");
                    else Life("View.Consolidated (не пользователь) — туннелю не сообщаю");
                };
            }
            catch (Exception ex) { Life("подписка на события окна не удалась: " + ex.Message); }
        }

        internal const string AliveLockName = "app.alive";
        private static FileStream _aliveLock;
        private static bool _aliveLockTrying;   // только поток интерфейса

        private static async void HoldAliveLock()
        {
            if (_aliveLock != null || _aliveLockTrying) return;
            _aliveLockTrying = true;
            try
            {
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, AliveLockName);

                // Туннель может как раз в этот миг проверять файл, а при быстром перезапуске
                // его ещё держит прежний процесс приложения — тогда повторяем.
                for (int attempt = 1; _aliveLock == null; attempt++)
                {
                    try
                    {
                        _aliveLock = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                        if (attempt > 10) AppLog.W("[ЖИЗНЬ] app.alive занят с попытки " + attempt + ".");
                    }
                    catch
                    {
                        if (attempt == 10)
                            AppLog.W("[ЖИЗНЬ] app.alive занять не удаётся — повторяю раз в секунду. Без него туннель считает, что приложения нет, и через полминуты гаснет.");
                        await Task.Delay(attempt < 10 ? 200 : 1000);
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.W("[ЖИЗНЬ] app.alive: " + ex.Message);
            }
            finally
            {
                _aliveLockTrying = false;
            }
        }

        // Перед уходом в настройки VPN: там приложение заморозят, и повторы встанут вместе
        // с ним. Без замка сторож процесса туннеля через полминуты погасит туннель, который
        // пользователь только что поднял: приложения для него нет.
        internal static async Task<bool> WaitAliveLockAsync(int maxMs)
        {
            for (int waited = 0; _aliveLock == null && waited < maxMs; waited += 100)
                await Task.Delay(100);
            return _aliveLock != null;
        }

        protected override void OnLaunched(LaunchActivatedEventArgs e)
        {
            // Журнал начинается заново на каждый запуск: его отправляют целиком,
            // и разбирать склейку за все прошлые сессии невозможно.
            if (Window.Current.Content == null) AppLog.Reset();
            HookUnobservedTaskExceptions();

            // Номер процесса — чтобы сопоставить запуск с записями туннеля в vpnlog.txt.
            // Прежнее состояние говорит, как закончилась прошлая жизнь приложения:
            // ClosedByUser, Terminated (система выгрузила его в фоне), Running (повторное
            // нажатие на плитку). Решений по нему не принимаем — Terminated бывает и после
            // выгрузки, о которой пользователь не просил, — только записываем.
            AppLog.W("[ЖИЗНЬ] pid=" + VlessVpnTask.TunnelContract.CurrentProcessId() +
                     ", PreviousExecutionState=" + e.PreviousExecutionState);
            Life("OnLaunched prev=" + e.PreviousExecutionState + ", prelaunch=" + e.PrelaunchActivated
                 + ", окно " + (Window.Current.Content == null ? "новое" : "уже есть"));
            HookLifecycle();
            HoldAliveLock();

            Frame rootFrame = Window.Current.Content as Frame;

            if (rootFrame == null)
            {
                // Сплошной фон под всем окном: без него на Lumia с 1 ГБ ОЗУ при нехватке памяти
                // в кадре оставались дыры со старым содержимым (см. MainPage.ApplyLowMemoryVisuals).
                rootFrame = new Frame
                {
                    Background = new Windows.UI.Xaml.Media.SolidColorBrush(
                        Windows.UI.Color.FromArgb(0xFF, 0x09, 0x0D, 0x1C))
                };
                rootFrame.NavigationFailed += OnNavigationFailed;

                if (e.PreviousExecutionState == ApplicationExecutionState.Terminated)
                {
                    //TODO: Загрузить состояние из ранее приостановленного приложения
                }

                Window.Current.Content = rootFrame;
            }

            if (e.PrelaunchActivated == false)
            {
                if (rootFrame.Content == null)
                {
                    rootFrame.Navigate(typeof(MainPage), e.Arguments);
                }
                Window.Current.Activate();
            }
        }

        void OnNavigationFailed(object sender, NavigationFailedEventArgs e)
        {
            throw new Exception("Failed to load Page " + e.SourcePageType.FullName);
        }

        // Приостановка — не закрытие. Она наступает и тогда, когда приложение само
        // открывает настройки VPN, чтобы пользователь нажал там «Подключить», поэтому
        // туннель здесь трогать нельзя. О настоящем закрытии событие не приходит вовсе;
        // туннель узнаёт о нём сам, по освободившемуся app.alive.
        private void OnSuspending(object sender, SuspendingEventArgs e)
        {
            Life("Suspending");
            var deferral = e.SuspendingOperation.GetDeferral();
            // Позволяем VPN-клиенту продолжать работу в фоне при сворачивании приложения
            deferral.Complete();
        }
    }
}