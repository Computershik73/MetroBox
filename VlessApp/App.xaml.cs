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

namespace VlessApp
{
    sealed partial class App : Application
    {
        public App()
        {
            this.InitializeComponent();
            this.Suspending += OnSuspending;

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
            HoldAliveLock();

            Frame rootFrame = Window.Current.Content as Frame;

            if (rootFrame == null)
            {
                rootFrame = new Frame();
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
            var deferral = e.SuspendingOperation.GetDeferral();
            // Позволяем VPN-клиенту продолжать работу в фоне при сворачивании приложения
            deferral.Complete();
        }
    }
}