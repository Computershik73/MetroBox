using System;
using System.Collections.Concurrent;
using System.IO;
using System.Text;
using System.Threading;
using Windows.Storage;

namespace VlessVpnTask
{
    internal static class FileLog
    {
        public static bool Verbose;
        public static bool HexDump;

        private static BlockingCollection<string> _queue;
        private static System.Threading.Tasks.Task _worker;
        private static string _path;
        private static string _prevPath;
        private static string _prev2Path;
        private static long _written;
        private static volatile bool _started;
        private static readonly object _initLock = new object();

        // Потолок одного файла лога. При превышении текущий уезжает в vpnlog.prev.txt,
        // и запись продолжается в чистый файл. На диске максимум три файла ≈ 12 МБ.
        private const long MaxBytes = 4L * 1024 * 1024;

        public static void Init()
        {
            lock (_initLock)
            {
                if (_started) return;

                try
                {
                    // System.IO по пути LocalFolder работает в UWP и быстрее WinRT-API.
                    _path = Path.Combine(ApplicationData.Current.LocalFolder.Path, "vpnlog.txt");
                    _prevPath = Path.Combine(ApplicationData.Current.LocalFolder.Path, "vpnlog.prev.txt");
                    _prev2Path = Path.Combine(ApplicationData.Current.LocalFolder.Path, "vpnlog.prev2.txt");
                    // Длинный лог новый процесс начинает с нуля: раньше файл открывался только
                    // на дозапись и рос бесконечно через все подключения. Прошлый лог не теряем —
                    // он уезжает в vpnlog.prev.txt, что важно при разборе падения: после сбоя
                    // обычно сразу переподключаются, и без этого предыдущий лог затёрся бы.
                    //
                    // Короткий лог не трогаем, а дописываем в него же. Процесс без
                    // подключения оставляет десяток строк, а поднимает его система сама и
                    // помногу: после каждого сеанса, а со сторожем приложения — ещё и после
                    // каждого его выхода. Два таких запуска подряд выталкивали за край лог
                    // сеанса, ради которого журналы и присылают. Границы процессов в общем
                    // файле видны по строкам [PROC].
                    if (CurrentLogIsShort()) WriteHeader(false);
                    else Rotate(false);
                }
                catch { _path = null; }

                // Читаем флаг подробного лога (как раньше).
                try
                {
                    var s = ApplicationData.Current.LocalSettings.Values;
                    if (s.TryGetValue("v_DebugLog", out object v) && v is bool b) Verbose = b;
                    if (s.TryGetValue("v_HexDump", out object h) && h is bool hb) HexDump = hb;
                }
                catch { }

                // Большая ёмкость + DropOldest-семантика вручную: писать в лог никогда
                // не должно блокировать VPN, даже если диск не успевает.
                _queue = new BlockingCollection<string>(new ConcurrentQueue<string>(), 20000);

                _worker = System.Threading.Tasks.Task.Factory.StartNew(
    WorkerLoop,
    System.Threading.CancellationToken.None,
    System.Threading.Tasks.TaskCreationOptions.LongRunning,
    System.Threading.Tasks.TaskScheduler.Default);

                _started = true;
            }
        }

        // Дождаться, пока очередь уйдёт на диск, но не дольше maxMs. Только перед тем, как
        // процесс завершит себя сам: иначе последние строки пропали бы вместе с ним.
        public static void Drain(int maxMs)
        {
            var q = _queue;
            if (q == null) return;
            try
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                while (q.Count > 0 && sw.ElapsedMilliseconds < maxMs)
                    System.Threading.Tasks.Task.Delay(20).Wait();
                // Последняя пачка могла уйти из очереди, но ещё не лечь в файл.
                System.Threading.Tasks.Task.Delay(100).Wait();
            }
            catch { }
        }

        // НЕ блокирует: только кладёт строку в очередь и возвращается.
        public static void W(string msg)
        {
            if (!_started) { try { Init(); } catch { } }
            Enqueue(msg);
        }

        // Важные строки логируем всегда (даже при выключенном Verbose).
        public static void Important(string msg)
        {
            if (!_started) { try { Init(); } catch { } }
            Enqueue(msg);
        }

        private static void Enqueue(string msg)
        {
            var q = _queue;
            if (q == null) return;

            string line = DateTime.Now.ToString("HH:mm:ss.fff") + "  " + msg;

            // TryAdd с нулевым таймаутом — если очередь переполнена, СБРАСЫВАЕМ строку,
            // но НИКОГДА не ждём. Лог — диагностика, он не должен тормозить трафик.
            if (!q.TryAdd(line))
            {
                // выкидываем самые старые, освобождаем место, пробуем ещё раз (без блокировки)
                try { string _; for (int i = 0; i < 64 && q.TryTake(out _); i++) { } } catch { }
                q.TryAdd(line);
            }
        }

        private static void WorkerLoop()
        {
            var sb = new StringBuilder(8192);
            try
            {
                foreach (string first in _queue.GetConsumingEnumerable())
                {
                    sb.Clear();
                    sb.Append(first).Append("\r\n");

                    // Сгребаем всё, что уже накопилось, и пишем одной пачкой —
                    // меньше системных вызовов, выше пропускная способность.
                    string more;
                    int batch = 0;
                    while (batch < 500 && _queue.TryTake(out more))
                    {
                        sb.Append(more).Append("\r\n");
                        batch++;
                    }

                    FlushToDisk(sb.ToString());
                }
            }
            catch { /* поток-демон, тихо выходим при завершении процесса */ }
        }

        // Лог короче этого новый процесс продолжает, а не начинает заново. Сеанс под
        // нагрузкой пишет мегабайты, процесс без подключения — около полутора килобайт.
        private const long ShortLogBytes = 256L * 1024;

        private static bool CurrentLogIsShort()
        {
            try
            {
                var info = new FileInfo(_path);
                return info.Exists && info.Length > 0 && info.Length < ShortLogBytes;
            }
            catch { return false; }
        }

        // Текущий лог → vpnlog.prev.txt, прошлый prev → vpnlog.prev2.txt, самый старый
        // удаляем. Вызывается при старте (если лог не короткий) и при превышении MaxBytes.
        // Всё в try/catch: диагностика не должна ломать VPN.
        //
        // Одного запасного файла не хватало: система поднимает процесс туннеля по
        // нескольку раз подряд (повторные наборы, отключение и сразу новое подключение),
        // и к моменту, когда пользователь присылает журналы, лог интересного процесса
        // успевал уехать за край. 7 октября так, судя по всему, пропали журналы как
        // минимум двух процессов.
        private static void Rotate(bool bySize)
        {
            if (_path == null) return;
            try { if (File.Exists(_prev2Path)) File.Delete(_prev2Path); } catch { }
            try { if (File.Exists(_prevPath)) File.Move(_prevPath, _prev2Path); } catch { }
            // prev не уехал (prev2 не удалился) — освобождаем место, как и раньше: свежий
            // лог важнее самого старого.
            try { if (File.Exists(_prevPath)) File.Delete(_prevPath); } catch { }
            try { if (File.Exists(_path)) File.Move(_path, _prevPath); } catch { }
            _written = 0;
            WriteHeader(bySize);
        }

        // Первая строка каждого файла и каждого процесса в нём: какой процесс пишет, какой
        // версией и когда. Без неё по присланным файлам нельзя было сказать, один это
        // процесс или разные, и какая сборка стояла у пользователя: в строках лога есть
        // только время суток.
        //
        // Пишем прямо в файл, мимо очереди: при ротации по размеру очередь уже полна строк,
        // и заголовок, поставленный в её хвост, оказался бы не первым.
        private static void WriteHeader(bool bySize)
        {
            try
            {
                string header = DateTime.Now.ToString("HH:mm:ss.fff") + "  [PROC] pid=" + TunnelContract.CurrentProcessId()
                                + ", MetroBox " + PackageVersion()
                                + ", " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                                + (bySize ? " — продолжение: прошлый файл перерос предел и уехал в vpnlog.prev.txt" : "")
                                + "\r\n";
                using (var fs = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, 1024))
                using (var w = new StreamWriter(fs, new UTF8Encoding(false)))
                {
                    w.Write(header);
                    w.Flush();
                    _written = fs.Length;
                }
            }
            catch { }
        }

        private static string PackageVersion()
        {
            try
            {
                var v = Windows.ApplicationModel.Package.Current.Id.Version;
                return v.Major + "." + v.Minor + "." + v.Build + "." + v.Revision;
            }
            catch { return "?"; }
        }

        private static void FlushToDisk(string text)
        {
            if (_path == null || text.Length == 0) return;
            try
            {
                // Открываем-дописываем-закрываем: устойчиво к внезапному завершению процесса
                // (важно для фикса 691 — лог не теряется при ExitProcess).
                using (var fs = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, 8192))
                using (var w = new StreamWriter(fs, new UTF8Encoding(false)))
                {
                    w.Write(text);
                    w.Flush();
                    _written = fs.Length; // точный размер, без пересчёта байт UTF-8
                }
            }
            catch { /* диск занят/недоступен — пропускаем, трафик важнее лога */ }

            // Длинная сессия под нагрузкой (YouTube) пишет мегабайты — не даём файлу
            // расти неограниченно даже без перезапуска.
            if (_written > MaxBytes) Rotate(true);
        }
    }
}