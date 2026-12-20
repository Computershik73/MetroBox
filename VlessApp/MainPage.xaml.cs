using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading.Tasks;
using Windows.ApplicationModel.DataTransfer;
using Windows.ApplicationModel.ExtendedExecution;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Controls.Primitives;
using Windows.UI.Xaml.Input;
using Windows.UI.Xaml.Media;
using Windows.UI;
using Windows.Networking.Vpn;
using Windows.Networking;

namespace VlessApp
{
    public class ProfileGroup : ObservableCollection<VlessProfile>
    {
        public string Key { get; set; }

        private bool _isExpanded = true;
        public bool IsExpanded
        {
            get => _isExpanded;
            set
            {
                if (_isExpanded != value)
                {
                    _isExpanded = value;
                    OnPropertyChanged(new PropertyChangedEventArgs(nameof(IsExpanded)));
                    OnPropertyChanged(new PropertyChangedEventArgs(nameof(ArrowIcon)));
                    ToggleItems();
                }
            }
        }

        public string ArrowIcon => IsExpanded ? "\uE70D" : "\uE76C";

        // \u0427\u0442\u043E \u043F\u043E\u043A\u0430\u0437\u044B\u0432\u0430\u0442\u044C \u0432 \u0448\u0430\u043F\u043A\u0435. \u041A\u043B\u044E\u0447\u043E\u043C \u0433\u0440\u0443\u043F\u043F\u044B \u0441\u043B\u0443\u0436\u0438\u0442 \u0441\u0441\u044B\u043B\u043A\u0430 \u043F\u043E\u0434\u043F\u0438\u0441\u043A\u0438, \u0438 \u0434\u043E
        // \u044D\u0442\u043E\u0433\u043E \u043E\u043D\u0430 \u043F\u043E\u043F\u0430\u0434\u0430\u043B\u0430 \u0432 \u0437\u0430\u0433\u043E\u043B\u043E\u0432\u043E\u043A \u043A\u0430\u043A \u0435\u0441\u0442\u044C \u2014 \u0443 \u0441\u0441\u044B\u043B\u043E\u043A Amnezia \u0432 \u043D\u0451\u043C
        // \u043E\u0441\u0442\u0430\u0432\u0430\u043B\u043E\u0441\u044C \u00ABvpn:/\u00BB, \u0443 \u043E\u0431\u044B\u0447\u043D\u044B\u0445 \u043F\u043E\u0434\u043F\u0438\u0441\u043E\u043A \u2014 \u0432\u0435\u0441\u044C URL.
        public string Title
        {
            get
            {
                if (_allItems.Count > 0 && !string.IsNullOrWhiteSpace(_allItems[0].GroupTitle))
                    return _allItems[0].GroupTitle;
                return FriendlyName(Key);
            }
        }

        public static string FriendlyName(string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return "\u0411\u0435\u0437 \u0433\u0440\u0443\u043F\u043F\u044B";

            if (key.StartsWith("vpn://", StringComparison.OrdinalIgnoreCase))
                return "\u041F\u043E\u0434\u043F\u0438\u0441\u043A\u0430 Amnezia";

            if (key.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                key.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                key.StartsWith("ssconf://", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    string forUri = key.StartsWith("ssconf://", StringComparison.OrdinalIgnoreCase)
                        ? "https://" + key.Substring("ssconf://".Length)
                        : key;
                    string host = new Uri(forUri).Host;
                    if (!string.IsNullOrEmpty(host)) return host;
                }
                catch { }
            }
            return key;
        }

        public string LastUpdatedText
        {
            get
            {
                if (_allItems.Count == 0) return "Импортировано: не обновлялось";
                string when = _allItems[0].LastUpdated.ToString("dd.MM.yyyy HH:mm");
                if (MainPage.IsAutoRefreshableGroup(Key)) return when + " | Автообновление - 1 ч.";
                if (MainPage.IsRefreshableGroup(Key)) return when + " | Только вручную";
                return when;
            }
        }

        public bool IsAmnezia => !string.IsNullOrEmpty(Key) &&
                                Key.StartsWith("vpn://", StringComparison.OrdinalIgnoreCase);

        public Visibility CountryPickerVisibility => IsAmnezia ? Visibility.Visible : Visibility.Collapsed;

        // Счётчик устройств и срок подписки — приходят от шлюза вместе с конфигом.
        public string AmneziaInfo => _allItems.Count > 0 ? _allItems[0].AmneziaInfo : "";

        public Visibility AmneziaInfoVisibility => !string.IsNullOrEmpty(AmneziaInfo)
            ? Visibility.Visible : Visibility.Collapsed;

        public string Description => _allItems.Count > 0 ? _allItems[0].Description : "";
        public string InfoUrl => _allItems.Count > 0 ? _allItems[0].InfoUrl : "";
        public string TelegramUrl => _allItems.Count > 0 ? _allItems[0].TelegramUrl : "";

        public Visibility InfoButtonsVisibility => (!string.IsNullOrEmpty(InfoUrl) || !string.IsNullOrEmpty(TelegramUrl))
            ? Visibility.Visible : Visibility.Collapsed;

        public Visibility DescriptionVisibility => !string.IsNullOrEmpty(Description)
            ? Visibility.Visible : Visibility.Collapsed;

        private List<VlessProfile> _allItems = new List<VlessProfile>();

        public void SetAllItems(IEnumerable<VlessProfile> items)
        {
            _allItems = items.ToList();
            ToggleItems();
        }

        private void ToggleItems()
        {
            this.Clear();
            if (IsExpanded)
            {
                foreach (var item in _allItems)
                {
                    this.Add(item);
                }
            }
        }
    }

    public sealed partial class MainPage : Page
    {
        public static bool IsRedirectingToSettings = false;

        // Одна кисть на все акцентные элементы вместо шести одинаковых.
        private static readonly Brush AccentBrush = new SolidColorBrush(Color.FromArgb(255, 56, 189, 248));

        // Вид кнопки и колец в покое — те же цвета, что в разметке (MainPage.xaml). К ним
        // приложение возвращается после отключения.
        private static readonly Brush IdleBrush = new SolidColorBrush(Color.FromArgb(255, 0x25, 0x63, 0xEB));
        private static readonly Brush IdleTextBrush = new SolidColorBrush(Color.FromArgb(255, 0x9C, 0xA3, 0xAF));
        private static readonly Brush IdleIconBrush = new SolidColorBrush(Color.FromArgb(255, 255, 255, 255));

        private VpnManager _vpnManager = new VpnManager();
        private List<VlessProfile> _allProfiles = new List<VlessProfile>();
        private ObservableCollection<ProfileGroup> _groupedProfiles = new ObservableCollection<ProfileGroup>();
        private Dictionary<string, bool> _groupExpansionStates = new Dictionary<string, bool>();

        private DispatcherTimer _timer;
        private DispatcherTimer _statusTimer;
        private DispatcherTimer _autoUpdateTimer;
        private TimeSpan _activeTime;
        private bool _isConnected = false;
        private bool _isCheckingStatus = false;

        // Идёт поток кнопки питания (подключение, отключение) или сверка при запуске.
        // Пока он идёт, повторные нажатия не принимаются, а опрос состояния не трогает
        // интерфейс посреди потока.
        private bool _flowBusy = false;

        // Последнее, что видели опрос или сверка при запуске о процессе туннеля. Строка
        // состояния скрыта, поэтому, пока своего сеанса у приложения нет, о туннеле говорит
        // только кнопка: раньше идущее подключение (набранное из настроек или системой)
        // выглядело как «ПОДКЛЮЧИТЬ», и нажатие обрывало его на середине.
        private VpnManagementConnectionStatus _tunnelStatus = VpnManagementConnectionStatus.Disconnected;

        private VlessProfile _selectedProfile = null;
        private IVpnProfile _cachedProfile = null;

        // Строка выбрана, пока процесс туннеля был жив, и в настройки туннеля (v_*) ещё не
        // записана: это его живой конфиг, менять его посреди сеанса нельзя. Раньше такой
        // выбор применялся только кнопкой питания, а подключение из настроек или центра
        // уведомлений молча шло на прежний сервер, хотя в списке был выделен новый. Теперь
        // он записывается, как только замок процесса туннеля освободится. Флаг хранится и в
        // LocalSettings: процесс может уйти, когда приложения уже нет.
        private bool _pendingSelection;
        private const string PendingSelectionKey = "v_PendingSelection";

        public MainPage()
        {
            this.InitializeComponent();
            ApplyLowMemoryVisuals();

            IsRedirectingToSettings = false;
            GroupedProfilesCVS.Source = _groupedProfiles;

            // Кнопка питания оживает только после сверки с прошлым туннелем
            // (ReconcileTunnelAsync в MainPage_Loaded). До неё опрос состояния тоже молчит.
            _flowBusy = true;
            ConnectBtn.IsEnabled = false;

            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _timer.Tick += Timer_Tick;

            _statusTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _statusTimer.Tick += StatusTimer_Tick;
            _statusTimer.Start();

            _autoUpdateTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(5) };
            _autoUpdateTimer.Tick += AutoUpdateTimer_Tick;
            _autoUpdateTimer.Start();

            Application.Current.Resuming += Current_Resuming;
            Application.Current.LeavingBackground += (s, e) => EndDialSession("приложение снова на экране");

            Loaded += MainPage_Loaded;
            ProfilesList.Loaded += (s, e) => HookListScroll();
        }

        // ---- Сворачивающаяся сфера подключения ----
        // Шапка привязана к положению прокрутки, а не к таймеру: первые SphereRange пикселей
        // прокрутки вниз сжимают строку со сферой, дальше список едет как обычно. Пересчёт
        // идёт только на этом отрезке, поэтому раскладка списка на слабых Lumia не дёргается
        // всю прокрутку. Если список короткий, сжатие ограничено: иначе, освободив место,
        // он перестал бы прокручиваться, шапка развернулась бы обратно — и так по кругу.
        private const double SphereFull = 240, SphereMin = 86, SphereMinScale = 0.55;
        private const double SphereRange = SphereFull - SphereMin;
        private ScrollViewer _listScroller;
        private double _sphereT = -1;

        private void HookListScroll()
        {
            if (_listScroller != null) return;
            _listScroller = FindDescendant<ScrollViewer>(ProfilesList);
            if (_listScroller == null) return;
            _listScroller.ViewChanged += (s, e) => UpdateSphereCollapse();
            _listScroller.SizeChanged += (s, e) => UpdateSphereCollapse();
        }

        private void UpdateSphereCollapse()
        {
            var sv = _listScroller;
            if (sv == null) return;
            double shrunk = SphereFull - SphereZone.Height;               // насколько шапка уже сжата
            double spare = sv.ExtentHeight - (sv.ViewportHeight - shrunk); // запас прокрутки при полной шапке
            double tMax = Math.Max(0, Math.Min(1, spare / (2 * SphereRange)));
            double t = Math.Max(0, Math.Min(tMax, sv.VerticalOffset / SphereRange));
            if (Math.Abs(t - _sphereT) < 0.004) return;
            _sphereT = t;

            SphereZone.Height = SphereFull - SphereRange * t;
            double pad = 10 - 6 * t;
            SphereZone.Margin = new Thickness(0, pad, 0, pad);
            SphereScale.ScaleX = SphereScale.ScaleY = 1 - (1 - SphereMinScale) * t;
            RingsHost.Opacity = 1 - t;
            // Подпись гаснет в первой трети пути и только потом значок съезжает к центру
            // круга (место подписи остаётся занятым) — иначе они наезжали друг на друга.
            BtnLabels.Opacity = Math.Max(0, 1 - t * 3);
            double shift = Math.Max(0, Math.Min(1, (t - 0.2) / 0.5));
            PowerIconShift.Y = shift * (BtnLabels.ActualHeight + 8) / 2;
            PositionSphere();
        }

        // Центр сферы — по центру строки: Canvas сам детей не выравнивает.
        private void PositionSphere()
        {
            Canvas.SetLeft(SphereScaleHost, (SphereCanvas.ActualWidth - SphereScaleHost.Width) / 2);
            Canvas.SetTop(SphereScaleHost, (SphereZone.Height - SphereScaleHost.Height) / 2);
        }

        private void SphereCanvas_SizeChanged(object sender, SizeChangedEventArgs e) { PositionSphere(); }

        private static T FindDescendant<T>(DependencyObject root) where T : DependencyObject
        {
            int n = VisualTreeHelper.GetChildrenCount(root);
            for (int i = 0; i < n; i++)
            {
                var c = VisualTreeHelper.GetChild(root, i);
                if (c is T hit) return hit;
                var deeper = FindDescendant<T>(c);
                if (deeper != null) return deeper;
            }
            return null;
        }

        private async void AutoUpdateTimer_Tick(object sender, object e)
        {
            await CheckAndAutoUpdateSubscriptionsAsync();
        }

        private void Current_Resuming(object sender, object e)
        {
            System.Diagnostics.Debug.WriteLine("[RESUME] Приложение восстановлено.");
            _cachedProfile = null;
            _isCheckingStatus = false;
            IsRedirectingToSettings = false;

            // Пока приложение спало, туннель мог подняться или опуститься: ответы об адаптере,
            // полученные или начатые до сна, о нынешнем сеансе ничего не говорят. Здесь только
            // сдвигаем эпоху — Resuming может прийти не в потоке интерфейса, а учёт адаптера
            // живёт в нём; сбросит его первый же ответ новой эпохи.
            System.Threading.Interlocked.Increment(ref _adapterEpoch);
        }

        private async Task<IVpnProfile> GetProfileAsync()
        {
            if (_cachedProfile == null)
            {
                _cachedProfile = await _vpnManager.FindOwnProfileAsync();
            }
            return _cachedProfile;
        }

        private async void MainPage_Loaded(object sender, RoutedEventArgs e)
        {
            try
            {
                await LoadProfilesAsync();
                await ReconcileTunnelAsync();
            }
            catch (Exception ex)
            {
                // Кнопка при этом всё равно оживает (finally): лучше дать пользователю
                // нажать её, чем оставить приложение с навсегда погашенной кнопкой.
                AppLog.W("[ЗАПУСК] загрузка профилей или сверка с туннелем сорвалась: " + ex);
            }
            finally
            {
                RestoreConnectBtnText();
                ConnectBtn.IsEnabled = true;
                _flowBusy = false;
            }

            await CheckAndAutoUpdateSubscriptionsAsync();
        }

        // Есть ли в системе адрес туннеля. Оба вызова системные и умеют задуматься на
        // секунды, пока служба VPN занята разрывом, поэтому — вне потока интерфейса и со
        // сроком. Не ответили за 3 с — null: вызывающий оставляет прежнее состояние.
        private static async Task<bool?> TunAdapterUpAsync()
        {
            var ask = Task.Run(() =>
            {
                try { return IsVpnInterfaceActive() || IsVpnProfileConnectedByIana(); }
                catch { return false; }
            });
            if (await Task.WhenAny(ask, Task.Delay(3000)) != ask) return null;
            return ask.Result;
        }

        // Общий учёт адаптера туннеля: сколько его уже нет в системе. Им пользуются опрос,
        // ожидания в потоках кнопки, сверка при запуске и проверка при выборе строки — чтобы
        // у всех было одно правило, когда запись «up» ещё жива. Раньше экран требовал
        // адаптер, а ожидание перед набором — нет, и запись «up», оставшаяся от погашенного
        // без Disconnect туннеля, снова давала отсчёт и ошибку на каждое подключение.
        //
        // Время пропажи привязывается к записи, которую оценивают: отсрочка отсчитывается от
        // более позднего из двух моментов — когда пропал адаптер и когда приложение впервые
        // увидело эту запись. Без этого секундомер, запущенный ещё до сеанса, объявлял свежий
        // живой сеанс «устаревшим»: нажатие на строку переписывало его настройки, а успешный
        // повторный набор системой закрывал приложение.
        //
        // Всё время меряется монотонно и только здесь, в процессе приложения. Метку времени
        // записи (AtUtcTicks — часы плагина) с часами приложения не сравниваем: стоит сети
        // перевести часы назад, и «возраст» записи уходит в минус — устаревшая запись «up»
        // тогда не распознавалась бы столько, на сколько перевели часы.
        private readonly System.Diagnostics.Stopwatch _adapterMissing = new System.Diagnostics.Stopwatch();
        private bool? _lastAdapterUp;

        // Когда пришёл последний ответ, при какой записи сеанса задан вопрос и к какой «эпохе»
        // он относится. Эпоха растёт при каждом возврате приложения из фона: ответ, начатый до
        // сна, о нынешнем сеансе не говорит ничего, даже если его продолжение выполнится уже
        // после пробуждения. Свежесть меряется от прихода ответа, а не от вопроса: проверка
        // может идти до 3 с, и ответ, отсчитанный от вопроса, устаревал бы в ту же секунду,
        // как пришёл, — от смены туннеля за это время защищают ключ записи и эпоха.
        private long _answerTs;
        private string _answerRecordKey;
        private int _answerEpoch = -1;
        private static int _adapterEpoch;

        // С какого момента приложение видит нынешнюю запись сеанса.
        private string _recordKey;
        private readonly System.Diagnostics.Stopwatch _recordSeen = new System.Diagnostics.Stopwatch();

        // Ответу, которому больше этого, без нового вопроса не верим: он мог быть дан до того,
        // как туннель поднялся или опустился.
        private static readonly TimeSpan AdapterAnswerFreshness = TimeSpan.FromSeconds(1.5);

        // Ответ, шедший дольше этого, не принимаем: сама проверка сдаётся через 3 с, так что
        // дольше она идёт, только если приложение уснуло на полпути.
        private static readonly TimeSpan AdapterAnswerBudget = TimeSpan.FromSeconds(3.5);

        private static string RecordKey(VlessVpnTask.TunnelState s)
        {
            return s == null ? "" : s.Sid + "|" + s.Gen + "|" + s.Pid + "|" + s.Phase + "|" + s.AtUtcTicks;
        }

        // Сколько приложение уже видит эту запись сеанса (по монотонным часам).
        private TimeSpan RecordSeenFor(VlessVpnTask.TunnelState state)
        {
            string key = RecordKey(state);
            if (!string.Equals(key, _recordKey, StringComparison.Ordinal) || !_recordSeen.IsRunning)
            {
                _recordKey = key;
                _recordSeen.Restart();
            }
            return _recordSeen.Elapsed;
        }

        private static TimeSpan SinceTimestamp(long ts)
        {
            long ticks = System.Diagnostics.Stopwatch.GetTimestamp() - ts;
            return TimeSpan.FromSeconds((double)ticks / System.Diagnostics.Stopwatch.Frequency);
        }

        // Спросить систему и учесть ответ. null — проверка не ответила, ответ пересёк сон
        // приложения или застрял дольше бюджета.
        private async Task<TimeSpan?> ObserveAdapterAsync()
        {
            int epoch = System.Threading.Volatile.Read(ref _adapterEpoch);
            string key = RecordKey(VlessVpnTask.TunnelContract.ReadState());
            long asked = System.Diagnostics.Stopwatch.GetTimestamp();

            bool? up = await TunAdapterUpAsync();
            if (up == null) return null;
            if (System.Threading.Volatile.Read(ref _adapterEpoch) != epoch) return null;
            if (SinceTimestamp(asked) > AdapterAnswerBudget) return null;

            // Первый ответ после сна: пропажу считаем заново — прежний счёт шёл и во сне.
            if (_answerEpoch != epoch) _adapterMissing.Reset();
            _answerEpoch = epoch;
            _answerTs = System.Diagnostics.Stopwatch.GetTimestamp();
            _answerRecordKey = key;
            _lastAdapterUp = up;

            if (up.Value)
            {
                _adapterMissing.Reset();
                return TimeSpan.Zero;
            }
            if (!_adapterMissing.IsRunning) _adapterMissing.Start();
            return MissingFor();
        }

        // То же — сразу применительно к записи сеанса (для ожиданий в потоках кнопки).
        private async Task<TimeSpan?> ObserveAdapterForAsync(VlessVpnTask.TunnelState state)
        {
            TimeSpan? missing = await ObserveAdapterAsync();
            return missing == null ? (TimeSpan?)null : EffectiveMissing(missing.Value, state);
        }

        // Сколько адаптера нет применительно к записи «up»: не дольше, чем приложение видит
        // саму запись. Ноль — адаптер есть; пропажа никогда не бывает нулём (не меньше тика).
        private TimeSpan EffectiveMissing(TimeSpan missing, VlessVpnTask.TunnelState state)
        {
            if (missing == TimeSpan.Zero) return TimeSpan.Zero;
            if (TunnelClient.IsPhase(state, VlessVpnTask.TunnelContract.PhaseUp))
            {
                TimeSpan seen = RecordSeenFor(state);
                if (seen < missing) missing = seen;
            }
            return missing.Ticks < 1 ? TimeSpan.FromTicks(1) : missing;
        }

        // Сколько адаптера нет — не меньше одного тика: ноль означает «адаптер есть», и
        // только что запущенный секундомер не должен с ним совпасть.
        private TimeSpan MissingFor()
        {
            return TimeSpan.FromTicks(Math.Max(1, _adapterMissing.Elapsed.Ticks));
        }

        // Последний учтённый ответ применительно к записи — без нового вызова системы. null —
        // ответа нет, он старше AdapterAnswerFreshness, получен до сна приложения или задан
        // при другой записи сеанса: такой ответ ничего не говорит о нынешнем сеансе.
        private TimeSpan? CachedAdapterMissing(VlessVpnTask.TunnelState state)
        {
            if (_lastAdapterUp == null) return null;
            if (_answerEpoch != System.Threading.Volatile.Read(ref _adapterEpoch)) return null;
            if (SinceTimestamp(_answerTs) > AdapterAnswerFreshness) return null;
            if (!string.Equals(_answerRecordKey, RecordKey(state), StringComparison.Ordinal)) return null;
            return EffectiveMissing(_lastAdapterUp.Value ? TimeSpan.Zero : MissingFor(), state);
        }

        // Подтверждает ли адаптер запись «up» для экрана. Адаптер есть — да. Пропал недавно
        // (меньше AdapterGrace) — да, только если туннель уже показан подключённым: один
        // пропущенный ответ не должен сбрасывать подключённый вид (переход «подключён →
        // отключён» возвращает приложение в исходный вид). Свежую запись «up» без адаптера
        // подключённой не показываем.
        private bool UpCountsAsConnected(TimeSpan missing)
        {
            if (missing == TimeSpan.Zero) return true;
            if (missing < TunnelClient.AdapterGrace) return _isConnected;
            return false;
        }

        // Нет активного сеанса туннеля — настройки туннеля (v_*) можно писать. Процесс
        // туннеля при этом может быть жив: после конца сеанса он живёт, сколько решит
        // система. Запись «up», у которой адаптера нет дольше AdapterGrace, сеансом не
        // считается. Замок не читается — как раньше: пишем.
        private bool NoActiveTunnelSession()
        {
            var lockState = TunnelClient.ProbePlugin();
            if (lockState == VlessVpnTask.LockState.Unknown) return true;
            var state = VlessVpnTask.TunnelContract.ReadState();
            if (!TunnelClient.IsSessionActive(lockState, state, TunnelClient.LockOwnerPid())) return true;
            if (!TunnelClient.IsPhase(state, VlessVpnTask.TunnelContract.PhaseUp)) return false;
            TimeSpan? missing = CachedAdapterMissing(state);
            return missing != null && missing.Value >= TunnelClient.AdapterGrace;
        }

        // Сверка с тем, что осталось от прошлой жизни, — до того, как кнопка питания станет
        // доступна. Решает по сеансу, а не по процессу. 1.4.0.5 принимала процесс туннеля,
        // живущий после конца сеанса, за «доживающий», отключала профили и ждала его ухода
        // по 30 секунд на каждом запуске — а уходить он и не обязан: его временем жизни
        // распоряжается система.
        //
        //   замок свободен, сеанс connecting/up → процесс умер без Disconnect; помечаем down;
        //   сеанс up и адаптер туннеля есть      → подхватываем: обычный «подключён»;
        //   идёт подключение (свежий connecting) → «ПОДКЛЮЧЕНИЕ…», не мешаем;
        //   всё остальное                         → отключено, ничего не трогаем.
        //
        // Настройки VPN отсюда не открываются никогда — только по нажатию пользователя.
        // По PreviousExecutionState ничего не решаем: Terminated бывает и после выгрузки
        // приложения системой, о которой пользователь не просил.
        private async Task ReconcileTunnelAsync()
        {
            var lockState = TunnelClient.ProbePlugin();
            var state = VlessVpnTask.TunnelContract.ReadState();
            long owner = TunnelClient.LockOwnerPid();
            string seen = TunnelClient.Describe(lockState, state, owner);

            if (lockState == VlessVpnTask.LockState.Unknown)
            {
                AppLog.W("[ТУННЕЛЬ] при запуске: замок не читается — сверку пропускаю (" + seen + ")");
                return;
            }

            bool connecting = TunnelClient.IsPhase(state, VlessVpnTask.TunnelContract.PhaseConnecting);
            bool up = TunnelClient.IsPhase(state, VlessVpnTask.TunnelContract.PhaseUp);

            if (lockState == VlessVpnTask.LockState.Free)
            {
                _tunnelStatus = VpnManagementConnectionStatus.Disconnected;
                if (connecting || up) MarkDeadSessionDown(state, seen);
                else AppLog.W("[ТУННЕЛЬ] при запуске: процесса туннеля нет (" + seen + ")");
                ApplyPendingSelection("при запуске");
                return;
            }

            // Неизвестно, есть ли адаптер, — живой по записи сеанс показываем подключающимся:
            // «подключён» без подтверждения неправда, «отключён» — повод нажать и сорвать его.
            TimeSpan? missing = await ObserveAdapterForAsync(state);
            bool adapter = missing == TimeSpan.Zero;
            var status = missing == null
                ? (TunnelClient.IsSessionActive(lockState, state, owner)
                    ? VpnManagementConnectionStatus.Connecting : VpnManagementConnectionStatus.Disconnected)
                : TunnelClient.StatusOf(lockState, state, owner, UpCountsAsConnected(missing.Value));

            if (status == VpnManagementConnectionStatus.Connected)
            {
                // Интерфейс «подключён» ставим сразу, а не на следующем тике опроса: иначе
                // нажатие в эту секунду ушло бы в ветку подключения и сорвало живой туннель.
                AppLog.W("[ТУННЕЛЬ] при запуске: туннель работает — подхватываю (" + seen + ")");
                ApplyVpnStatus(VpnManagementConnectionStatus.Connected, TunnelDisplayName(state), state.Host);
                return;
            }

            if (status == VpnManagementConnectionStatus.Connecting)
            {
                // Подключение набрано из настроек или системой. Кнопку не гасим: застрявшее
                // подключение иначе нечем было бы отменить; нажатие спросит, прежде чем
                // отменять. finally в MainPage_Loaded по этому состоянию покажет «ПОДКЛЮЧЕНИЕ…».
                AppLog.W("[ТУННЕЛЬ] при запуске: идёт подключение — не мешаю (" + seen + ")");
                StatusText.Text = "Идёт подключение…";
                _tunnelStatus = VpnManagementConnectionStatus.Connecting;
                return;
            }

            _tunnelStatus = VpnManagementConnectionStatus.Disconnected;
            AppLog.W("[ТУННЕЛЬ] при запуске: активного сеанса нет" +
                     (up && !adapter ? " (запись up без адаптера туннеля — устарела)" : "") +
                     " (" + seen + ")");
            ApplyPendingSelection("при запуске");
        }

        // Процесса туннеля нет, а сеанс записан как живой: процесс умер, не дойдя до
        // Disconnect (его выгрузила или убила система). Такая запись сбивала бы с толку и
        // опрос, и журнал. Перед записью перечитываем: если тем временем запустился новый
        // процесс и записал свой сеанс, его не трогаем.
        private static void MarkDeadSessionDown(VlessVpnTask.TunnelState state, string seen)
        {
            var again = VlessVpnTask.TunnelContract.ReadState();
            if (again == null || again.Sid != state.Sid || again.AtUtcTicks != state.AtUtcTicks ||
                TunnelClient.ProbePlugin() != VlessVpnTask.LockState.Free)
            {
                AppLog.W("[ТУННЕЛЬ] при запуске: сеанс сменился, пока я сверял, — не трогаю");
                return;
            }

            VlessVpnTask.TunnelContract.WriteState(new VlessVpnTask.TunnelState
            {
                Sid = state.Sid,
                Gen = state.Gen,
                Pid = state.Pid,
                Phase = VlessVpnTask.TunnelContract.PhaseDown,
                Why = "процесс туннеля завершился без отключения",
                Host = state.Host,
                Name = state.Name,
                Origin = state.Origin,
                AtUtcTicks = DateTime.UtcNow.Ticks,
            });

            // Тот же устаревший след для запасного опроса: умерший процесс не успел его снять.
            try { Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_TunnelUp"] = false; } catch { }

            AppLog.W("[ТУННЕЛЬ] при запуске: процесс туннеля завершился без отключения — сеанс помечен down (" + seen + ")");
        }

        private void Timer_Tick(object sender, object e)
        {
            _activeTime = _activeTime.Add(TimeSpan.FromSeconds(1));
            TimeText.Text = _activeTime.ToString(@"hh\:mm\:ss");
        }

        private async void StatusTimer_Tick(object sender, object e)
        {
            // Во время потока кнопки интерфейс принадлежит ему. Опрос, увидевший посреди
            // подключения «Отключён», сбросил бы интерфейс, не дав потоку закончиться.
            if (_dialSession != null && _dialSessionAge != null && _dialSessionAge.Elapsed > DialSessionMax)
                EndDialSession($"{(int)DialSessionMax.TotalSeconds} с без подключения");

            if (_isCheckingStatus || _flowBusy) return;
            _isCheckingStatus = true;
            try
            {
                await CheckVpnStatusAsync();
            }
            finally
            {
                _isCheckingStatus = false;
            }
        }

        private static bool IsVpnProfileConnectedByIana()
        {
            try
            {
                var connections = Windows.Networking.Connectivity.NetworkInformation.GetConnectionProfiles();
                foreach (var conn in connections)
                {
                    if (conn.NetworkAdapter != null)
                    {
                        uint type = conn.NetworkAdapter.IanaInterfaceType;
                        if (type == 131 || type == 150)
                        {
                            var level = conn.GetNetworkConnectivityLevel();
                            if (level == Windows.Networking.Connectivity.NetworkConnectivityLevel.InternetAccess ||
                                level == Windows.Networking.Connectivity.NetworkConnectivityLevel.ConstrainedInternetAccess)
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        private static bool IsVpnInterfaceActive()
        {
            try
            {
                // У VLESS адрес туннеля всегда 11.16.1.1, а у AmneziaWG он свой из конфига
                // (например 10.8.1.47), поэтому нужный адрес плагин кладёт в v_TunIp.
                string tunIp = Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_TunIp"] as string;
                if (string.IsNullOrEmpty(tunIp)) tunIp = "11.16.1.1";

                var hostNames = Windows.Networking.Connectivity.NetworkInformation.GetHostNames();
                foreach (var hn in hostNames)
                {
                    if (hn.Type == HostNameType.Ipv4)
                    {
                        if (hn.RawName == tunIp || hn.RawName == "11.16.1.1")
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        // Состояние туннеля глазами системы. Порядок доверия важен: сначала спрашиваем
        // сам профиль, и только если он не отвечает — смотрим на след, оставленный
        // плагином. Раньше исключение при опросе считалось подтверждением подключения,
        // и приложение застревало в состоянии «подключён» после отключения VPN из
        // настроек системы: адрес туннеля у машины ещё оставался, профиль уже не
        // отвечал, а приложение делало из этого вывод «работает».
        private static VpnManagementConnectionStatus ReadVpnState(VpnPlugInProfile plug)
        {
            bool traceOfTunnel;
            try { traceOfTunnel = IsVpnInterfaceActive() || IsVpnProfileConnectedByIana(); }
            catch { traceOfTunnel = false; }

            if (!traceOfTunnel) return VpnManagementConnectionStatus.Disconnected;

            try { return plug.ConnectionStatus; }
            catch { }

            bool pluginSaysUp = false;
            try
            {
                pluginSaysUp = (Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_TunnelUp"] as bool?) ?? false;
            }
            catch { }

            return pluginSaysUp
                ? VpnManagementConnectionStatus.Connected
                : VpnManagementConnectionStatus.Disconnected;
        }

        // Последняя записанная в журнал строка состояния туннеля. Раньше смена состояния в
        // журнал не попадала вовсе, и по нему нельзя было понять, что видело приложение;
        // теперь каждое изменение пишется один раз, а не на каждом тике.
        private string _lastLoggedTunnelState;

        private void LogTunnelState(string line)
        {
            if (line == _lastLoggedTunnelState) return;
            _lastLoggedTunnelState = line;
            AppLog.W("[ТУННЕЛЬ] состояние: " + line);
        }

        // Состояние туннеля для интерфейса. Главный источник — замок процесса туннеля и
        // сеанс, который плагин публикует сам (TunnelContract). Прежний опрос смотрел на
        // след адаптера и на ПЕРВЫЙ из наших профилей — у пользователя это bb, а
        // подключается он через ffjfj, — и видел «Отключён» в любой миг, когда адаптера
        // не было, в том числе посреди повторного набора системой. Прежний способ остался
        // запасным: на случай, когда замок прочитать нельзя.
        private async Task CheckVpnStatusAsync()
        {
            try
            {
                var lockState = TunnelClient.ProbePlugin();
                if (lockState == VlessVpnTask.LockState.Unknown)
                {
                    await CheckVpnStatusByProfileAsync();
                    return;
                }

                // Адаптер туннеля — подтверждение «up»: процесс, которому система погасила
                // туннель без Disconnect, так и держит запись «up». Не ответило — оставляем
                // прежнее состояние до следующего тика.
                TimeSpan? rawMissing = await ObserveAdapterAsync();
                if (rawMissing == null) return;

                // Запись читаем ПОСЛЕ ответа и меряем пропажу относительно неё: ответ мог быть
                // дан до того, как повторный набор системой поднял туннель и записал «up».
                var state = VlessVpnTask.TunnelContract.ReadState();
                long owner = TunnelClient.LockOwnerPid();
                TimeSpan? missing = EffectiveMissing(rawMissing.Value, state);
                var status = TunnelClient.StatusOf(lockState, state, owner, UpCountsAsConnected(missing.Value));
                LogTunnelState(status + " — " + TunnelClient.Describe(lockState, state, owner) +
                               (missing.Value == TimeSpan.Zero ? ", адаптер есть"
                                : missing.Value < TunnelClient.AdapterGrace ? ", адаптер только что пропал"
                                : ", адаптера нет"));

                // Сеанса нет — отложенный выбор можно писать. До ApplyVpnStatus: выбранный во
                // время сеанса сервер должен стать настройками туннеля раньше, чем приложение
                // вернётся в исходный вид и пользователь нажмёт «Подключить».
                if (status == VpnManagementConnectionStatus.Disconnected) ApplyPendingSelection("туннель отключён");

                ApplyVpnStatus(status, TunnelDisplayName(state), state != null ? state.Host : null);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[STATUS CHECK FAIL] {ex.Message}");
            }
        }

        // Имя подключения — из сеанса туннеля: выбранная строка списка может быть уже не
        // той, на которой стоит туннель (выбор во время сеанса применяется только при
        // следующем подключении).
        private string TunnelDisplayName(VlessVpnTask.TunnelState state)
        {
            if (state != null && !string.IsNullOrEmpty(state.Name)) return state.Name;
            return _selectedProfile != null ? _selectedProfile.Name : "VPN";
        }

        // Прежний опрос: состояние нашего профиля плюс след адаптера. Только когда замок
        // процесса туннеля не читается.
        private async Task CheckVpnStatusByProfileAsync()
        {
            var mine = await GetProfileAsync();
            if (mine != null && mine is VpnPlugInProfile plug)
            {
                // Всё это — синхронные вызовы системы, и каждый из них умеет задуматься
                // на секунды, пока служба VPN занята разрывом. На потоке интерфейса это
                // выглядело как намертво зависшее приложение, поэтому спрашиваем в фоне
                // и со сроком: не ответили — оставляем прежнее состояние до следующего
                // тика, окно при этом живое.
                var ask = Task.Run(() => ReadVpnState(plug));
                if (await Task.WhenAny(ask, Task.Delay(3000)) != ask) return;

                VpnManagementConnectionStatus status = ask.Result;
                LogTunnelState(status + " — по профилю '" + mine.ProfileName + "' (замок не читается)");

                string connName = _selectedProfile != null ? _selectedProfile.Name : mine.ProfileName;
                ApplyVpnStatus(status, connName, null);
            }
            else
            {
                LogTunnelState("своего профиля нет (замок не читается)");
                VlessVpnTask.LiveTile.ShowDisconnected();
                RefreshTransportWarning(false);

                // Если профиль не найден в ОС и мы были подключены — сбрасываем кэш и
                // возвращаем исходный вид. В штатном отключенном состоянии не сбрасываем кэш
                // каждую секунду, чтобы не вызывать повторный поиск.
                if (_isConnected) ShowDisconnected("своего профиля VPN в системе больше нет");
            }
        }

        private void ApplyVpnStatus(VpnManagementConnectionStatus status, string connName, string host)
        {
            _tunnelStatus = status;
            RefreshTransportWarning(status == VpnManagementConnectionStatus.Connected);

            if (status == VpnManagementConnectionStatus.Connected)
            {
                EndDialSession("туннель поднят");
                if (!_isConnected)
                {
                    _isConnected = true;
                    _activeTime = TimeSpan.Zero;
                    _timer.Start();

                    GlowRing1.BorderBrush = AccentBrush;
                    GlowRing2.BorderBrush = AccentBrush;
                    GlowRing1.Opacity = 0.15;
                    GlowRing2.Opacity = 0.35;
                    PowerIcon.Foreground = AccentBrush;

                    TimeText.Visibility = Visibility.Visible;
                    TimeText.Foreground = AccentBrush;

                    ConnectBtnText.Text = "ПОДКЛЮЧЕН";
                    ConnectBtnText.Foreground = AccentBrush;
                    ConnectBtn.BorderBrush = AccentBrush;
                    ConnectBtn.Background = this.Resources["ButtonGlowConnected"] as Brush;

                    StatusText.Text = $"Подключен (глобально): {connName}";
                    CheckConnectionText.Text = "Проверить текущее подключение";

                    UpdateLiveTileConnected(connName, host);
                }
            }
            else if (status == VpnManagementConnectionStatus.Connecting)
            {
                StatusText.Text = "Подключение в системе...";
                RestoreIdleConnectBtnText();
            }
            else if (status == VpnManagementConnectionStatus.Disconnecting)
            {
                StatusText.Text = "Отключение в системе...";
                RestoreIdleConnectBtnText();
            }
            else // Disconnected
            {
                // Плитку снимаем и здесь, а не только в Disconnect() плагина:
                // если процесс туннеля умер аварийно, его Disconnect не отработал
                // и плитка осталась бы висеть «подключено».
                VlessVpnTask.LiveTile.ShowDisconnected();

                // Туннель работал и кончился — неважно, кнопкой, из настроек системы или сам.
                // Приложение остаётся открытым и возвращается в исходный вид.
                if (_isConnected)
                {
                    ShowDisconnected("туннель отключён");
                }
                else
                {
                    // Подключение не удалось или прежний процесс наконец ушёл: снимаем
                    // «ПОДКЛЮЧЕНИЕ…» / «ОТКЛЮЧЕНИЕ…», иначе они остались бы навсегда.
                    RestoreIdleConnectBtnText();
                }
            }
        }

        // Надпись по состоянию туннеля, пока своего сеанса у приложения нет. Во время потока
        // кнопки надпись принадлежит ему (ход ожидания), а при подключённом приложении —
        // «ПОДКЛЮЧЕН» и проверке связи, поэтому их не трогаем.
        private void RestoreIdleConnectBtnText()
        {
            if (_flowBusy || _isConnected) return;
            RestoreConnectBtnText();
        }

        // Туннель может стоять поднятым, а сервер при этом отвергать каждое соединение:
        // в логе это выглядит как поток «HTTP/1.1 429» на апгрейд WS, а в интерфейсе — как
        // рабочий VPN, через который ничего не грузится. Плагин живёт в отдельном процессе
        // фоновой задачи, поэтому причину он кладёт в LocalSettings пакета, а мы её здесь
        // забираем. Ключ снимается при успешном хендшейке и в начале Connect(), так что
        // видимая надпись всегда относится к текущей сессии.
        private void RefreshTransportWarning(bool connected)
        {
            try
            {
                if (!connected)
                {
                    if (TransportWarnText.Visibility != Visibility.Collapsed)
                        TransportWarnText.Visibility = Visibility.Collapsed;
                    return;
                }

                string why = VlessVpnTask.NetDiag.ReadLastError();

                if (string.IsNullOrEmpty(why))
                {
                    if (TransportWarnText.Visibility != Visibility.Collapsed)
                        TransportWarnText.Visibility = Visibility.Collapsed;
                    return;
                }

                string text = "Внимание: " + why;
                if (TransportWarnText.Text != text) TransportWarnText.Text = text;
                if (TransportWarnText.Visibility != Visibility.Visible)
                    TransportWarnText.Visibility = Visibility.Visible;
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[TRANSPORT WARN] {ex.Message}");
            }
        }

        // Дублирует то, что делает плагин: если он по какой-то причине не смог обновить
        // плитку, приложение поправит её, как только само увидит поднятый туннель.
        //
        // host — сервер из сеанса туннеля. Выбранная строка списка может быть уже другой
        // (выбор во время сеанса применяется только при следующем подключении), и тогда
        // её протокол и адрес на плитке были бы чужими — показываем только адрес сеанса.
        private void UpdateLiveTileConnected(string connName, string host)
        {
            try
            {
                var p = _selectedProfile;
                string details = "";
                if (p != null && (string.IsNullOrEmpty(host) ||
                                  string.Equals(p.Address, host, StringComparison.OrdinalIgnoreCase)))
                {
                    string proto = p.IsShadowsocks ? "shadowsocks"
                                 : p.IsAmneziaWg ? "amneziawg"
                                 : p.IsTrojan ? "trojan"
                                 : p.IsVmess ? "vmess"
                                 : p.IsHysteria2 ? "hysteria2"
                                 : "vless";
                    details = string.IsNullOrEmpty(p.Address) ? proto : $"{proto} · {p.Address}";
                }
                else if (!string.IsNullOrEmpty(host))
                {
                    details = host;
                }
                VlessVpnTask.LiveTile.ShowConnected(connName, details);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[TILE] {ex.Message}");
            }
        }

        // Туннель отключён — приложение возвращается в исходный вид и остаётся открытым:
        // можно сразу выбрать другой сервер и подключиться. До 1.5.0.1 здесь оно закрывалось
        // (Application.Exit), и после каждого отключения его запускали заново. Перезапуск
        // был нужен, пока процесс прошлого сеанса держал свои задачи и новое подключение
        // упиралось в него (ошибка 691). С 1.4.0.9 процесс туннеля после сеанса ничего не
        // держит, и подключение вскоре после отключения проходит (телефон, 14 октября).
        private void ShowDisconnected(string why)
        {
            AppLog.W("[ТУННЕЛЬ] " + why + " — приложение остаётся открытым, можно выбрать другой сервер");

            _isConnected = false;
            _timer.Stop();
            _activeTime = TimeSpan.Zero;
            _cachedProfile = null;

            GlowRing1.BorderBrush = IdleBrush;
            GlowRing1.Opacity = 0.1;
            GlowRing2.BorderBrush = IdleBrush;
            GlowRing2.Opacity = 0.25;
            PowerIcon.Foreground = IdleIconBrush;

            TimeText.Visibility = Visibility.Collapsed;
            TimeText.Text = "00:00:00";
            TimeText.Foreground = IdleBrush;

            ConnectBtnText.Foreground = IdleTextBrush;
            ConnectBtn.BorderBrush = IdleBrush;
            ConnectBtn.Background = this.Resources["ButtonGlowDisconnected"] as Brush;

            StatusText.Text = _selectedProfile != null ? $"Выбран: {_selectedProfile.Name}" : "Отключено";
            CheckConnectionText.Text = "Проверить текущее подключение";
            RefreshTransportWarning(false);
            VlessVpnTask.LiveTile.ShowDisconnected();
            RestoreConnectBtnText();
        }

        // Кнопка питания. 7 октября три нажатия за пять секунд дали три параллельных потока
        // подключения: каждый отключал профили, писал настройки и открывал настройки VPN, а
        // гасла кнопка только в ветке отключения. Теперь, пока идёт поток (подключение,
        // отключение или сверка при запуске), нажатия не принимаются, и кнопка погашена в
        // обеих ветках до самого конца.
        private async void ConnectBtn_Click(object sender, RoutedEventArgs e)
        {
            if (_flowBusy) return;
            _flowBusy = true;
            ConnectBtn.IsEnabled = false;
            try
            {
                await ConnectOrDisconnectAsync();
            }
            catch (Exception ex)
            {
                // Раньше такое исключение роняло приложение целиком (async void), и
                // причина оставалась только в системном журнале. Строка состояния скрыта,
                // поэтому сбой показываем диалогом: иначе кнопка просто возвращала прежнюю
                // надпись, и было непонятно, сработало ли нажатие.
                AppLog.W("  СБОЙ: " + ex);
                StatusText.Text = "Ошибка: " + ex.Message;
                var failDialog = new ContentDialog
                {
                    Title = "Не получилось",
                    Content = "Действие прервалось с ошибкой:\n\n" + ex.Message +
                              "\n\nПодробности записаны в журнал приложения."
                };
                SetDialogCloseButton(failDialog, "ОК");
                await ShowFlowDialogAsync(failDialog, "сбой потока кнопки");
            }
            finally
            {
                // Пока шёл поток, опрос молчал, а картина могла смениться: прежний процесс
                // ушёл, подключение в настройках началось или кончилось.
                RefreshTunnelStatus();
                RestoreConnectBtnText();
                ConnectBtn.IsEnabled = true;
                _flowBusy = false;
            }
        }

        // CloseButtonText и DefaultButton появились у ContentDialog только в 15063, а
        // минимальная версия пакета — 14393: там их установка бросает исключение. Раньше это
        // роняло приложение, а внутри потока кнопки нажатие просто молча ничего не делало
        // (исключение ловилось, сообщение уходило в скрытую строку состояния). В диалогах
        // потоков кнопки они ставятся только через эти два помощника.
        private static readonly bool DialogHasCloseButton =
            Windows.Foundation.Metadata.ApiInformation.IsPropertyPresent("Windows.UI.Xaml.Controls.ContentDialog", "CloseButtonText");
        private static readonly bool DialogHasDefaultButton =
            Windows.Foundation.Metadata.ApiInformation.IsPropertyPresent("Windows.UI.Xaml.Controls.ContentDialog", "DefaultButton");

        // Кнопка «закрыть». Где CloseButtonText нет, её роль играет Secondary: ответ тогда
        // Secondary, а не None, но все проверки ответа здесь смотрят только на Primary. Если
        // Secondary уже занята, отдельной кнопки не будет — диалог закроет кнопка «Назад».
        private static void SetDialogCloseButton(ContentDialog dialog, string text)
        {
            if (DialogHasCloseButton)
            {
                dialog.CloseButtonText = text;
                return;
            }
            if (string.IsNullOrEmpty(dialog.SecondaryButtonText)) dialog.SecondaryButtonText = text;
        }

        // Кнопка по умолчанию — только подсветка и Enter; где её нет, обходимся без неё.
        private static void SetDialogDefaultButton(ContentDialog dialog, ContentDialogButton button)
        {
            if (DialogHasDefaultButton) dialog.DefaultButton = button;
        }

        // Диалог внутри потока кнопки. Второй диалог поверх уже открытого система не
        // показывает, а бросает исключение — поток от этого падать не должен. Не показан —
        // ответа нет (None), и это видно в журнале.
        private static async Task<ContentDialogResult> ShowFlowDialogAsync(ContentDialog dialog, string what)
        {
            try
            {
                return await dialog.ShowAsync();
            }
            catch (Exception ex)
            {
                AppLog.W($"  диалог «{what}» не показан: {ex.Message}");
                return ContentDialogResult.None;
            }
        }

        // Свежий взгляд на процесс туннеля для надписи на кнопке. Замок не читается —
        // оставляем прежнее: по нему ничего не решаем.
        private void RefreshTunnelStatus()
        {
            // По учтённому ответу об адаптере, без нового вызова системы: этот метод идёт в
            // потоке интерфейса сразу после потока кнопки, когда служба VPN как раз занята
            // разрывом и её вызовы умеют задуматься на секунды. Ответа ещё не было —
            // оставляем прежнее, опрос поправит.
            var lockState = TunnelClient.ProbePlugin();
            if (lockState == VlessVpnTask.LockState.Unknown) return;
            var state = VlessVpnTask.TunnelContract.ReadState();
            TimeSpan? missing = CachedAdapterMissing(state);
            if (missing == null) return;
            _tunnelStatus = TunnelClient.StatusOf(lockState, state,
                                                  TunnelClient.LockOwnerPid(), UpCountsAsConnected(missing.Value));
        }

        // Ход долгого ожидания. Строка состояния в разметке скрыта (StatusText Collapsed —
        // внешний вид как у Happ), поэтому коротко дублируем его на самой кнопке: погашенная
        // кнопка без единого слова — ровно то, из-за чего её жали по три раза.
        private void ShowProgress(string status, string onButton)
        {
            StatusText.Text = status;
            ConnectBtnText.Text = onButton;
        }

        // Надпись на кнопке вне потока. Подключено — «ПОДКЛЮЧЕН» (нажатие отключит), в том
        // числе пока система сама переподключает живой туннель. Иначе — что сейчас делает
        // процесс туннеля: подключается (набрано из настроек или системой) или доживает
        // после конца сеанса. «ПОДКЛЮЧИТЬ» — только когда процесса туннеля нет.
        private void RestoreConnectBtnText()
        {
            if (_isConnected)
                ConnectBtnText.Text = "ПОДКЛЮЧЕН";
            else if (_tunnelStatus == VpnManagementConnectionStatus.Connecting)
                ConnectBtnText.Text = "ПОДКЛЮЧЕНИЕ…";
            else if (_tunnelStatus == VpnManagementConnectionStatus.Disconnecting)
                ConnectBtnText.Text = "ОТКЛЮЧЕНИЕ…";
            else
                ConnectBtnText.Text = "ПОДКЛЮЧИТЬ";
        }

        private async Task ConnectOrDisconnectAsync()
        {
            if (_isConnected)
            {
                // Кнопку приходилось жать помногу раз: приложение просило систему
                // отключиться и, не дожидаясь ответа, закрывалось. Если система просьбу не
                // выполнила, при следующем запуске всё выглядело по-прежнему подключённым,
                // и нажатие как будто не срабатывало. Теперь ждём, пока туннель отпустит,
                // и говорим вслух, если он не отпустил.
                //
                // «Отпустил» — значит сеанс туннеля кончился и система говорит, что профиль
                // больше не подключён. Смерти процесса туннеля не ждём: после конца сеанса он
                // живёт, сколько решит система, и 1.4.0.5, дожидаясь её, каждый раз держала
                // кнопку погашенной по 15 секунд и заканчивала ошибкой.
                ShowProgress("Отключение...", "ОТКЛЮЧЕНИЕ…");
                AppLog.Section("ОТКЛЮЧЕНИЕ");

                // Просим и службу VPN, и сам плагин. 14 октября на втором HP после двух часов
                // простоя служба на просьбу отключить профиль не ответила за 8 с, её
                // Disconnect до плагина не дошёл, и кнопка кончилась диалогом «туннель не
                // отключился». Плагин, получив просьбу, ждёт Disconnect службы 3 с и иначе
                // останавливает канал сам. Ответа службы не ждём перед ожиданием конца сеанса:
                // если она зависла, сеанс к этому времени уже кончится усилиями плагина.
                VlessVpnTask.TunnelContract.RequestDisconnect();
                var askSystem = _vpnManager.DisconnectOwnProfilesAsync();

                bool released = await TunnelClient.WaitSessionInactiveAsync(DisconnectWait, s =>
                                    ShowProgress($"Отключение... {s} с", $"ОТКЛЮЧЕНИЕ… {s} С"),
                                    ObserveAdapterForAsync)
                                && await WaitReleasedByProfileStateAsync();

                // Ответ службы дожидаемся для журнала: каждый вызов у неё и так ограничен 8 с.
                try { await askSystem; } catch { }

                if (released)
                {
                    // Самый частый путь к отложенному выбору: выбрал сервер во время сеанса,
                    // отключился кнопкой. Опрос во время потока молчит, поэтому и выбор, и
                    // исходный вид — здесь, сразу.
                    ApplyPendingSelection("после отключения");
                    ShowDisconnected("туннель отпущен после «Отключить»");
                    return;
                }

                AppLog.W("  туннель не отпущен — приложение остаётся открытым");
                StatusText.Text = "Система не отпускает туннель. Отключите VPN в настройках системы.";
                await ShowNotReleasedDialogAsync();
            }
            else
            {
                // Профиль берём один раз, в начале. Поток длится до 38 с (отключение
                // прежнего туннеля и ожидание его ухода), а список всё это время живёт:
                // строку могут сменить, удалить, заменить обновлением подписки. Раньше
                // после ожидания писался тот профиль, что выбран в эту секунду, — без
                // проверок, а если выбор успел обнулиться, поток падал на null.
                var profile = _selectedProfile;
                if (profile == null)
                {
                    StatusText.Text = "Выберите профиль!";
                    return;
                }

                AppLog.Section("ПОДКЛЮЧЕНИЕ: " + (profile.Name ?? "?"));
                AppLog.W("  " + VlessProfile.Describe(profile));

                // Процесс туннеля может быть уже занят сеансом, а надпись на кнопке — ещё не
                // успеть это показать (первая секунда после возврата из настроек). Флаг
                // отмены, который пишет DisconnectOwnProfilesAsync ниже, молча оборвал бы
                // идущее подключение, и пользователю пришлось бы набирать его снова.
                if (!await ConfirmConnectOverLiveTunnelAsync(profile)) return;

                string badSecurity = VlessProfile.WhySecurityWontWork(profile);
                if (badSecurity != null) AppLog.W("  ВНИМАНИЕ: " + badSecurity);

                // XTLS-Vision (flow=xtls-rprx-vision) и WebSocket теперь реализованы
                // (Vision.cs + WsTransport.cs), поэтому прежние блокирующие диалоги убраны.

                // Транспорт, для которого у нас нет кода, раньше молча уезжал в ветку
                // raw TCP и не поднимался: пользователь видел «сервер не отвечает»
                // вместо «этого транспорта тут нет».
                string badTransport = VlessProfile.WhyUnsupportedTransport(profile);
                if (badTransport != null)
                {
                    AppLog.W("  ОТКАЗ: " + badTransport);
                    var trDialog = new ContentDialog
                    {
                        Title = "Транспорт не поддерживается",
                        Content = $"Профиль «{profile.Name}»: {badTransport}.\n\n" +
                                  "Поддерживаются: TCP (в том числе XTLS-Vision), WebSocket, XHTTP/SplitHTTP и gRPC."
                    };
                    SetDialogCloseButton(trDialog, "ОК");
                    await ShowFlowDialogAsync(trDialog, "транспорт не поддерживается");
                    StatusText.Text = "Подключение отменено (транспорт не поддерживается).";
                    return;
                }

                // Shadowsocks: сразу отсекаем шифры, которых у нас нет (2022-blake3-*,
                // старые потоковые). Иначе профиль молча не подключался бы.
                if (profile.IsShadowsocks &&
                    !VlessProfile.IsSupportedSsMethod(profile.Method))
                {
                    var ssDialog = new ContentDialog
                    {
                        Title = "Шифр не поддерживается",
                        Content = $"Shadowsocks-шифр «{profile.Method}» не реализован.\n\n" +
                                  "Поддерживаются: chacha20-ietf-poly1305, aes-128-gcm, aes-192-gcm, aes-256-gcm."
                    };
                    SetDialogCloseButton(ssDialog, "ОК");

                    AppLog.W("  ОТКАЗ: шифр Shadowsocks «" + (profile.Method ?? "?") + "» не реализован");
                    await ShowFlowDialogAsync(ssDialog, "шифр Shadowsocks не поддерживается");
                    StatusText.Text = "Подключение отменено (шифр Shadowsocks не поддерживается).";
                    return;
                }

                if (string.Equals(profile.Type, "xhttp", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(profile.Type, "splithttp", StringComparison.OrdinalIgnoreCase))
                {
                    var xhttpDialog = new ContentDialog
                    {
                        Title = "Ограниченная поддержка",
                        Content = "Транспорт XHTTP реализован лишь частично и работает не со всеми серверами. " +
                                  "Совместимость зависит от конфигурации сервера (режим и версия Reality). " +
                                  "Если подключение не установится — используйте профиль с другим транспортом.",
                        PrimaryButtonText = "Всё равно подключиться"
                    };
                    SetDialogCloseButton(xhttpDialog, "Отмена");

                    var choice = await ShowFlowDialogAsync(xhttpDialog, "ограниченная поддержка XHTTP");
                    if (choice != ContentDialogResult.Primary)
                    {
                        StatusText.Text = "Подключение отменено.";
                        return;
                    }
                }

                var mine = await _vpnManager.FindOwnProfileAsync();
                if (mine == null)
                {
                    await ShowNoProfileDialogAsync();
                    return;
                }

                // Порядок здесь главное. Раньше настройки нового сервера писались ДО
                // отключения прежнего сеанса, а настройки VPN открывались через 700 мс
                // после ответа системы. Умирающий сеанс или повторный набор системой
                // подхватывали новые v_* и шли уже не туда, а «Подключить» в настройках
                // попадало в ещё не кончившееся подключение. Теперь: отключить свои профили
                // (флаг отмены обрывает идущее подключение за четверть секунды), дождаться
                // конца активного сеанса, если он был, и только потом писать настройки и
                // номер набора.
                //
                // Смерти процесса туннеля не ждём: после конца сеанса он живёт, сколько решит
                // система, и в 1.4.0.5 каждое подключение упиралось в 30-секундный отсчёт с
                // ошибкой в конце. Активного сеанса нет — а это почти всегда — настройки VPN
                // открываются сразу, как до 1.4.0.5.
                ShowProgress("Отключаю прежний туннель…", "ПОДОЖДИТЕ…");
                await _vpnManager.DisconnectOwnProfilesAsync();

                if (!await TunnelClient.WaitSessionInactiveAsync(PreviousSessionWait, s =>
                        ShowProgress($"Жду конца прежнего сеанса… {s} с", $"ЖДУ… {s} С"),
                        ObserveAdapterForAsync))
                {
                    if (!await AskOpenSettingsAnywayAsync())
                    {
                        StatusText.Text = "Подключение отменено.";
                        return;
                    }
                }

                // Пишем ровно тот сервер, что проверили в начале, — и только если он
                // по-прежнему выбран, есть в списке и годится для подключения.
                //
                // Обновление подписки пересоздаёт её строки целиком: объект, который был
                // выбран, из списка уходит, хотя сам сервер на месте. Это случается почти при
                // каждом запуске — подписку старше часа приложение обновляет само. Сравнение
                // по ссылке отказывало тогда в любом подключении; ищем сервер по содержимому
                // и пишем его свежую копию — в ней могли обновиться ключи.
                VlessProfile current = CurrentCopyOf(profile);
                string invalid = WhyProfileNoLongerValid(profile, current);
                if (invalid != null)
                {
                    AppLog.W("  ОТКАЗ после ожидания: " + invalid);
                    StatusText.Text = "Подключение отменено: " + invalid;
                    var goneDialog = new ContentDialog
                    {
                        Title = "Подключение отменено",
                        Content = "Пока шло ожидание, " + invalid + ".\n\n" +
                                  "Выберите сервер и нажмите кнопку ещё раз."
                    };
                    SetDialogCloseButton(goneDialog, "ОК");
                    await ShowFlowDialogAsync(goneDialog, "профиль изменился во время ожидания");
                    return;
                }

                if (!ReferenceEquals(current, profile))
                {
                    AppLog.W("  выбранный сервер пересоздан обновлением подписки — беру его свежую копию");
                    if (_selectedProfile != null && SameServer(_selectedProfile, current))
                    {
                        _selectedProfile.IsSelected = false;
                        _selectedProfile = current;
                        current.IsSelected = true;
                    }
                    profile = current;
                }

                _vpnManager.WriteSettings(profile);
                SetPendingSelection(false);
                AppLog.W("  настройки записаны, туннель поднимает фоновая задача (дальше — vpnlog.txt)");

                // В настройках приложение заморозят, и занять app.alive оно уже не сможет, а
                // без замка процесс туннеля сочтёт его закрытым и через полминуты погасит
                // туннель. Обычно замок занят с запуска, и это ожидание мгновенное.
                if (!await App.WaitAliveLockAsync(3000))
                    AppLog.W("  app.alive не занят — туннель может счесть приложение закрытым и погаснуть через полминуты");

                // Номер набора пишется последним, после всех v_*: плагин, увидевший новый
                // номер, видит и настройки, к которым он относится. По нему же в vpnlog
                // видно, какой Connect набран отсюда, а какой — системой.
                int sid = VlessVpnTask.TunnelContract.BeginDial();
                AppLog.W($"  открываю настройки VPN (sid={sid})");

                // Пока пользователь в настройках, приложение не должно заснуть: иначе
                // второе подключение за жизнь приложения кончается 691 (см. KeepAwakeWhileDialingAsync).
                await KeepAwakeWhileDialingAsync();

                IsRedirectingToSettings = true;
                StatusText.Text = "Настройки применены...";
                await Windows.System.Launcher.LaunchUriAsync(new Uri("ms-settings:network-vpn"));
            }
        }

        // ===================== приложение не засыпает, пока набирают VPN =====================
        //
        // Процесс туннеля система считает частью приложения: чтобы запустить его, когда
        // пользователь нажал «Подключить» в настройках VPN, она будит приложение, которое
        // к этому времени заморожено (в applife.txt — Resuming за 0,2–0,3 с до старта
        // процесса туннеля, так у каждого удачного подключения 14 октября). Но только у
        // первого подключения за жизнь приложения. Второе — после «Отключить» без закрытия
        // приложения (1.5.0.1, 1.5.0.2) — оба раза кончилось 691: система приложение не
        // будила, до плагина вызов не доходил, а процесс туннеля появлялся, лишь когда
        // пользователь сам возвращался в приложение. В 1.5.0.0 приложение после отключения
        // закрывалось, и каждое подключение было первым в новом экземпляре — поэтому там
        // 691 не было.
        //
        // Поэтому на время набора просим у системы продлить работу приложения
        // (ExtendedExecutionSession): тогда, пока пользователь в настройках, оно не
        // замирает, и будить его не нужно. Снимаем, как только туннель поднят, приложение
        // снова на экране или прошло DialSessionMax.

        private static readonly TimeSpan DialSessionMax = TimeSpan.FromSeconds(90);

        private ExtendedExecutionSession _dialSession;
        private System.Diagnostics.Stopwatch _dialSessionAge;

        private async Task KeepAwakeWhileDialingAsync()
        {
            EndDialSession("новый набор");

            var session = new ExtendedExecutionSession
            {
                Reason = ExtendedExecutionReason.Unspecified,
                Description = "Подключение VPN"
            };
            session.Revoked += (s, e) =>
            {
                App.Life("продление работы отозвано системой: " + e.Reason);
                if (ReferenceEquals(_dialSession, session)) _dialSession = null;
                try { session.Dispose(); } catch { }
            };

            ExtendedExecutionResult result;
            try
            {
                result = await session.RequestExtensionAsync();
            }
            catch (Exception ex)
            {
                AppLog.W("  продлить работу приложения на время набора не удалось: " + ex.Message);
                App.Life("продление работы: ошибка " + ex.Message);
                try { session.Dispose(); } catch { }
                return;
            }

            AppLog.W("  продление работы приложения на время набора: " + result);
            App.Life("продление работы на время набора: " + result);
            if (result == ExtendedExecutionResult.Allowed)
            {
                _dialSession = session;
                _dialSessionAge = System.Diagnostics.Stopwatch.StartNew();
            }
            else
            {
                try { session.Dispose(); } catch { }
            }
        }

        private void EndDialSession(string why)
        {
            var session = _dialSession;
            _dialSession = null;
            if (session == null) return;
            try { session.Dispose(); } catch { }
            App.Life("продление работы снято: " + why);
        }

        // Сколько ждать конца прежнего сеанса перед набором. Идущее подключение флаг отмены
        // обрывает за четверть секунды, поднятый туннель система разбирает за секунду-две;
        // дольше — значит, что-то не так, и решать уже пользователю.
        private static readonly TimeSpan PreviousSessionWait = TimeSpan.FromSeconds(10);

        // Сколько ждать конца сеанса после кнопки «Отключить» (затем ещё до 8 с — пока
        // система не перестанет считать профиль подключённым).
        private static readonly TimeSpan DisconnectWait = TimeSpan.FromSeconds(8);

        // Прежний признак «отпущен» — по состоянию профиля и следу адаптера. Остался только
        // на случай, когда замок процесса туннеля прочитать нельзя.
        private async Task<bool> WaitReleasedByProfileStateAsync()
        {
            var mine = await GetProfileAsync() as VpnPlugInProfile;
            bool released = mine == null;
            for (int i = 0; !released && i < 16; i++)
            {
                await Task.Delay(500);
                var ask = Task.Run(() => ReadVpnState(mine));
                if (await Task.WhenAny(ask, Task.Delay(2000)) != ask) continue;
                released = ask.Result != VpnManagementConnectionStatus.Connected;
                StatusText.Text = $"Отключение... ({(i + 1) / 2 + 1} с)";
            }
            if (!released) AppLog.W("  система за 8 секунд туннель не отпустила");
            return released;
        }

        // Процесс прежнего туннеля не ушёл за отведённое время. Открывать настройки молча
        // нельзя: «Подключить» там почти наверняка закончится ошибкой 691, и пользователь
        // не узнает почему. Решает он сам; выбор пишем в журнал.
        private async Task<bool> AskOpenSettingsAnywayAsync()
        {
            var dialog = new ContentDialog
            {
                Title = "Прежний туннель не завершился",
                Content = $"Прежнее подключение всё ещё не закончилось за {(int)PreviousSessionWait.TotalSeconds} секунд.\n\n" +
                          "Если открыть настройки VPN сейчас, подключение, скорее всего, не состоится — " +
                          "система покажет ошибку 691. Лучше подождать немного и нажать кнопку ещё раз.",
                // Только Primary/Secondary: CloseButtonText появился лишь в 15063, а
                // минимальная версия пакета — 14393.
                PrimaryButtonText = "Открыть настройки всё равно",
                SecondaryButtonText = "Отмена"
            };
            // По умолчанию — подождать: «всё равно» почти наверняка кончится ошибкой 691.
            SetDialogDefaultButton(dialog, ContentDialogButton.Secondary);

            // Не показан (поверх уже открытого) — ответа нет, и без него настройки не открываем.
            var choice = await ShowFlowDialogAsync(dialog, "прежний туннель не завершился");

            bool anyway = choice == ContentDialogResult.Primary;
            AppLog.W(anyway
                ? "  пользователь выбрал «Открыть настройки всё равно»"
                : "  пользователь отменил подключение");
            return anyway;
        }

        // Почему профиль, проверенный в начале потока, больше нельзя набирать. Фраза
        // продолжает «пока шло ожидание, …». null — всё в порядке.
        // current — копия того же сервера, которая сейчас лежит в списке (см. CurrentCopyOf).
        private string WhyProfileNoLongerValid(VlessProfile profile, VlessProfile current)
        {
            if (_selectedProfile == null)
                return $"сервер «{profile.Name}» перестал быть выбранным";
            if (!SameServer(_selectedProfile, profile))
                return $"выбран другой сервер — «{_selectedProfile.Name}»";
            if (current == null)
                return $"сервер «{profile.Name}» в списке больше не найти однозначно — подписка обновилась или строка удалена";
            if (string.IsNullOrEmpty(current.Address))
                return $"у сервера «{current.Name}» не стало адреса";
            string why = WhyCannotConnect(current);
            return why != null ? $"сервер «{current.Name}» стал непригоден: {why}" : null;
        }

        // Тот же ли это сервер. Объекты сравнивать нельзя: подписка при обновлении
        // пересоздаёт свои строки.
        //
        // Адреса, порта и ключа для этого мало. В подписках обычна пачка строк с одним
        // адресом CDN, одним портом и одним UUID пользователя, которые различаются только
        // путём, SNI или заголовком Host, — и ведут в разные страны (у Durev так устроены
        // «Germany 92» и «USA 66» на cdn.mediacdnpro.top). Поэтому сравниваем всё, что
        // определяет, куда и как пойдёт подключение, включая второе звено цепочки Amnezia.
        private static bool SameServer(VlessProfile a, VlessProfile b)
        {
            if (ReferenceEquals(a, b)) return true;
            if (a == null || b == null) return false;
            return a.Port == b.Port && a.AmneziaExitPort == b.AmneziaExitPort
                && SameText(a.Address, b.Address, true) && SameText(a.Sni, b.Sni, true)
                && SameText(a.Host, b.Host, true) && SameText(a.AmneziaExitHost, b.AmneziaExitHost, true)
                && SameText(a.Uuid, b.Uuid, false) && SameText(a.Password, b.Password, false)
                && SameText(a.Method, b.Method, true) && SameText(a.Type, b.Type, true)
                && SameText(a.Protocol ?? "", b.Protocol ?? "", true)
                && SameText(a.ObfsPassword ?? "", b.ObfsPassword ?? "", false)
                && SameText(a.Encryption ?? "", b.Encryption ?? "", false)
                && SameText(a.Security, b.Security, true) && SameText(a.Path, b.Path, false)
                && SameText(a.Flow, b.Flow, true) && SameText(a.PublicKey, b.PublicKey, false)
                && SameText(a.ShortId, b.ShortId, false) && SameText(a.Mode, b.Mode, true)
                && SameText(a.Alpn, b.Alpn, true) && SameText(a.AwgConfig, b.AwgConfig, false)
                && SameText(a.AmneziaExitUuid, b.AmneziaExitUuid, false);
        }

        private static bool SameText(string x, string y, bool ignoreCase)
        {
            return string.Equals(x ?? "", y ?? "",
                ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }

        // Копия сервера, которая сейчас в списке, или null, если его там больше нет или
        // однозначно его не опознать. Совпадений по параметрам подключения может быть
        // несколько (подписка повторяет строку под разными именами) — тогда решают имя и
        // подписка; не решили — null: лучше честно отказать, чем подключить не туда.
        private VlessProfile CurrentCopyOf(VlessProfile p)
        {
            if (p == null) return null;
            if (_allProfiles.Contains(p)) return p;

            var same = _allProfiles.Where(x => SameServer(x, p)).ToList();
            if (same.Count == 1) return same[0];
            if (same.Count == 0) return null;

            var named = same.Where(x => SameText(x.Name, p.Name, false) &&
                                        SameText(x.SubscriptionGroup, p.SubscriptionGroup, false)).ToList();
            return named.Count == 1 ? named[0] : null;
        }

        // То, с чем подключение не состоится вовсе, — те же проверки, что в начале потока.
        private static string WhyCannotConnect(VlessProfile p)
        {
            string badTransport = VlessProfile.WhyUnsupportedTransport(p);
            if (badTransport != null) return badTransport;
            if (p.IsShadowsocks && !VlessProfile.IsSupportedSsMethod(p.Method))
                return $"шифр Shadowsocks «{p.Method}» не поддерживается";
            return null;
        }

        // «Подключить», когда процесс туннеля уже занят сеансом:
        //   туннель поднят                   → подхватываем его, ничего не набираем;
        //   идёт подключение к этому серверу  → нажатие пропускаем: плагин сам ограничивает
        //                                       подключение 25 секундами, ждать недолго;
        //   идёт подключение к другому        → спрашиваем, отменить ли его ради выбранного;
        //   активного сеанса нет              → набираем как обычно (процесс туннеля может
        //                                       при этом жить — это не помеха).
        // true — идти дальше: отменить текущее подключение и набрать выбранный сервер.
        private async Task<bool> ConfirmConnectOverLiveTunnelAsync(VlessProfile profile)
        {
            var lockState = TunnelClient.ProbePlugin();
            if (lockState != VlessVpnTask.LockState.Held) return true;

            var state = VlessVpnTask.TunnelContract.ReadState();
            long owner = TunnelClient.LockOwnerPid();
            bool previous = TunnelClient.IsPreviousProcessRecord(lockState, state, owner);
            string seen = TunnelClient.Describe(lockState, state, owner);

            if (!previous && TunnelClient.IsPhase(state, VlessVpnTask.TunnelContract.PhaseUp))
            {
                ShowProgress("Проверяю туннель…", "ПРОВЕРКА…");
                TimeSpan? missing = await ObserveAdapterForAsync(state);
                if (missing == null)
                {
                    // Проверка адаптера не ответила, а запись говорит «туннель поднят». Срывать
                    // его на догадке нельзя: раньше «не ответило» считалось «адаптера нет», и
                    // нажатие могло отключить живой туннель. Строка состояния скрыта, поэтому
                    // говорим диалогом — немое нажатие и заставляло жать по три раза.
                    AppLog.W("  запись «up», а проверка адаптера не ответила — живой туннель не трогаю (" + seen + ")");
                    _tunnelStatus = VpnManagementConnectionStatus.Connecting;
                    var busyDialog = new ContentDialog
                    {
                        Title = "Туннель занят",
                        Content = "Система сейчас не отвечает, поднят ли туннель: похоже, он подключается " +
                                  "или отключается. Подождите пару секунд и нажмите кнопку ещё раз."
                    };
                    SetDialogCloseButton(busyDialog, "ОК");
                    await ShowFlowDialogAsync(busyDialog, "состояние туннеля не проверить");
                    return false;
                }
                if (missing.Value == TimeSpan.Zero)
                {
                    AppLog.W("  туннель уже поднят — подхватываю его, заново не набираю (" + seen + ")");
                    ApplyVpnStatus(VpnManagementConnectionStatus.Connected, TunnelDisplayName(state), state.Host);
                    return false;
                }
                // Адаптера нет: туннель разбирается или запись устарела — ожидание перед набором
                // решит это само (не дольше AdapterGrace после пропажи адаптера).
            }

            if (!IsYoungConnecting(lockState, state, owner)) return true;

            var session = state;

            if (IsSameServer(session, profile))
            {
                AppLog.W("  идёт подключение к этому же серверу — нажатие пропускаю (" + seen + ")");
                StatusText.Text = "Идёт подключение…";
                return false;
            }

            string current = !string.IsNullOrEmpty(session?.Name) ? session.Name
                           : !string.IsNullOrEmpty(session?.Host) ? session.Host
                           : "другому серверу";
            AppLog.W("  идёт подключение к другому серверу — спрашиваю, отменить ли его (" + seen + ")");

            var cancelDialog = new ContentDialog
            {
                Title = "Идёт подключение",
                Content = $"Сейчас идёт подключение к «{current}».\n\n" +
                          $"Отменить его и подключиться к «{profile.Name}»?",
                PrimaryButtonText = "Отменить и подключиться",
                SecondaryButtonText = "Не отменять"
            };
            // По умолчанию — ничего не ломать.
            SetDialogDefaultButton(cancelDialog, ContentDialogButton.Secondary);
            var choice = await ShowFlowDialogAsync(cancelDialog, "идёт подключение");

            bool cancel = choice == ContentDialogResult.Primary;
            AppLog.W(cancel
                ? $"  пользователь отменяет текущее подключение ради «{profile.Name}»"
                : "  пользователь оставил текущее подключение — ничего не делаю");
            return cancel;
        }

        // Идёт подключение, которое ещё может закончиться само: сеанс активен и его фаза —
        // свежий connecting. Запись прежнего процесса или пустая запись — уже не подключение:
        // процесс туннеля после конца сеанса живёт сколько угодно, и 1.4.0.5 считала такой
        // процесс «подключающимся» вечно.
        private static bool IsYoungConnecting(VlessVpnTask.LockState lockState, VlessVpnTask.TunnelState state, long owner)
        {
            return TunnelClient.IsSessionActive(lockState, state, owner) &&
                   TunnelClient.IsPhase(state, VlessVpnTask.TunnelContract.PhaseConnecting);
        }

        // Тот ли это сервер, к которому идёт подключение. Сравниваем всё, что сеанс о себе
        // записал, — адрес и имя. Не записал ничего — считаем, что другой: лишний вопрос
        // лучше молча пропущенного нажатия.
        private static bool IsSameServer(VlessVpnTask.TunnelState state, VlessProfile p)
        {
            if (state == null || p == null) return false;
            bool hasHost = !string.IsNullOrEmpty(state.Host);
            bool hasName = !string.IsNullOrEmpty(state.Name);
            if (!hasHost && !hasName) return false;
            if (hasHost && !string.Equals(state.Host, p.Address, StringComparison.OrdinalIgnoreCase)) return false;
            if (hasName && !string.Equals(state.Name, p.Name, StringComparison.Ordinal)) return false;
            return true;
        }

        // Процесс туннеля не ушёл за время ожидания после «Отключить». Раньше об этом
        // говорила только скрытая строка состояния, а кнопка молча возвращала «ПОДКЛЮЧЕН»,
        // и её жали снова. Сделать тут пользователь может одно — отключить VPN в настройках
        // системы; туда и предлагаем перейти. Если процесс уйдёт, пока диалог открыт,
        // опрос сразу после него вернёт приложение в исходный вид, как обычно.
        private async Task ShowNotReleasedDialogAsync()
        {
            var choice = await ShowFlowDialogAsync(new ContentDialog
            {
                Title = "Туннель не отключился",
                Content = $"Процесс туннеля не завершился за {(int)DisconnectWait.TotalSeconds} секунд после отключения.\n\n" +
                          "Отключите VPN в настройках системы.",
                PrimaryButtonText = "Открыть настройки VPN",
                SecondaryButtonText = "Закрыть"
            }, "туннель не отключился");

            bool open = choice == ContentDialogResult.Primary;
            AppLog.W(open
                ? "  пользователь открывает настройки VPN, чтобы отключить туннель там"
                : "  пользователь закрыл диалог «туннель не отключился»");
            if (open) await Windows.System.Launcher.LaunchUriAsync(new Uri("ms-settings:network-vpn"));
        }

        private async Task ShowNoProfileDialogAsync()
        {
            ContentDialog dialog = new ContentDialog
            {
                Title = "VPN-профиль не обнаружен",
                Content = "Добавьте профиль вручную в параметрах.",
                PrimaryButtonText = "Открыть настройки"
            };
            SetDialogCloseButton(dialog, "Закрыть");

            var result = await ShowFlowDialogAsync(dialog, "VPN-профиль не обнаружен");
            if (result == ContentDialogResult.Primary)
            {
                await Windows.System.Launcher.LaunchUriAsync(new Uri("ms-settings:network-vpn"));
            }
        }

        // =========================================================================
        // ЛОГИКА ДОБАВЛЕНИЯ ПРОФИЛЕЙ (Из буфера обмена / Офлайн-распознавание QR)
        // =========================================================================

        private async void ImportFromClipboard_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var dataPackageView = Clipboard.GetContent();
                if (dataPackageView.Contains(StandardDataFormats.Text))
                {
                    string text = await dataPackageView.GetTextAsync();
                    await ProcessAndAddImportTextAsync(text);
                }
                else
                {
                    StatusText.Text = "Буфер обмена пуст";
                }
            }
            catch (Exception ex)
            {
                string details;
                string why = DescribeNetError(ex, out details);
                StatusText.Text = "Ошибка импорта: " + why;
                AppLog.W("[ИМПОРТ] Ошибка буфера обмена: " + details);
                await ShowImportErrorAsync("Не удалось добавить", why);
            }
        }

        // Ошибка скачивания подписки — понятной фразой и с кодом Windows. Строка состояния
        // на главном экране скрыта, поэтому раньше неудачный импорт выглядел так, будто
        // ничего не произошло, и в журнал не попадало ни слова — например, отказ телефона
        // доверять сертификату сервера подписки было не отличить от пустой подписки.
        private static string DescribeNetError(Exception ex, out string details)
        {
            var parts = new List<string>();
            string human = null;
            for (var e = ex; e != null; e = e.InnerException)
            {
                uint hr = unchecked((uint)e.HResult);
                parts.Add(e.GetType().Name + " 0x" + hr.ToString("X8") + ": " + (e.Message ?? "").Trim());
                if (human == null) human = ExplainNetHResult(hr);
                if (human == null && e is TaskCanceledException) human = "сервер подписки не ответил за 25 секунд";
            }
            details = string.Join(" ← ", parts);
            if (human == null && ex is System.Net.Http.HttpRequestException && (ex.Message ?? "").Contains("status code"))
                human = "сервер подписки ответил ошибкой: " + ex.Message;
            return human ?? ex.Message;
        }

        private static string ExplainNetHResult(uint hr)
        {
            switch (hr)
            {
                case 0x80072F0D:
                case 0x800B0109:
                    return "телефон не доверяет сертификату сервера подписки: его выдал центр, которого нет в хранилище Windows 10 Mobile";
                case 0x800B010A:
                    return "телефон не смог построить цепочку сертификата сервера подписки до доверенного корня";
                case 0x80072F06:
                case 0x800B010F:
                    return "сертификат сервера подписки выдан на другое имя";
                case 0x80072F05:
                case 0x800B0101:
                    return "сертификат сервера подписки просрочен или ещё не действует — проверьте дату и время на телефоне";
                case 0x80092012:
                case 0x80092013:
                    return "телефон не смог проверить, не отозван ли сертификат сервера подписки";
                case 0x80072F8F:
                case 0x80072F7D:
                case 0x80072F17:
                    return "защищённое соединение с сервером подписки не установилось (сертификат или шифры)";
                case 0x80072EE7:
                    return "имя сервера подписки не нашлось в DNS";
                case 0x80072EFD:
                case 0x80072EFE:
                case 0x80072EFF:
                    return "не удалось подключиться к серверу подписки";
                case 0x80072EE2:
                    return "сервер подписки не ответил вовремя";
            }
            return null;
        }

        private async Task ShowImportErrorAsync(string title, string why)
        {
            var dlg = new ContentDialog
            {
                Title = title,
                Content = why + "\n\nПодробности — в файле " + AppLog.LogFileName + ".",
                CloseButtonText = "ОК"
            };
            await ShowFlowDialogAsync(dlg, "ошибка импорта");
        }

        private static string HostOf(string text)
        {
            Uri u;
            return Uri.TryCreate((text ?? "").Trim(), UriKind.Absolute, out u) ? u.Host + (u.IsDefaultPort ? "" : ":" + u.Port) : "";
        }

        private async void ScanQrCode_Click(object sender, RoutedEventArgs e)
        {
            var selectSourceDialog = new ContentDialog
            {
                Title = "Сканирование QR-кода",
                Content = "Выберите источник изображения с QR-кодом:",
                PrimaryButtonText = "Камера",
                SecondaryButtonText = "Галерея",
                CloseButtonText = "Отмена"
            };

            var choice = await selectSourceDialog.ShowAsync();
            Windows.Storage.StorageFile file = null;

            try
            {
                if (choice == ContentDialogResult.Primary)
                {
                    var captureUI = new Windows.Media.Capture.CameraCaptureUI();
                    captureUI.PhotoSettings.Format = Windows.Media.Capture.CameraCaptureUIPhotoFormat.Jpeg;
                    file = await captureUI.CaptureFileAsync(Windows.Media.Capture.CameraCaptureUIMode.Photo);
                }
                else if (choice == ContentDialogResult.Secondary)
                {
                    var picker = new Windows.Storage.Pickers.FileOpenPicker();
                    picker.SuggestedStartLocation = Windows.Storage.Pickers.PickerLocationId.PicturesLibrary;
                    picker.ViewMode = Windows.Storage.Pickers.PickerViewMode.Thumbnail;
                    picker.FileTypeFilter.Add(".jpg");
                    picker.FileTypeFilter.Add(".jpeg");
                    picker.FileTypeFilter.Add(".png");
                    picker.FileTypeFilter.Add(".bmp");

                    file = await picker.PickSingleFileAsync();
                }

                if (file == null)
                {
                    StatusText.Text = "Сканирование отменено";
                    return;
                }

                StatusText.Text = "Обработка и распознавание (многопроходный анализ)...";
                string qrResult = null;

                using (var stream = await file.OpenAsync(Windows.Storage.FileAccessMode.Read))
                {
                    qrResult = await DecodeQrCodeFromStreamAsync(stream);
                }

                if (!string.IsNullOrEmpty(qrResult))
                {
                    StatusText.Text = "Код успешно распознан!";
                    await ProcessAndAddImportTextAsync(qrResult);
                }
                else
                {
                    StatusText.Text = "Не удалось распознать QR-код.";
                    var failDialog = new ContentDialog
                    {
                        Title = "Ошибка распознавания",
                        Content = "Локальный декодер не смог распознать QR-код даже после многопроходного анализа.\n\n" +
                                  "Убедитесь, что QR-код находится в фокусе, полностью попадает в кадр и не перекрыт бликами от освещения.",
                        CloseButtonText = "ОК"
                    };
                    await failDialog.ShowAsync();
                }
            }
            catch (Exception ex)
            {
                StatusText.Text = "Ошибка сканирования: " + ex.Message;
            }
        }

        // Многопроходное декодирование потока изображения в разных разрешениях
        // Снимок с камеры телефона — это шестнадцать мегапикселей, и ZXing прогоняет
        // по ним два бинаризатора. Раньше счёт шёл прямо в потоке интерфейса, да ещё
        // начиная с полного разрешения: приложение замирало намертво, и со стороны это
        // выглядело как зависание. Теперь счёт уходит в фоновый поток, а проходы идут
        // от мелких размеров к крупным — код обычно читается уже на первом из них.
        private async Task<string> DecodeQrCodeFromStreamAsync(Windows.Storage.Streams.IRandomAccessStream stream)
        {
            try
            {
                var decoder = await Windows.Graphics.Imaging.BitmapDecoder.CreateAsync(stream);
                uint origWidth = decoder.PixelWidth;
                uint origHeight = decoder.PixelHeight;
                AppLog.W($"[QR] Снимок {origWidth}×{origHeight}, начинаю разбор.");

                foreach (uint targetSize in new uint[] { 600, 900, 1400, 0 })
                {
                    var transform = new Windows.Graphics.Imaging.BitmapTransform();

                    // 0 — последний проход, по оригиналу: он самый дорогой, и нужен только
                    // там, где мелкий код на крупном кадре после сжатия рассыпается.
                    if (targetSize != 0)
                    {
                        if (origWidth <= targetSize && origHeight <= targetSize) continue;

                        float ratio = (float)origWidth / origHeight;
                        if (origWidth > origHeight)
                        {
                            transform.ScaledWidth = targetSize;
                            transform.ScaledHeight = (uint)(targetSize / ratio);
                        }
                        else
                        {
                            transform.ScaledHeight = targetSize;
                            transform.ScaledWidth = (uint)(targetSize * ratio);
                        }
                        transform.InterpolationMode = Windows.Graphics.Imaging.BitmapInterpolationMode.Linear;
                    }

                    StatusText.Text = targetSize != 0
                        ? $"Распознавание ({targetSize} точек)..."
                        : "Распознавание (полный размер)...";

                    using (var bmp = await decoder.GetSoftwareBitmapAsync(
                        Windows.Graphics.Imaging.BitmapPixelFormat.Bgra8,
                        Windows.Graphics.Imaging.BitmapAlphaMode.Premultiplied,
                        transform,
                        Windows.Graphics.Imaging.ExifOrientationMode.RespectExifOrientation,
                        Windows.Graphics.Imaging.ColorManagementMode.ColorManageToSRgb))
                    {
                        // Именно этот счёт и держал интерфейс. Ожидание здесь возвращает
                        // управление окну: полоса состояния обновляется, кнопки живые.
                        string res = await Task.Run(() => DecodeWithBinarizers(bmp));
                        if (!string.IsNullOrEmpty(res))
                        {
                            AppLog.W($"[QR] Код прочитан на проходе {(targetSize != 0 ? targetSize.ToString() : "оригинал")}, длина {res.Length}.");
                            return res;
                        }
                    }
                }

                AppLog.W("[QR] Код не прочитан ни на одном проходе.");
            }
            catch (Exception ex)
            {
                AppLog.W("[QR] Ошибка разбора снимка: " + ex.Message);
            }
            return null;
        }

        // Попытка декодирования конкретного кадра двумя разными математическими бинаризаторами
        private string DecodeWithBinarizers(Windows.Graphics.Imaging.SoftwareBitmap bmp)
        {
            try
            {
                // Метод 1: HybridBinarizer (по умолчанию). Отлично справляется с тенями и градиентами освещения.
                var readerHybrid = new ZXing.BarcodeReader();
                readerHybrid.Options = new ZXing.Common.DecodingOptions
                {
                    TryHarder = true,
                    TryInverted = true,
                    PossibleFormats = new List<ZXing.BarcodeFormat> { ZXing.BarcodeFormat.QR_CODE }
                };
                var src = new ZXing.SoftwareBitmapLuminanceSource(bmp);
                var result = readerHybrid.Decode(src);
                if (result != null && !string.IsNullOrEmpty(result.Text)) return result.Text;

                // Метод 2: GlobalHistogramBinarizer. Отлично восстанавливает смазанные/расфокусированные границы.
                var readerGlobal = new ZXing.BarcodeReader(
                    null,
                    (b) => new ZXing.SoftwareBitmapLuminanceSource(b),
                    (luminanceSource) => new ZXing.Common.GlobalHistogramBinarizer(luminanceSource)
                );
                readerGlobal.Options = new ZXing.Common.DecodingOptions
                {
                    TryHarder = true,
                    TryInverted = true,
                    PossibleFormats = new List<ZXing.BarcodeFormat> { ZXing.BarcodeFormat.QR_CODE }
                };
                result = readerGlobal.Decode(bmp);
                if (result != null && !string.IsNullOrEmpty(result.Text)) return result.Text;
            }
            catch { }
            return null;
        }

        // Локальное офлайн-декодирование с использованием библиотеки ZXing.Net
        private string DecodeQrCodeOffline(Windows.Graphics.Imaging.SoftwareBitmap softwareBitmap)
        {
            try
            {
                // Конвертируем SoftwareBitmap в Bgra8 для стабильного попиксельного анализа библиотекой ZXing
                var convertedBmp = Windows.Graphics.Imaging.SoftwareBitmap.Convert(
                    softwareBitmap,
                    Windows.Graphics.Imaging.BitmapPixelFormat.Bgra8,
                    Windows.Graphics.Imaging.BitmapAlphaMode.Premultiplied);

                var luminanceSource = new ZXing.SoftwareBitmapLuminanceSource(convertedBmp);
                var reader = new ZXing.BarcodeReader();

                reader.Options = new ZXing.Common.DecodingOptions
                {
                    TryHarder = true,
                    PossibleFormats = new List<ZXing.BarcodeFormat> { ZXing.BarcodeFormat.QR_CODE }
                };

                var result = reader.Decode(luminanceSource);
                return result?.Text;
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[OFFLINE QR DECODE ERROR] {ex.Message}");
            }
            return null;
        }

        // Часть подписки может не импортироваться: у sing-box-клиентов (Exclave)
        // протоколов больше, чем у нас. StatusText в этой вёрстке скрыт, поэтому
        // молчание было полным — пользователь видел укороченный список и считал,
        // что «конфиг не работает». Показываем разницу явно и только когда она есть.
        private async Task ShowImportReportAsync(int added)
        {
            try
            {
                var rep = VlessProfile.LastImport;
                if (rep == null) return;
                if (rep.Skipped.Count == 0 && rep.Warnings.Count == 0) return;

                var sb = new StringBuilder();
                sb.Append("Добавлено серверов: ").Append(added).AppendLine();

                if (rep.Skipped.Count > 0)
                {
                    sb.AppendLine();
                    sb.Append("Пропущено: ").Append(rep.Skipped.Count)
                      .Append(" (").Append(rep.SkippedSummary()).AppendLine(")");
                    sb.AppendLine("Эти протоколы приложением не поддерживаются.");
                }

                if (rep.Warnings.Count > 0)
                {
                    sb.AppendLine();
                    sb.AppendLine("Импортированы, но не подключатся:");
                    int shown = 0;
                    foreach (var w in rep.Warnings)
                    {
                        if (shown++ == 6) { sb.AppendLine("  … и ещё " + (rep.Warnings.Count - 6)); break; }
                        sb.Append("  • ").AppendLine(w);
                    }
                }

                sb.AppendLine();
                sb.Append("Подробности — в файле ").Append(AppLog.LogFileName).Append('.');

                var dlg = new ContentDialog
                {
                    Title = "Импортировано не всё",
                    Content = sb.ToString(),
                    CloseButtonText = "ОК"
                };
                await dlg.ShowAsync();
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[IMPORT REPORT] {ex.Message}");
            }
        }

        private async Task ProcessAndAddImportTextAsync(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return;

            StatusText.Text = "Загрузка/Парсинг...";
            AddBtn.IsEnabled = false;

            try
            {
                var newProfiles = await VlessProfile.ProcessInputAsync(text);

                if (newProfiles.Count > 0)
                {
                    var incomingSubscriptions = newProfiles
                        .Select(p => p.SubscriptionGroup)
                        .Distinct()
                        .Where(IsRefreshableGroup)
                        .ToList();

                    foreach (var subUrl in incomingSubscriptions)
                    {
                        _allProfiles.RemoveAll(p => string.Equals(p.SubscriptionGroup, subUrl, StringComparison.OrdinalIgnoreCase));
                    }

                    PopulateMetadata(newProfiles, text);
                    foreach (var g in incomingSubscriptions) ExpandAmneziaRows(newProfiles, g);
                    _allProfiles.AddRange(newProfiles);

                    UpdateGroupedUI();
                    await SaveProfilesAsync();
                    int servers = VlessProfile.CountServers(newProfiles);
                    AppLog.W($"[ИМПОРТ] Добавлено {servers} шт., групп: " +
                             string.Join(", ", newProfiles.Select(p => p.SubscriptionGroup).Distinct()));
                    StatusText.Text = $"Импортировано {servers} серверов";
                    await ShowImportReportAsync(servers);
                }
                else
                {
                    StatusText.Text = "В импортированных данных не найдено профилей";
                    await ShowImportReportAsync(0);
                }
            }
            catch (AmneziaApi.UnsupportedConfigException ex)
            {
                StatusText.Text = "Конфиг получен, но не разобран.";
                await ShowUnsupportedConfigAsync(ex);
            }
            catch (Exception ex)
            {
                string details;
                string why = DescribeNetError(ex, out details);
                StatusText.Text = "Ошибка импорта: " + why;
                AppLog.W("[ИМПОРТ] Ошибка" + (HostOf(text).Length > 0 ? " («" + HostOf(text) + "»)" : "") + ": " + details);
                // Для ссылок Amnezia показываем лог обмена: причина отказа
                // почти всегда в теле ответа шлюза, а не в тексте исключения.
                if (AmneziaLink.IsAmneziaLink(text)) await ShowAmneziaErrorAsync(ex);
                else await ShowImportErrorAsync("Не удалось добавить", why);
            }
            finally
            {
                AddBtn.IsEnabled = true;
            }
        }

        private void PopulateMetadata(List<VlessProfile> profiles, string url)
        {
            foreach (var p in profiles)
            {
                p.LastUpdated = DateTime.Now;
            }
        }

        // Подписка Amnezia приходит одним выданным сервером, но стран в ней
        // два десятка. Разворачиваем их в обычные строки списка — конфиг под
        // каждой запрашивается при нажатии.
        private static void ExpandAmneziaRows(List<VlessProfile> profiles, string groupName)
        {
            var issued = profiles.FirstOrDefault(p => p.IsAmneziaRow && !p.AmneziaNotIssued);
            if (issued == null) return;
            profiles.AddRange(AmneziaApi.BuildCountryRows(issued, groupName));
        }

        // Запросить конфиг для строки, под которой его ещё нет.
        private async Task IssueAmneziaRowAsync(VlessProfile row)
        {
            var sub = AmneziaLink.TryGetApiSubscription(row.SubscriptionGroup);
            if (sub == null)
            {
                StatusText.Text = "Не удалось прочитать ключ подписки из ссылки.";
                return;
            }
            sub.ServerCountryCode = row.AmneziaCountryCode;
            sub.ServiceProtocol = row.AmneziaProtocol;

            AmneziaApi.ClearLog();
            AmneziaApi.Log($"Запрос конфига для строки списка: {row.AmneziaCountryCode}/{row.AmneziaCountryName}, протокол {row.AmneziaProtocol}.");

            string was = row.CleanPingText;
            row.CleanPingText = "Запрашиваем...";
            try
            {
                var fetched = await AmneziaApi.FetchAsync(sub, row.SubscriptionGroup);
                var issued = fetched.FirstOrDefault();
                if (issued == null)
                {
                    row.CleanPingText = was;
                    StatusText.Text = "Шлюз не выдал конфиг для этой страны.";
                    return;
                }

                // Заменяем строку на месте, остальные не трогаем: ранее выданные
                // конфиги могут остаться рабочими, и терять их незачем.
                int idx = _allProfiles.IndexOf(row);
                issued.GroupTitle = row.GroupTitle;
                issued.GroupTitleCustom = row.GroupTitleCustom;
                if (idx >= 0) _allProfiles[idx] = issued; else _allProfiles.Add(issued);

                // Список стран и сведения о подписке обновились — раздаём всем строкам.
                foreach (var p in _allProfiles.Where(p => p.SubscriptionGroup == row.SubscriptionGroup))
                {
                    p.AmneziaCountries = issued.AmneziaCountries;
                    p.AmneziaInfo = issued.AmneziaInfo;
                }

                UpdateGroupedUI();
                await SaveProfilesAsync();

                StatusText.Text = $"Проверяем {issued.Address}...";
                await PingServerAsync(issued);

                // Конфиг к этому моменту уже выдан, вставлен в список и сохранён.
                // Неудачный замер задержки — не отказ выдачи, и сообщать о нём
                // как об ошибке нельзя: пользователь считал, что запрос не прошёл,
                // и повторял его, зря перевыпуская ключи.
                string ping = issued.CleanPingText ?? "";
                bool pingFailed = ping.StartsWith("Таймаут") || ping.StartsWith("Ошибка");
                SelectProfile(issued);
                if (pingFailed)
                {
                    StatusText.Text = $"Конфиг получен: {issued.Name}. Задержку измерить не удалось.";
                    AmneziaApi.Log($"  выданный узел {issued.Address}:{issued.Port} не ответил на пробу ({ping}). " +
                                   "Конфиг сохранён, подключение возможно.");
                }
                else
                {
                    StatusText.Text = $"Конфиг получен: {issued.Name} ({ping})";
                }
            }
            catch (AmneziaApi.UnsupportedConfigException ex)
            {
                row.CleanPingText = was;
                await ShowUnsupportedConfigAsync(ex);
            }
            catch (Exception ex)
            {
                row.CleanPingText = was;
                StatusText.Text = "Не удалось получить конфиг.";
                await ShowAmneziaErrorAsync(ex);
            }
        }

        private async void Item_Tapped(object sender, TappedRoutedEventArgs e)
        {
            var grid = sender as Grid;
            var profile = grid?.DataContext as VlessProfile;
            if (profile == null || profile.IsSeparator) return;

            // Строка страны Amnezia без конфига: сначала получаем его у шлюза.
            if (profile.AmneziaNotIssued)
            {
                await IssueAmneziaRowAsync(profile);
                return;
            }

            SelectProfile(profile);
        }

        private void SelectProfile(VlessProfile profile)
        {
            if (profile == null || profile.IsSeparator || string.IsNullOrEmpty(profile.Address)) return;

            _selectedProfile = profile;

            // Настройки v_* — это живой конфиг туннеля: его читает каждый Connect, в том
            // числе повторный набор, который система делает сама поверх идущего сеанса.
            // Раньше нажатие на строку переписывало их сразу, и 7 октября туннель набирал
            // cz, пока приложение трижды записало pl. Пока идёт сеанс туннеля, конфиг не
            // трогаем: выбор отложен и запишется, как только сеанс кончится (опрос, кнопка
            // «Отключить», сверка при следующем запуске) или при нажатии «Подключить».
            // Смотрим именно на сеанс: процесс туннеля после него может жить сколько угодно,
            // и при проверке «процесс жив» выбор не записывался бы вовсе.
            if (!NoActiveTunnelSession())
            {
                StatusText.Text = "Сервер выбран. Он применится при следующем подключении.";
                SetPendingSelection(true);
                AppLog.W($"[ВЫБОР] '{profile.Name}': идёт сеанс туннеля — настройки туннеля не трогаю, запишу, когда он кончится");
            }
            else
            {
                if (!_isConnected) StatusText.Text = $"Выбран: {profile.Name}";
                _vpnManager.WriteSettings(profile);
                SetPendingSelection(false);
                AppLog.W($"[ВЫБОР] '{profile.Name}': записан в настройки туннеля");
            }

            foreach (var p in _allProfiles)
            {
                p.IsSelected = (p == profile);
            }

            var localSettings = Windows.Storage.ApplicationData.Current.LocalSettings;
            localSettings.Values["v_LastSelectedAddress"] = profile.Address;
            localSettings.Values["v_LastSelectedPort"] = profile.Port;
        }

        private void SetPendingSelection(bool pending)
        {
            _pendingSelection = pending;
            try { Windows.Storage.ApplicationData.Current.LocalSettings.Values[PendingSelectionKey] = pending; } catch { }
        }

        // Записать отложенный выбор, если сеанса туннеля нет. Проверяем ещё раз прямо перед
        // записью: v_* — это два десятка отдельных записей, и попасть ими в только что
        // начавшееся подключение нельзя.
        private void ApplyPendingSelection(string where)
        {
            if (!_pendingSelection) return;

            var p = _selectedProfile;
            if (p == null || string.IsNullOrEmpty(p.Address))
            {
                // Выбранную строку удалили — писать нечего.
                SetPendingSelection(false);
                return;
            }

            if (!NoActiveTunnelSession()) return;

            _vpnManager.WriteSettings(p);
            SetPendingSelection(false);
            AppLog.W($"[ВЫБОР] отложенный выбор записан: '{p.Name}' ({where})");
        }

        // При запуске: не остался ли с прошлой жизни выбор, так и не записанный в настройки
        // туннеля. Кроме флага сверяем v_Address/v_Port с выбранной строкой (по ним же выбор
        // и восстанавливается): 1.4.0.5 флага не писал, и такие установки иначе так и
        // остались бы с прежним сервером в настройках туннеля.
        private void RestorePendingSelection()
        {
            var p = _selectedProfile;
            if (p == null)
            {
                SetPendingSelection(false);
                return;
            }

            bool marked = false;
            bool differs = false;
            try
            {
                var s = Windows.Storage.ApplicationData.Current.LocalSettings.Values;
                marked = (s[PendingSelectionKey] as bool?) ?? false;
                differs = !string.Equals((s["v_Address"] as string) ?? "", p.Address ?? "", StringComparison.Ordinal) ||
                          ((s["v_Port"] as int?) ?? 0) != p.Port;
            }
            catch { }

            _pendingSelection = marked || differs;
            if (_pendingSelection)
                AppLog.W($"[ВЫБОР] при запуске: '{p.Name}' ещё не записан в настройки туннеля — запишу, когда процесса туннеля не будет");
        }

        private void ProfilesList_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
        }

        private void GroupHeader_Tapped(object sender, TappedRoutedEventArgs e)
        {
            var border = sender as Border;
            var group = border?.Tag as ProfileGroup;
            if (group != null)
            {
                group.IsExpanded = !group.IsExpanded;
                _groupExpansionStates[group.Key] = group.IsExpanded;
                UpdateHideAllButtonVisibility();
            }
        }

        private void UpdateHideAllButtonVisibility()
        {
            bool hasAnyExpanded = _groupedProfiles.Any(g => g.IsExpanded);
            HideAllBtn.Visibility = hasAnyExpanded ? Visibility.Visible : Visibility.Collapsed;
        }

        private void HideAll_Tapped(object sender, TappedRoutedEventArgs e)
        {
            foreach (var group in _groupedProfiles)
            {
                group.IsExpanded = false;
                _groupExpansionStates[group.Key] = false;
            }
            UpdateGroupedUI();
            UpdateHideAllButtonVisibility();
            StatusText.Text = "Все группы свернуты";
        }

        private async void CheckConnection_Tapped(object sender, TappedRoutedEventArgs e)
        {
            if (!_isConnected)
            {
                StatusText.Text = "Сначала подключите VPN!";
                return;
            }

            CheckConnectionText.Text = "Проверка пинга...";

            string backupBtnText = ConnectBtnText.Text;
            var backupBtnVisibility = TimeText.Visibility;

            ConnectBtnText.Text = "ПРОВЕРКА...";
            TimeText.Visibility = Visibility.Collapsed;

            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            string resultText = "";

            // Настоящий запрос через туннель: DNS, соединение через сервер VPN и ответ сайта.
            // Раньше здесь мерилось TCP-рукопожатие с 1.1.1.1:80, а на него MetroBox отвечает
            // сам, ещё до сервера, — выходили «27 мс» даже при неработающем сервере.
            var filter = new Windows.Web.Http.Filters.HttpBaseProtocolFilter();
            filter.CacheControl.ReadBehavior = Windows.Web.Http.Filters.HttpCacheReadBehavior.MostRecent;
            filter.CacheControl.WriteBehavior = Windows.Web.Http.Filters.HttpCacheWriteBehavior.NoCache;
            using (var http = new Windows.Web.Http.HttpClient(filter))
            using (var cts = new System.Threading.CancellationTokenSource(8000))
            {
                try
                {
                    var req = new Windows.Web.Http.HttpRequestMessage(Windows.Web.Http.HttpMethod.Get,
                        new Uri("http://www.gstatic.com/generate_204?t=" + DateTime.UtcNow.Ticks));
                    req.Headers.Connection.TryParseAdd("close");
                    stopwatch.Restart();
                    var resp = await http.SendRequestAsync(req, Windows.Web.Http.HttpCompletionOption.ResponseHeadersRead)
                                         .AsTask(cts.Token);
                    stopwatch.Stop();
                    int code = (int)resp.StatusCode;
                    resultText = code == 204 || code == 200
                        ? $"Успешно: {stopwatch.ElapsedMilliseconds} мс"
                        : $"Ответ {code} за {stopwatch.ElapsedMilliseconds} мс";
                    resp.Dispose();
                }
                catch (TaskCanceledException)
                {
                    resultText = "Ошибка: Таймаут";
                }
                catch
                {
                    resultText = "Ошибка соединения";
                }
            }

            CheckConnectionText.Text = resultText;
            ConnectBtnText.Text = resultText;

            await Task.Delay(3000);

            if (_isConnected)
            {
                ConnectBtnText.Text = backupBtnText;
                TimeText.Visibility = backupBtnVisibility;
            }
            else
            {
                // Туннель кончился, пока шла проверка: на кнопке остался бы её результат.
                RestoreConnectBtnText();
            }
        }

        private void Item_ManipulationDelta(object sender, ManipulationDeltaRoutedEventArgs e)
        {
            var grid = sender as Grid;
            var contentGrid = grid?.FindName("ContentGrid") as Grid;
            var transform = contentGrid?.RenderTransform as TranslateTransform;
            if (transform != null)
            {
                double newX = transform.X + e.Delta.Translation.X;
                if (newX < -60) newX = -60;
                if (newX > 120) newX = 120;
                transform.X = newX;
            }
        }

        private void ContentGrid_Loaded(object sender, RoutedEventArgs e)
        {
            var grid = sender as Grid;
            var transform = grid?.RenderTransform as TranslateTransform;
            if (transform != null)
            {
                transform.X = 0;
            }
        }

        private void Item_ManipulationCompleted(object sender, ManipulationCompletedRoutedEventArgs e)
        {
            var grid = sender as Grid;
            var contentGrid = grid?.FindName("ContentGrid") as Grid;
            var transform = contentGrid?.RenderTransform as TranslateTransform;
            if (transform != null)
            {
                if (transform.X > 60)
                {
                    transform.X = 120;
                }
                else if (transform.X < -30)
                {
                    transform.X = -60;
                }
                else
                {
                    transform.X = 0;

                    var profile = grid.DataContext as VlessProfile;
                    if (profile != null)
                    {
                        profile.IsShareOpen = false;
                    }
                }
            }
        }

        private async void SwipePing_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var profile = button?.Tag as VlessProfile;
            if (profile != null)
            {
                CloseSwipePanel(button);
                await PingServerAsync(profile);
            }
        }

        private void SwipeShare_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var profile = button?.Tag as VlessProfile;
            if (profile != null)
            {
                profile.IsShareOpen = true;
            }
        }

        private async void SwipeDelete_Click(object sender, TappedRoutedEventArgs e)
        {
            var grid = sender as Grid;
            var profile = grid?.Tag as VlessProfile;
            if (profile != null)
            {
                _allProfiles.Remove(profile);
                UpdateGroupedUI();
                await SaveProfilesAsync();
                StatusText.Text = $"Сервер '{profile.Name}' удален.";
                if (_selectedProfile == profile)
                {
                    _selectedProfile = null;
                    StatusText.Text = "Выберите профиль!";
                }
            }
        }

        private void CloseSwipePanel(DependencyObject btn)
        {
            var parentGrid = FindParent<Grid>(btn);
            var contentGrid = parentGrid?.FindName("ContentGrid") as Grid;
            var transform = contentGrid?.RenderTransform as TranslateTransform;
            if (transform != null)
            {
                transform.X = 0;
            }
        }

        private T FindParent<T>(DependencyObject child) where T : DependencyObject
        {
            DependencyObject parentObject = VisualTreeHelper.GetParent(child);
            if (parentObject == null) return null;
            T parent = parentObject as T;
            if (parent != null) return parent;
            return FindParent<T>(parentObject);
        }

        private void ShareUrl_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var profile = button?.DataContext as VlessProfile;
            if (profile != null)
            {
                string url = ReconstructVlessUrl(profile);
                var dp = new DataPackage();
                dp.SetText(url);
                Clipboard.SetContent(dp);
                StatusText.Text = "URL скопирован в буфер!";

                CloseSwipePanel(button);
                profile.IsShareOpen = false;
            }
        }

        private void ShareQr_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var profile = button?.DataContext as VlessProfile;
            if (profile != null)
            {
                string url = ReconstructVlessUrl(profile);
                var dp = new DataPackage();
                dp.SetText(url);
                Clipboard.SetContent(dp);
                StatusText.Text = "QR-Ссылка скопирована!";

                CloseSwipePanel(button);
                profile.IsShareOpen = false;
            }
        }

        private void ShareJson_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var profile = button?.DataContext as VlessProfile;
            if (profile != null)
            {
                string json = ReconstructJson(profile);
                var dp = new DataPackage();
                dp.SetText(json);
                Clipboard.SetContent(dp);
                StatusText.Text = "JSON скопирован в буфер!";

                CloseSwipePanel(button);
                profile.IsShareOpen = false;
            }
        }

        private string ReconstructVlessUrl(VlessProfile p)
        {
            // У AmneziaWG нет ссылочного формата — делимся исходным .conf.
            if (p.IsAmneziaWg) return p.AwgConfig ?? "";
            if (p.IsShadowsocks)
            {
                // SIP002: userinfo = base64url(method:password) без паддинга.
                string userInfo = Convert.ToBase64String(
                        System.Text.Encoding.UTF8.GetBytes($"{p.Method}:{p.Password}"))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');
                // prefix хранится в hex — в ссылку он идёт как percent-encoded UTF-8,
                // ровно так же, как его пишет сам Outline.
                string rawPrefix = VlessProfile.PrefixFromHex(p.SsPrefix);
                string query = string.IsNullOrEmpty(rawPrefix)
                    ? "" : "?prefix=" + Uri.EscapeDataString(rawPrefix);
                return $"ss://{userInfo}@{p.Address}:{p.Port}/{query}#{Uri.EscapeDataString(p.Name)}";
            }
            if (p.IsVmess) return ReconstructVmessUrl(p);
            if (p.IsHysteria2)
            {
                var hq = new List<string>();
                if (!string.IsNullOrEmpty(p.Sni)) hq.Add("sni=" + Uri.EscapeDataString(p.Sni));
                if (!string.IsNullOrEmpty(p.ObfsPassword))
                {
                    hq.Add("obfs=salamander");
                    hq.Add("obfs-password=" + Uri.EscapeDataString(p.ObfsPassword));
                }
                string host = p.Address != null && p.Address.Contains(":") ? "[" + p.Address + "]" : p.Address;
                return $"hysteria2://{Uri.EscapeDataString(p.Password ?? "")}@{host}:{p.Port}/" +
                       (hq.Count > 0 ? "?" + string.Join("&", hq) : "") + $"#{Uri.EscapeDataString(p.Name ?? "")}";
            }
            // Ссылка обязана пережить цикл «поделиться → импортировать обратно»: любое
            // потерянное поле молча меняет профиль. Так терялся flow — профиль с
            // xtls-rprx-vision после реимпорта становился обычным и уходил в MUX-режим
            // вместо DIRECT, то есть вёл себя совсем иначе, чем исходная ссылка.
            var q = new List<string>();
            Action<string, string> add = (k, v) =>
            {
                if (!string.IsNullOrEmpty(v)) q.Add(k + "=" + Uri.EscapeDataString(v));
            };

            add("type", p.Type);
            add("security", p.Security);
            // В ссылках VLESS поле обязательное; шифрование VLESS (mlkem768…) отдаём как есть.
            if (!p.IsTrojan) add("encryption", string.IsNullOrEmpty(p.Encryption) ? "none" : p.Encryption);
            add("sni", p.Sni);
            // PublicKey хранится в обычном base64 (парсер его туда переводит), а в ссылке
            // он должен быть base64url без паддинга — иначе «+» в query другие клиенты
            // прочитают как пробел и ключ развалится.
            add("pbk", string.IsNullOrEmpty(p.PublicKey)
                ? null
                : p.PublicKey.TrimEnd('=').Replace('+', '-').Replace('/', '_'));
            add("sid", p.ShortId);
            add("flow", p.Flow);
            add("path", p.Path);
            add("host", p.Host);
            add("alpn", p.Alpn);
            add("mode", p.Mode);

            if (p.IsTrojan)
                return $"trojan://{Uri.EscapeDataString(p.Password ?? "")}@{p.Address}:{p.Port}?{string.Join("&", q)}"
                     + $"#{Uri.EscapeDataString(p.Name ?? "")}";

            return $"vless://{CanonicalUuid(p.Uuid)}@{p.Address}:{p.Port}?{string.Join("&", q)}"
                 + $"#{Uri.EscapeDataString(p.Name ?? "")}";
        }

        // UUID парсер хранит без дефисов; отдаём в каноническом виде — так его
        // примут и сторонние клиенты.
        private static string CanonicalUuid(string uuid)
        {
            Guid g;
            return Guid.TryParseExact(uuid ?? "", "N", out g) ? g.ToString("D") : uuid;
        }

        // VMess — в формате v2rayN (base64 от JSON): его понимают v2rayN, v2rayNG, Happ,
        // NekoBox и наш же импорт. Поля — те, что читает ParseVmessV2rayN.
        private static string ReconstructVmessUrl(VlessProfile p)
        {
            string sec = (p.Security ?? "").ToLowerInvariant();
            var fields = new List<string>
            {
                JsonField("v", "2"),
                JsonField("ps", p.Name),
                JsonField("add", p.Address),
                JsonField("port", p.Port.ToString()),
                JsonField("id", CanonicalUuid(p.Uuid)),
                JsonField("aid", "0"),
                JsonField("scy", string.IsNullOrEmpty(p.Method) ? "auto" : p.Method),
                JsonField("net", string.IsNullOrEmpty(p.Type) ? "tcp" : p.Type),
                JsonField("type", string.Equals(p.Mode, "multi", StringComparison.OrdinalIgnoreCase) ? "multi" : "none"),
                JsonField("host", p.Host),
                JsonField("path", p.Path),
                JsonField("tls", sec == "tls" || sec == "reality" ? sec : ""),
                JsonField("sni", p.Sni),
                JsonField("alpn", p.Alpn)
            };
            if (sec == "reality")
            {
                fields.Add(JsonField("pbk", string.IsNullOrEmpty(p.PublicKey)
                    ? "" : p.PublicKey.TrimEnd('=').Replace('+', '-').Replace('/', '_')));
                fields.Add(JsonField("sid", p.ShortId));
            }
            string json = "{" + string.Join(",", fields) + "}";
            return "vmess://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json));
        }

        private static string JsonField(string key, string value)
        {
            return "\"" + key + "\":" + Windows.Data.Json.JsonValue.CreateStringValue(value ?? "").Stringify();
        }

        private string ReconstructJson(VlessProfile p)
        {
            if (p.IsAmneziaWg) return p.AwgConfig ?? "";
            if (p.IsShadowsocks)
                return $"{{\n  \"server\": \"{p.Address}\",\n  \"server_port\": {p.Port},\n  \"method\": \"{p.Method}\",\n  \"password\": \"{p.Password}\"\n}}";
            if (p.IsHysteria2)
                return "{\n  " + string.Join(",\n  ", new[]
                {
                    JsonField("protocol", "hysteria2"),
                    JsonField("server", p.Address),
                    "\"port\": " + p.Port,
                    JsonField("password", p.Password),
                    JsonField("sni", p.Sni),
                    JsonField("obfs", string.IsNullOrEmpty(p.ObfsPassword) ? "" : "salamander"),
                    JsonField("obfs_password", p.ObfsPassword)
                }) + "\n}";
            if (p.IsTrojan || p.IsVmess)
            {
                string secret = p.IsTrojan
                    ? JsonField("password", p.Password)
                    : JsonField("uuid", CanonicalUuid(p.Uuid));
                return "{\n  " + string.Join(",\n  ", new[]
                {
                    JsonField("protocol", p.IsTrojan ? "trojan" : "vmess"),
                    JsonField("server", p.Address),
                    "\"port\": " + p.Port,
                    secret,
                    JsonField("type", p.Type),
                    JsonField("security", p.Security),
                    JsonField("sni", p.Sni),
                    JsonField("host", p.Host),
                    JsonField("path", p.Path)
                }) + "\n}";
            }
            return $"{{\n  \"server\": \"{p.Address}\",\n  \"port\": {p.Port},\n  \"uuid\": \"{p.Uuid}\",\n  \"type\": \"{p.Type}\",\n  \"security\": \"{p.Security}\",\n  \"sni\": \"{p.Sni}\",\n  \"public_key\": \"{p.PublicKey}\",\n  \"short_id\": \"{p.ShortId}\""
                 + (string.IsNullOrEmpty(p.Encryption) ? "" : ",\n  " + JsonField("encryption", p.Encryption)) + "\n}";
        }

        private async void InfoLink_Tapped(object sender, TappedRoutedEventArgs e)
        {
            var border = sender as Border;
            var group = border?.DataContext as ProfileGroup;
            if (group != null && !string.IsNullOrEmpty(group.InfoUrl))
            {
                await Windows.System.Launcher.LaunchUriAsync(new Uri(group.InfoUrl));
            }
        }

        private async void TelegramLink_Tapped(object sender, TappedRoutedEventArgs e)
        {
            var border = sender as Border;
            var group = border?.DataContext as ProfileGroup;
            if (group != null && !string.IsNullOrEmpty(group.TelegramUrl))
            {
                await Windows.System.Launcher.LaunchUriAsync(new Uri(group.TelegramUrl));
            }
        }

        private async void UpdateSubscription_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var group = button?.DataContext as ProfileGroup;
            if (group != null)
            {
                await PerformSubscriptionUpdateAsync(group.Key, true);
            }
        }

        // Группы, которые можно перезапросить по их же ключу. Ключ Outline-профилей —
        // сам ssconf://-адрес, а он такой же перевыпускаемый источник, как и подписка.
        // Группу можно перезапросить по требованию пользователя.
        internal static bool IsRefreshableGroup(string group)
        {
            return !string.IsNullOrEmpty(group) &&
                   (group.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                    group.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                    group.StartsWith("ssconf://", StringComparison.OrdinalIgnoreCase) ||
                    group.StartsWith("vpn://", StringComparison.OrdinalIgnoreCase));
        }

        // Группу можно перезапрашивать САМИМ, без участия пользователя.
        // Подписки Amnezia Premium (группа — ссылка vpn://) сюда намеренно не
        // входят: каждый такой запрос идёт к платному API за новым конфигом,
        // и делать это в фоне по таймеру нельзя. Обновляются только по кнопке.
        internal static bool IsAutoRefreshableGroup(string group)
        {
            return IsRefreshableGroup(group) &&
                   !group.StartsWith("vpn://", StringComparison.OrdinalIgnoreCase);
        }

        // interactive — обновление по кнопке: об ошибке говорим окном. Автообновление раз в
        // час только пишет её в журнал, чтобы не всплывать окнами без спроса.
        private async Task PerformSubscriptionUpdateAsync(string url, bool interactive)
        {
            if (!IsRefreshableGroup(url)) return;

            StatusText.Text = "Обновление...";
            try
            {
                var newProfiles = await VlessProfile.ProcessInputAsync(url);
                if (newProfiles.Count > 0)
                {
                    // Своё имя подписки переживает обновление: профили пересоздаются,
                    // и иначе его затёрло бы то, что пришло от сервера.
                    var renamed = _allProfiles.FirstOrDefault(p => p.SubscriptionGroup == url && p.GroupTitleCustom);
                    string customTitle = renamed != null ? renamed.GroupTitle : null;

                    _allProfiles.RemoveAll(p => p.SubscriptionGroup == url);

                    PopulateMetadata(newProfiles, url);
                    if (!string.IsNullOrEmpty(customTitle))
                    {
                        foreach (var p in newProfiles) { p.GroupTitle = customTitle; p.GroupTitleCustom = true; }
                    }
                    ExpandAmneziaRows(newProfiles, url);
                    _allProfiles.AddRange(newProfiles);

                    UpdateGroupedUI();
                    await SaveProfilesAsync();
                    StatusText.Text = $"Подписка успешно обновлена! Найдено {VlessProfile.CountServers(newProfiles)} серверов.";
                }
                else
                {
                    StatusText.Text = "Подписка пуста.";
                }
            }
            catch (Exception ex)
            {
                string details;
                string why = DescribeNetError(ex, out details);
                StatusText.Text = "Ошибка обновления: " + why;
                AppLog.W("[ПОДПИСКА] Обновление «" + HostOf(url) + "»" + (interactive ? "" : " (авто)") + ": ошибка: " + details);
                if (interactive) await ShowImportErrorAsync("Не удалось обновить подписку", why);
            }
        }

        private async Task CheckAndAutoUpdateSubscriptionsAsync()
        {
            var subscriptionsToUpdate = _allProfiles
                .Where(p => IsAutoRefreshableGroup(p.SubscriptionGroup))
                .GroupBy(p => p.SubscriptionGroup)
                .Where(g => (DateTime.Now - g.First().LastUpdated).TotalHours >= 1)
                .Select(g => g.Key)
                .ToList();

            if (subscriptionsToUpdate.Count > 0)
            {
                System.Diagnostics.Debug.WriteLine($"[AUTO-UPDATE] Запуск автообновления: {subscriptionsToUpdate.Count}");
                foreach (var url in subscriptionsToUpdate)
                {
                    await PerformSubscriptionUpdateAsync(url, false);
                }
            }
        }

        // Amnezia Premium выдаёт ОДИН активный конфиг на устройство, поэтому
        // страна тут не «ещё один сервер в списке», а переключатель: новый
        // запрос к шлюзу отзывает прежний конфиг. Ровно так же это устроено
        // в официальном клиенте, где страны показаны радиокнопками.
        private async void PickAmneziaCountry_Click(object sender, RoutedEventArgs e)
        {
            var group = (sender as Button)?.DataContext as ProfileGroup;
            if (group == null) return;

            var current = _allProfiles.FirstOrDefault(p => p.SubscriptionGroup == group.Key);
            if (current == null) return;

            var countries = AmneziaApi.DeserializeCountries(current.AmneziaCountries);
            if (countries.Count == 0)
            {
                StatusText.Text = "Шлюз не прислал список стран — обновите подписку.";
                await new ContentDialog
                {
                    Title = "Список стран пуст",
                    Content = "Шлюз Amnezia не прислал available_countries. Нажмите «обновить» у подписки и попробуйте снова.",
                    PrimaryButtonText = "Понятно"
                }.ShowAsync();
                return;
            }

            var list = new ListView
            {
                SelectionMode = ListViewSelectionMode.Single,
                ItemsSource = countries,
                Height = 320
            };
            var preselected = countries.FirstOrDefault(c =>
                string.Equals(c.Code, current.AmneziaCountryCode, StringComparison.OrdinalIgnoreCase));
            if (preselected != null) list.SelectedItem = preselected;

            var dialog = new ContentDialog
            {
                Title = "Страна подключения",
                Content = list,
                PrimaryButtonText = "Переключить",
                SecondaryButtonText = "Отмена",
                DefaultButton = ContentDialogButton.Secondary
            };
            if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

            var chosen = list.SelectedItem as AmneziaApi.Country;
            if (chosen == null) return;

            var sub = AmneziaLink.TryGetApiSubscription(group.Key);
            if (sub == null)
            {
                StatusText.Text = "Не удалось прочитать ключ подписки из ссылки.";
                return;
            }

            sub.ServerCountryCode = chosen.Code;

            // Протокол должен быть из числа доступных именно в этой стране.
            // Если их несколько — спрашиваем, иначе VLESS невозможно было бы
            // выбрать вообще: awg есть почти везде и всегда побеждал бы сам.
            if (chosen.Protocols.Count > 1)
            {
                var protoList = new ListView
                {
                    SelectionMode = ListViewSelectionMode.Single,
                    ItemsSource = chosen.Protocols.Select(p => p.ToUpperInvariant()).ToList()
                };
                string currentProto = (current.AmneziaProtocol ?? "").ToUpperInvariant();
                var preProto = chosen.Protocols.Select(p => p.ToUpperInvariant())
                                               .FirstOrDefault(p => p == currentProto);
                protoList.SelectedItem = preProto ?? chosen.Protocols[0].ToUpperInvariant();

                var protoDialog = new ContentDialog
                {
                    Title = $"Протокол · {chosen.Name}",
                    Content = protoList,
                    PrimaryButtonText = "Выбрать",
                    SecondaryButtonText = "Отмена",
                    DefaultButton = ContentDialogButton.Primary
                };
                if (await protoDialog.ShowAsync() != ContentDialogResult.Primary) return;

                string pickedProto = protoList.SelectedItem as string;
                sub.ServiceProtocol = chosen.Protocols.FirstOrDefault(p =>
                    string.Equals(p, pickedProto, StringComparison.OrdinalIgnoreCase)) ?? chosen.Protocols[0];
            }
            else if (chosen.Protocols.Count == 1)
            {
                sub.ServiceProtocol = chosen.Protocols[0];
            }

            // Ничего не меняется — не тратим запрос к платному API.
            if (string.Equals(chosen.Code, current.AmneziaCountryCode, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(sub.ServiceProtocol, current.AmneziaProtocol, StringComparison.OrdinalIgnoreCase))
            {
                StatusText.Text = "Эта страна и протокол уже выбраны.";
                return;
            }

            AmneziaApi.ClearLog();
            AmneziaApi.Log($"Пользователь выбрал: страна {chosen.Code}/{chosen.Name}, " +
                           $"протоколы страны [{(chosen.Protocols.Count == 0 ? "список пуст" : string.Join(", ", chosen.Protocols))}], " +
                           $"запрашиваем протокол {sub.ServiceProtocol}. Было: {current.AmneziaCountryCode}/{current.AmneziaProtocol}.");

            StatusText.Text = $"Переключаем на {chosen.Name} ({sub.ServiceProtocol})...";
            try
            {
                var fetched = await AmneziaApi.FetchAsync(sub, group.Key);
                if (fetched.Count == 0)
                {
                    StatusText.Text = "Шлюз не выдал конфиг для этой страны.";
                    return;
                }

                var renamed = _allProfiles.FirstOrDefault(p => p.SubscriptionGroup == group.Key && p.GroupTitleCustom);
                string customTitle = renamed != null ? renamed.GroupTitle : null;

                _allProfiles.RemoveAll(p => p.SubscriptionGroup == group.Key);
                foreach (var p in fetched)
                {
                    p.LastUpdated = DateTime.Now;
                    if (!string.IsNullOrEmpty(customTitle)) { p.GroupTitle = customTitle; p.GroupTitleCustom = true; }
                }
                _allProfiles.AddRange(fetched);

                _selectedProfile = null;
                UpdateGroupedUI();
                await SaveProfilesAsync();

                // Выданный узел может быть недоступен из нашей сети — у Amnezia
                // это обычное дело для части стран. Проверяем сразу: иначе
                // единственным признаком была бы неудача подключения через
                // восемь секунд таймаута на каждое соединение.
                var issued = fetched[0];
                StatusText.Text = $"Проверяем {issued.Address}...";
                await PingServerAsync(issued);

                string ping = issued.CleanPingText ?? "";
                if (ping.StartsWith("Таймаут") || ping.StartsWith("Ошибка"))
                {
                    StatusText.Text = $"{chosen.Name}: сервер недоступен.";
                    AmneziaApi.Log($"  выданный узел {issued.Address}:{issued.Port} не отвечает ({ping}).");
                    await new ContentDialog
                    {
                        Title = "Сервер не отвечает",
                        Content = $"Страна переключена на {chosen.Name}, конфиг получен, но узел " +
                                  $"{issued.Address}:{issued.Port} не отвечает на подключение.\n\n" +
                                  "Скорее всего он заблокирован в вашей сети. Попробуйте другую страну " +
                                  "или другой протокол для этой же страны.",
                        PrimaryButtonText = "Понятно"
                    }.ShowAsync();
                }
                else
                {
                    StatusText.Text = $"Страна переключена: {chosen.Name} ({ping})";
                }
            }
            catch (AmneziaApi.UnsupportedConfigException ex)
            {
                StatusText.Text = "Конфиг получен, но не разобран.";
                await ShowUnsupportedConfigAsync(ex);
            }
            catch (Exception ex)
            {
                StatusText.Text = "Не удалось переключить страну.";
                await ShowAmneziaErrorAsync(ex);
            }
        }

        // Любая неудача с API Amnezia показывается вместе с полным логом обмена
        // и кладёт его в буфер: без этого причина отказа оставалась невидимой.
        private async Task ShowAmneziaErrorAsync(Exception ex)
        {
            string log = AmneziaApi.GetLog();

            var logBox = new TextBox
            {
                Text = log,
                IsReadOnly = true,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.NoWrap,
                Height = 260,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 10
            };

            var panel = new StackPanel();
            panel.Children.Add(new TextBlock
            {
                Text = ex.Message,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            });
            panel.Children.Add(new TextBlock
            {
                Text = "Лог обмена скопирован в буфер обмена.",
                TextWrapping = TextWrapping.Wrap,
                FontSize = 11,
                Margin = new Thickness(0, 0, 0, 8)
            });
            panel.Children.Add(logBox);

            try
            {
                var data = new Windows.ApplicationModel.DataTransfer.DataPackage();
                data.SetText(log);
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(data);
            }
            catch (Exception clip)
            {
                System.Diagnostics.Debug.WriteLine($"[AMNEZIA API] Буфер обмена недоступен: {clip.Message}");
            }

            await new ContentDialog
            {
                Title = "Ошибка Amnezia API",
                Content = panel,
                PrimaryButtonText = "Понятно"
            }.ShowAsync();
        }

        // Шлюз выдал конфиг протокола, который мы ещё не разбираем. Показываем
        // обезличенную структуру ответа и кладём её в буфер: по ней дописывается
        // разбор, а ключи и адреса из неё уже вычищены.
        private async Task ShowUnsupportedConfigAsync(AmneziaApi.UnsupportedConfigException ex)
        {
            var text = new TextBox
            {
                Text = ex.Dump,
                IsReadOnly = true,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.NoWrap,
                Height = 300,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11
            };

            var panel = new StackPanel();
            panel.Children.Add(new TextBlock
            {
                Text = ex.Message + "\n\nСтруктура ответа скопирована в буфер обмена — ключи и адреса из неё убраны.",
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            });
            panel.Children.Add(text);

            try
            {
                var data = new Windows.ApplicationModel.DataTransfer.DataPackage();
                data.SetText(ex.Dump);
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(data);
            }
            catch (Exception clip)
            {
                System.Diagnostics.Debug.WriteLine($"[AMNEZIA API] Буфер обмена недоступен: {clip.Message}");
            }

            System.Diagnostics.Debug.WriteLine("[AMNEZIA API] Структура неразобранного конфига:\n" + ex.Dump);

            await new ContentDialog
            {
                Title = "Протокол пока не поддержан",
                Content = panel,
                PrimaryButtonText = "Понятно"
            }.ShowAsync();
        }

        private async void RenameSubscription_Click(object sender, RoutedEventArgs e)
        {
            var group = (sender as Button)?.DataContext as ProfileGroup;
            if (group == null) return;

            var input = new TextBox
            {
                Text = group.Title,
                PlaceholderText = "Имя подписки",
                AcceptsReturn = false,
                SelectionStart = 0,
                SelectionLength = group.Title != null ? group.Title.Length : 0
            };

            var dialog = new ContentDialog
            {
                Title = "Переименовать подписку",
                Content = input,
                PrimaryButtonText = "Сохранить",
                SecondaryButtonText = "Отмена"
            };

            if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

            string name = (input.Text ?? "").Trim();
            // Пустое имя не ошибка: это возврат к имени по умолчанию, которое
            // выводится из ссылки. Иначе стереть своё имя было бы нечем.
            foreach (var p in _allProfiles.Where(p => p.SubscriptionGroup == group.Key))
            {
                p.GroupTitle = name;
                p.GroupTitleCustom = !string.IsNullOrEmpty(name);
            }

            UpdateGroupedUI();
            await SaveProfilesAsync();
            StatusText.Text = string.IsNullOrEmpty(name) ? "Имя подписки сброшено." : $"Подписка переименована: {name}";
        }

        private async void DeleteSubscription_Click(object sender, RoutedEventArgs e)
        {
            var menuItem = sender as Button;
            var group = menuItem?.DataContext as ProfileGroup;
            if (group == null) return;

            int count = _allProfiles.Count(p => p.SubscriptionGroup == group.Key && !p.IsSeparator);
            var dialog = new ContentDialog
            {
                Title = "Удалить подписку?",
                Content = $"«{group.Title}» и все серверы из неё ({count} шт.) будут удалены. Отменить это будет нельзя.",
                PrimaryButtonText = "Удалить",
                SecondaryButtonText = "Отмена",
                DefaultButton = ContentDialogButton.Secondary
            };

            if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

            _allProfiles.RemoveAll(p => p.SubscriptionGroup == group.Key);
            UpdateGroupedUI();
            await SaveProfilesAsync();
            StatusText.Text = "Подписка удалена.";
            _selectedProfile = null;
        }

        private async void PingGroup_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var group = button?.DataContext as ProfileGroup;
            if (group != null)
            {
                // В подписке Amnezia проверяемы только выданные vless-узлы:
                // у невыданных строк адреса ещё нет, а awg работает по UDP.
                // Считаем их отдельно, чтобы итог не выглядел так, будто
                // проверили всё и всё молчит.
                int checkedCount = 0, skipped = 0;
                StatusText.Text = "Пингуем...";
                // Все разом в очередь: PingGate пропускает по PingParallel замеров, и группа
                // из 40 серверов проверяется за ~10 кругов, а не за 40.
                var pings = new List<Task>();
                foreach (var profile in group)
                {
                    if (profile.IsSeparator) continue;
                    bool measurable = !profile.AmneziaNotIssued && !profile.IsAmneziaWg
                                      && !string.IsNullOrEmpty(profile.Address) && profile.Port > 0;
                    pings.Add(PingServerAsync(profile));
                    if (measurable) checkedCount++; else skipped++;
                }
                await Task.WhenAll(pings);
                // Пробы xhttp/gRPC оставляют в процессе приложения общие H2-туннели — закрываем,
                // если сейчас не идёт другой замер.
                if (PingGate.CurrentCount == PingParallel) VlessVpnTask.RealDelayProbe.Cleanup();
                StatusText.Text = skipped > 0
                    ? $"Проверено серверов: {checkedCount}. Пропущено (нет адреса или WireGuard): {skipped}."
                    : "Пинг группы завершен.";
            }
        }

        private void UpdateGroupedUI()
        {
            _groupedProfiles.Clear();
            var groups = _allProfiles
                .GroupBy(p => p.SubscriptionGroup)
                .OrderBy(g => g.Key == "Ручной импорт" || g.Key == "Импорт из буфера" ? 1 : 0)
                .Select(g =>
                {
                    var pg = new ProfileGroup { Key = g.Key };
                    if (_groupExpansionStates.TryGetValue(g.Key, out bool isExpanded))
                    {
                        pg.IsExpanded = isExpanded;
                    }
                    else
                    {
                        pg.IsExpanded = true;
                    }
                    pg.SetAllItems(g);
                    return pg;
                });

            foreach (var g in groups)
            {
                _groupedProfiles.Add(g);
            }

            UpdateHideAllButtonVisibility();
        }

        // Список живёт в одном файле. Пишется он через FileIO: поток, который выдаёт
        // OpenStreamForWriteAsync, дописывает файл уже после Dispose, и если телефон
        // усыплял приложение сразу после импорта, запись не доходила — подписка была в
        // списке до перезапуска и пропадала после него.
        private const string ProfilesFile = "profiles.json";

        private readonly System.Threading.SemaphoreSlim _saveLock = new System.Threading.SemaphoreSlim(1, 1);

        private static string SerializeProfiles(List<VlessProfile> profiles)
        {
            using (var ms = new MemoryStream())
            {
                new DataContractJsonSerializer(typeof(List<VlessProfile>)).WriteObject(ms, profiles);
                return Encoding.UTF8.GetString(ms.ToArray(), 0, (int)ms.Length);
            }
        }

        private async Task SaveProfilesAsync()
        {
            await _saveLock.WaitAsync();
            try
            {
                string json = SerializeProfiles(_allProfiles);
                var folder = Windows.Storage.ApplicationData.Current.LocalFolder;

                var file = await folder.CreateFileAsync(ProfilesFile, Windows.Storage.CreationCollisionOption.ReplaceExisting);

                // Байтами, а не текстом: WriteTextAsync ставит в начало метку порядка
                // байтов, а разборщик JSON о неё спотыкается — файл, записанный этой
                // версией, не прочитала бы ни одна прежняя.
                await Windows.Storage.FileIO.WriteBytesAsync(file, Encoding.UTF8.GetBytes(json));

                // Записанное перечитывается: «сохранил» без проверки уже один раз означало
                // пустой список после перезапуска, и в журнале это выглядело как успех.
                ulong written = (await file.GetBasicPropertiesAsync()).Size;
                AppLog.W($"[ПРОФИЛИ] Сохранено: {_allProfiles.Count} шт., на диске {written} байт.");
            }
            catch (Exception ex)
            {
                AppLog.W("[ПРОФИЛИ] СОХРАНИТЬ НЕ УДАЛОСЬ: " + ex);
            }
            finally
            {
                _saveLock.Release();
            }
        }

        // Возвращает null, если файла нет или он не читается.
        private static async Task<List<VlessProfile>> TryReadProfilesFileAsync(string name)
        {
            try
            {
                var file = await Windows.Storage.ApplicationData.Current.LocalFolder.GetFileAsync(name);

                // Через FileIO, а не через поток: файл могли положить с меткой порядка
                // байтов, и разборщик JSON споткнулся бы о неё на первом же символе.
                string text = await Windows.Storage.FileIO.ReadTextAsync(file);
                text = text.TrimStart('﻿');
                using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(text)))
                {
                    var serializer = new DataContractJsonSerializer(typeof(List<VlessProfile>));
                    return (List<VlessProfile>)serializer.ReadObject(ms) ?? new List<VlessProfile>();
                }
            }
            catch (Exception ex)
            {
                AppLog.W($"[ПРОФИЛИ] {name} не прочитан: {ex.Message}");
                return null;
            }
        }

        private async Task LoadProfilesAsync()
        {
            try
            {
                var list = await TryReadProfilesFileAsync(ProfilesFile);

                {
                    _allProfiles.Clear();
                    if (list != null)
                    {
                        _allProfiles.AddRange(list);
                    }
                    AppLog.W($"[ПРОФИЛИ] Загружено при старте: {_allProfiles.Count} шт.");

                    // REALITY без SNI не поднимется никогда: сервер не отвечает на
                    // такой ClientHello. Конфиги, сохранённые до исправления разбора,
                    // возвращаем в состояние «не выдан», чтобы их можно было
                    // перезапросить нажатием, а не гадать, почему нет соединения.
                    foreach (var p in _allProfiles)
                    {
                        if (p.IsAmneziaRow && !p.AmneziaNotIssued &&
                            string.Equals(p.Security, "reality", StringComparison.OrdinalIgnoreCase) &&
                            string.IsNullOrEmpty(p.Sni))
                        {
                            System.Diagnostics.Debug.WriteLine(
                                $"[LOAD] {p.Name}: конфиг REALITY без SNI — помечен как невыданный, нужен перезапрос.");
                            p.AmneziaNotIssued = true;
                            p.Address = "";
                            p.CleanPingText = "";
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.W("[ПРОФИЛИ] ЗАГРУЗКА СОРВАЛАСЬ: " + ex);
            }

            var localSettings = Windows.Storage.ApplicationData.Current.LocalSettings;
            string lastAddress = localSettings.Values["v_LastSelectedAddress"] as string;
            int? lastPort = localSettings.Values["v_LastSelectedPort"] as int?;

            UpdateGroupedUI();

            if (!string.IsNullOrEmpty(lastAddress) && lastPort.HasValue)
            {
                _selectedProfile = _allProfiles.FirstOrDefault(p => !p.IsSeparator && p.Address == lastAddress && p.Port == lastPort.Value);
                if (_selectedProfile != null)
                {
                    _selectedProfile.IsSelected = true;
                    StatusText.Text = $"Выбран: {_selectedProfile.Name}";
                }
            }

            RestorePendingSelection();
        }

        private async System.Threading.Tasks.Task PingServerAsync(VlessProfile profile)
        {
            if (profile == null || profile.IsSeparator) return;   // разделитель — не сервер
            // AmneziaWG работает по UDP, и точка входа лежит внутри конфига
            // WireGuard, а не в Address. TCP-проба тут бессмысленна: HostName
            // с пустым адресом бросала исключение, и пользователь видел
            // «Ошибка … hostname» — будто конфиг не выдали, хотя он уже сохранён.
            // Строка страны без выданного конфига адреса ещё не имеет: шлюз
            // отдаёт конфиги по одному, и узнать узел заранее нельзя. Проверять
            // такую строку нечего — помечаем, а не пробуем подключиться.
            if (profile.AmneziaNotIssued)
            {
                profile.CleanPingText = "Не выдан";
                return;
            }
            if (profile.IsAmneziaWg)
            {
                profile.CleanPingText = "WireGuard";
                return;
            }
            if (string.IsNullOrEmpty(profile.Address) || profile.Port <= 0)
            {
                profile.CleanPingText = "Нет адреса";
                return;
            }

            // Настоящий пинг («real delay», как в Happ): полное подключение через профиль —
            // TLS/REALITY, транспорт, протокол, для Hysteria 2 — QUIC — и запрос generate_204;
            // число — время до ответа. Прежний замер TCP-рукопожатия с портом сервера не
            // проверял ни ключи, ни протокол и не годился для QUIC. Проба идёт мимо туннеля,
            // поэтому работает и при включённом VPN. Тяжёлая криптография (REALITY, ML-KEM)
            // — в пуле потоков, не в потоке интерфейса.
            profile.CleanPingText = "Проверка...";
            var settings = VpnManager.SettingsFor(profile);
            await PingGate.WaitAsync();
            try
            {
                int ms = await Task.Run(() => VlessVpnTask.RealDelayProbe.MeasureAsync(settings, PingTimeoutMs).AsTask());
                profile.CleanPingText = ms >= 0 ? $"{ms} мс"
                    : ms == VlessVpnTask.RealDelayProbe.Timeout ? "Таймаут (🔴)"
                    : ms == VlessVpnTask.RealDelayProbe.Unsupported ? "WireGuard"
                    : "Ошибка (🔴)";
            }
            catch (Exception)
            {
                profile.CleanPingText = "Ошибка (🔴)";
            }
            finally
            {
                PingGate.Release();
            }
        }

        // Сколько серверов проверяем одновременно: каждый замер — свои рукопожатия TLS/REALITY,
        // и на одноядерной по сути Lumia больше четырёх разом только удлиняют все замеры.
        private const int PingParallel = 4;
        private const int PingTimeoutMs = 8000;
        private static readonly System.Threading.SemaphoreSlim PingGate =
            new System.Threading.SemaphoreSlim(PingParallel, PingParallel);

        // На Lumia с 1 ГБ ОЗУ интерфейс иногда «двоится»: поверх экрана остаются копии прошлых
        // кадров со сдвигом (после прокрутки, свайпа строки, анимации окна). Причина — фон окна
        // держался только на полноэкранных градиентах, а W10M растеризует градиент в отдельную
        // текстуру; когда видеопамяти (она общая с ОЗУ) не хватает, текстура не отрисовывается
        // и в кадре остаётся дыра со старым содержимым. Сплошной цвет рисуется без текстуры,
        // поэтому под градиентами теперь всегда сплошной фон (Page и Frame), а на устройствах
        // с малым лимитом памяти градиенты заменяются сплошным цветом совсем — их разница
        // (#090D1C → #12172B) на глаз почти не видна, зато минус две текстуры по ~3.7 МБ.
        private const ulong LowMemoryLimitBytes = 512UL * 1024 * 1024; // 1 ГБ ОЗУ → лимит ~390 МБ

        private void ApplyLowMemoryVisuals()
        {
            ulong limit = 0;
            try { limit = Windows.System.MemoryManager.AppMemoryUsageLimit; } catch { }
            bool low = limit > 0 && limit < LowMemoryLimitBytes;
            AppLog.W($"[UI] Лимит памяти приложения: {limit / (1024 * 1024)} МБ" +
                     (low ? " — мало, градиенты фона заменены сплошным цветом." : "."));
            if (!low) return;

            var solid = new SolidColorBrush(Color.FromArgb(0xFF, 0x0D, 0x12, 0x23)); // середина градиента
            PageRoot.Background = solid;
            AboutPageGrid.Background = solid;
        }

        private bool _initingSettings;

        private void SettingsBtn_Click(object sender, RoutedEventArgs e)
        {
            // Отражаем сохранённое состояние, не вызывая запись обратно (Toggled сработает
            // и при программной установке IsOn — поэтому ставим флаг инициализации).
            _initingSettings = true;
            try
            {
                var v = Windows.Storage.ApplicationData.Current.LocalSettings.Values;
                PreferChaChaToggle.IsOn = (v["v_PreferChaCha"] as bool?) ?? false;
                FragmentToggle.IsOn = (v["v_FragmentOnCellular"] as bool?) ?? true;
                BypassToggle.IsOn = (v["v_BypassEnabled"] as bool?) ?? true;
                VerboseLogToggle.IsOn = (v["v_DebugLog"] as bool?) ?? false;
            }
            catch { }
            _initingSettings = false;
            AboutPageGrid.Visibility = Visibility.Visible;
        }

        // Подробный (пакетный) журнал. По умолчанию выключен — на слабых телефонах он резал
        // скорость. Туннель читает v_DebugLog при старте процесса (FileLog), применяется на
        // следующем подключении. Важные строки пишутся всегда, независимо от этого флага.
        private void VerboseLogToggle_Toggled(object sender, RoutedEventArgs e)
        {
            if (_initingSettings) return;
            try
            {
                Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_DebugLog"] = VerboseLogToggle.IsOn;
            }
            catch { }
        }

        // Предпочтение ChaCha20 в REALITY. Туннель (отдельный процесс) читает v_PreferChaCha
        // из общих настроек пакета при построении ClientHello — см. RealityTls13Stream.
        private void PreferChaChaToggle_Toggled(object sender, RoutedEventArgs e)
        {
            if (_initingSettings) return;
            try
            {
                Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_PreferChaCha"] = PreferChaChaToggle.IsOn;
            }
            catch { }
        }

        // Нарезка ClientHello в мобильной сети (VlessConnection.FragmentPlanFor). По умолчанию
        // включена; туннель читает v_FragmentOnCellular один раз за процесс.
        private void FragmentToggle_Toggled(object sender, RoutedEventArgs e)
        {
            if (_initingSettings) return;
            try
            {
                Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_FragmentOnCellular"] = FragmentToggle.IsOn;
            }
            catch { }
        }

        // Российские сервисы мимо VPN (BypassRules в туннеле). По умолчанию включено.
        private void BypassToggle_Toggled(object sender, RoutedEventArgs e)
        {
            if (_initingSettings) return;
            try
            {
                Windows.Storage.ApplicationData.Current.LocalSettings.Values["v_BypassEnabled"] = BypassToggle.IsOn;
            }
            catch { }
        }

        private void AboutBackBtn_Click(object sender, RoutedEventArgs e)
        {
            AboutPageGrid.Visibility = Visibility.Collapsed;
        }

        // ===================== отправка журналов =====================

        private List<Windows.Storage.StorageFile> _logFilesToShare;

        // Разбирать «не подключается» без журналов нечем: applog.txt — что решило
        // приложение при импорте и подключении, vpnlog.txt — что делал туннель.
        private async void ShareLogBtn_Click(object sender, RoutedEventArgs e)
        {
            var files = await CollectLogFilesAsync();
            if (files.Count == 0)
            {
                ShareLogHint.Text = "Журнал пуст. Попробуйте подключиться к серверу и повторите отправку.";
                return;
            }

            _logFilesToShare = files;
            var names = new List<string>();
            foreach (var f in files) names.Add(f.Name);
            ShareLogHint.Text = "Отправляются файлы: " + string.Join(", ", names) + ".";

            var dtm = DataTransferManager.GetForCurrentView();
            dtm.DataRequested -= OnLogShareRequested;
            dtm.DataRequested += OnLogShareRequested;
            try
            {
                DataTransferManager.ShowShareUI();
            }
            catch (Exception ex)
            {
                ShareLogHint.Text = "Не удалось открыть окно отправки: " + ex.Message;
            }
        }

        private void OnLogShareRequested(DataTransferManager sender, DataRequestedEventArgs args)
        {
            var files = _logFilesToShare;
            if (files == null || files.Count == 0)
            {
                args.Request.FailWithDisplayText("Журнал пуст.");
                return;
            }
            var data = args.Request.Data;
            data.Properties.Title = "Журнал MetroBox";
            data.Properties.Description = AppLog.EnvironmentInfo();
            data.SetStorageItems(files);
        }

        private static async Task<List<Windows.Storage.StorageFile>> CollectLogFilesAsync()
        {
            var names = new[] { AppLog.LogFileName, "vpnlog.txt", "vpnlog.prev.txt", AmneziaApi.LogFileName };
            var folder = Windows.Storage.ApplicationData.Current.LocalFolder;
            var result = new List<Windows.Storage.StorageFile>();
            foreach (var name in names)
            {
                try
                {
                    var file = await folder.TryGetItemAsync(name) as Windows.Storage.StorageFile;
                    if (file == null) continue;
                    var props = await file.GetBasicPropertiesAsync();
                    if (props.Size > 0) result.Add(file);   // пустые файлы получателю не нужны
                }
                catch { /* один недоступный файл не должен ломать отправку остальных */ }
            }
            return result;
        }
    }
}