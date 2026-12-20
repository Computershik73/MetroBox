using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using Windows.Networking.Vpn;
using Windows.ApplicationModel;
using VlessVpnTask;

namespace VlessApp
{
    public class VpnManager
    {
        public const string ProfileName = "VLESS Client";

        public async Task ConnectVlessAsync(VlessProfile p)
        {
            WriteSettings(p);

            var mine = await FindOwnProfileAsync();
            if (mine == null)
            {
                AppLog.W("  ОТКАЗ: VPN-профиль «" + ProfileName + "» не найден в системе");
                throw new Exception("VPN-профиль не найден в системе.");
            }

            Debug.WriteLine($"[PROFILE] Использую существующий профиль '{mine.ProfileName}'.");
            try
            {
                var agent = new VpnManagementAgent();
                var dStatus = await agent.DisconnectProfileAsync(mine);
                Debug.WriteLine($"[PROFILE] Pre-connect Disconnect => {dStatus}");
                AppLog.W("  предварительное отключение профиля: " + dStatus);
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[PROFILE] Disconnect ignored: {ex.Message}");
                AppLog.W("  предварительное отключение не удалось (не помеха): " + ex.Message);
            }

            await Task.Delay(1000);

            try
            {
                var agent = new VpnManagementAgent();
                var st = await agent.ConnectProfileAsync(mine);
                Debug.WriteLine($"[PROFILE] Connect existing => {st}");
                // Ответ системы виден только здесь: без него «ничего не происходит»
                // после нажатия остаётся без объяснения.
                AppLog.W("  система вернула на подключение профиля: " + st);
                if (st != VpnManagementErrorStatus.Ok)
                    throw new Exception($"Ошибка подключения: {st}");
            }
            catch (Exception ex)
            {
                AppLog.W("  ОТКАЗ при запуске профиля: " + ex.Message);
                throw new Exception($"Ошибка запуска профиля: {ex.Message}");
            }
        }

        public async Task DisconnectAsync()
        {
            try
            {
                var agent = new VpnManagementAgent();
                var mine = await FindOwnProfileAsync();
                if (mine != null)
                {
                    await agent.DisconnectProfileAsync(mine);
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[PROFILE] Disconnect failed: {ex.Message}");
            }
        }

        public async Task<bool> HasProfileAsync()
        {
            return (await FindOwnProfileAsync()) != null;
        }

        public void WriteSettings(VlessProfile p)
        {
            var s = Windows.Storage.ApplicationData.Current.LocalSettings.Values;
            foreach (var kv in SettingsFor(p)) s[kv.Key] = kv.Value;
            // Подробный журнал БОЛЬШЕ НЕ включаем принудительно: на слабых телефонах (Lumia 650)
            // построение строки на каждый пакет в потоке данных заметно резало скорость. Значение
            // задаёт пользователь тумблером в настройках (по умолчанию выкл); важные строки
            // (FileLog.Important — этапы подключения) пишутся всегда. Ключ здесь не трогаем, чтобы
            // не перетирать выбор пользователя.
        }

        // Ключи v_* профиля: туннель читает их из LocalSettings, настоящий пинг
        // (VlessVpnTask.RealDelayProbe) получает тот же набор для любого профиля списка.
        public static Dictionary<string, object> SettingsFor(VlessProfile p)
        {
            var s = new Dictionary<string, object>();
            // Имя нужно фоновой задаче только для живой плитки — на подключение не влияет.
            s["v_Name"] = p.Name ?? "";
            s["v_Address"] = p.Address ?? "";
            s["v_Port"] = p.Port;
            s["v_Uuid"] = p.Uuid ?? "";
            s["v_Type"] = p.Type ?? "tcp";
            s["v_Security"] = p.Security ?? "reality";
            s["v_Sni"] = p.Sni ?? "";
            s["v_PublicKey"] = p.PublicKey ?? "";
            s["v_ShortId"] = p.ShortId ?? "";
            s["v_Path"] = p.Path ?? "";
            s["v_Host"] = p.Host ?? "";
            s["v_Flow"] = p.Flow ?? "";
            s["v_Alpn"] = p.Alpn ?? "";
            s["v_XhttpMode"] = p.Mode ?? "stream-one";
            // Второе звено цепочки Amnezia: реле доводит только до этого узла,
            // а он проверяет уже свои ключи REALITY — поэтому нужны все параметры,
            // а не только адрес.
            s["v_ChainExitHost"] = p.AmneziaExitHost ?? "";
            s["v_ChainExitPort"] = p.AmneziaExitPort;
            s["v_ChainExitUuid"] = p.AmneziaExitUuid ?? "";
            s["v_ChainExitPublicKey"] = p.AmneziaExitPublicKey ?? "";
            s["v_ChainExitSni"] = p.AmneziaExitSni ?? "";
            s["v_ChainExitShortId"] = p.AmneziaExitShortId ?? "";
            s["v_ChainExitFlow"] = p.AmneziaExitFlow ?? "";
            s["v_AwgConfig"] = p.IsAmneziaWg ? (p.AwgConfig ?? "") : "";
            // Shadowsocks/Outline: без этих трёх ключей фоновая задача не знает ни шифра,
            // ни пароля — профиль импортировался бы, но соединение не поднималось.
            s["v_SsMethod"] = p.IsShadowsocks ? (p.Method ?? "") : "";
            // Пароль нужен и Trojan (хеш SHA-224 от него — его «ключ»), ключ прежний.
            s["v_SsPassword"] = (p.IsShadowsocks || p.IsTrojan || p.IsHysteria2) ? (p.Password ?? "") : "";
            s["v_ObfsPassword"] = p.IsHysteria2 ? (p.ObfsPassword ?? "") : "";
            // Протокол поверх транспорта: "" — VLESS, "trojan", "vmess" (см. VlessConfig.Protocol).
            s["v_Protocol"] = p.Protocol ?? "";
            s["v_VlessEncryption"] = p.HasVlessEncryption ? p.Encryption : "";
            // Нарезка ClientHello, заданная подпиской (см. VlessProfile.FragmentPackets).
            s["v_FragPackets"] = p.FragmentPackets ?? "";
            s["v_FragLength"] = p.FragmentLength ?? "";
            s["v_FragInterval"] = p.FragmentInterval ?? "";
            // Правила подписки «мимо VPN» (к встроенному списку российских сервисов).
            s["v_BypassDomains"] = p.DirectRules ?? "";
            s["v_SsPrefix"] = p.IsShadowsocks ? (p.SsPrefix ?? "") : "";
            // Адрес TUN-интерфейса, по которому интерфейс понимает, что туннель поднят.
            s["v_TunIp"] = p.IsAmneziaWg ? (AwgAddressOf(p.AwgConfig) ?? "") : "11.16.1.1";
            return s;
        }

        // Первый IPv4 из строки Address в [Interface] — им поднимается TUN у AmneziaWG.
        private static string AwgAddressOf(string conf)
        {
            if (string.IsNullOrEmpty(conf)) return null;
            foreach (var rawLine in conf.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string line = rawLine.Trim();
                if (!line.StartsWith("Address", StringComparison.OrdinalIgnoreCase)) continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                foreach (var part in line.Substring(eq + 1).Split(','))
                {
                    string ip = part.Split('/')[0].Trim();
                    if (ip.Length > 0 && ip.IndexOf(':') < 0) return ip;
                }
            }
            return null;
        }

        // Первый из наших профилей — для тех мест, которым нужен «какой-нибудь наш»: есть
        // ли профиль вообще, и запасной опрос состояния, когда замок туннеля не читается.
        public async Task<IVpnProfile> FindOwnProfileAsync()
        {
            var all = await FindOwnProfilesAsync();
            return all.Count > 0 ? all[0] : null;
        }

        // Последняя записанная ошибка перечисления профилей. Опрос состояния идёт раз в
        // секунду, и одна и та же ошибка, записанная на каждом тике, за час вытеснила бы
        // из журнала всё остальное — поэтому повтор не пишем.
        private static string _lastProfilesError;

        // ВСЕ профили, привязанные к нашему плагину. Профилей может быть несколько (у
        // пользователя их два, и подключается он то к одному, то к другому), а прежний
        // поиск возвращал первый — и отключение, и опрос состояния смотрели не туда.
        public async Task<List<VpnPlugInProfile>> FindOwnProfilesAsync()
        {
            var result = new List<VpnPlugInProfile>();
            try
            {
                string fam = Package.Current.Id.FamilyName;
                var agent = new VpnManagementAgent();
                var profiles = await agent.GetProfilesAsync();

               /* Debug.WriteLine("=== [DIAGNOSTIC] НАЧАЛО СПИСКА VPN-ПРОФИЛЕЙ СИСТЕМЫ ===");
                Debug.WriteLine($"Текущий PFN приложения (Семейство пакета): '{fam}'");
                Debug.WriteLine($"Всего профилей найдено в ОС: {profiles.Count}");

                foreach (var pr in profiles)
                {
                    Debug.WriteLine($"[PROFILE] Имя профиля: '{pr.ProfileName}'");
                    if (pr is VpnPlugInProfile plug)
                    {
                        //Debug.WriteLine($"  Тип профиля: VpnPlugInProfile (Кастомный плагин)");
                        Debug.WriteLine($"  PFN плагина в профиле: '{plug.VpnPluginPackageFamilyName}'");
                        Debug.WriteLine($"  Совпадение PFN с приложением: {string.Equals(plug.VpnPluginPackageFamilyName, fam, StringComparison.OrdinalIgnoreCase)}");
                    }
                    else
                    {
                        Debug.WriteLine($"  Тип профиля: {pr.GetType().Name} (Встроенный L2TP/IKEv2/PPTP)");
                    }
                }
                Debug.WriteLine("=== [DIAGNOSTIC] КОНЕЦ СПИСКА VPN-ПРОФИЛЕЙ СИСТЕМЫ ===");*/

                foreach (var pr in profiles)
                {
                    if (pr is VpnPlugInProfile plug)
                    {
                        // СИСТЕМНЫЙ ФИКС: Если PFN пустой (баг ручного создания профиля в Windows 10 Mobile)
                        // или совпадает с нашим текущим PFN — это гарантированно наш рабочий профиль!
                        if (string.IsNullOrEmpty(plug.VpnPluginPackageFamilyName) ||
                            string.Equals(plug.VpnPluginPackageFamilyName, fam, StringComparison.OrdinalIgnoreCase))
                        {
                            result.Add(plug);
                        }
                    }
                }
                _lastProfilesError = null;
            }
            catch (Exception ex)
            {
                // Раньше ошибка уходила только в Debug.WriteLine, которого на телефоне нет,
                // и диалог «VPN-профиль не обнаружен» было нечем объяснить.
                Debug.WriteLine($"[PROFILE] GetProfilesAsync failed: {ex.Message}");
                if (ex.Message != _lastProfilesError)
                {
                    _lastProfilesError = ex.Message;
                    AppLog.W("[VPN-ПРОФИЛИ] список профилей системы не получен: " + ex.Message);
                }
            }
            return result;
        }

        // Сколько ждать ответа системы на отключение одного профиля. Пока плагин сидит
        // внутри Connect, система не может передать ему Disconnect, и вызов висел по
        // пять секунд и больше — а интерфейс всё это время молчал.
        private static readonly TimeSpan DisconnectTimeout = TimeSpan.FromSeconds(8);

        // Отключить все НАШИ профили — и только их. Прежний код отключал вообще все
        // VPN-профили системы, включая чужие приложения и встроенные IKEv2/L2TP.
        //
        // Сначала флаг отмены: плагин, застрявший в Connect, увидит его сам, не дожидаясь,
        // пока система сможет передать ему Disconnect. Потом просьбы к системе — все сразу,
        // а не по очереди: последовательно они складывались по времени.
        //
        // Ответ «Ok» не значит, что сеанс туннеля уже кончился: дождаться этого — забота
        // вызывающего (TunnelClient.WaitSessionInactiveAsync). Смерти процесса туннеля ждать
        // не нужно: после конца сеанса он живёт, сколько решит система.
        public async Task<int> DisconnectOwnProfilesAsync()
        {
            TunnelContract.RequestAbort();

            var mine = await FindOwnProfilesAsync();
            if (mine.Count == 0)
            {
                AppLog.W("  своих VPN-профилей в системе нет — отключать нечего");
                return 0;
            }

            await Task.WhenAll(mine.Select(p => DisconnectOneAsync(p)).ToArray());
            return mine.Count;
        }

        private static async Task DisconnectOneAsync(VpnPlugInProfile profile)
        {
            string name;
            try { name = profile.ProfileName; } catch { name = "?"; }

            var sw = Stopwatch.StartNew();
            try
            {
                var op = new VpnManagementAgent().DisconnectProfileAsync(profile).AsTask();
                if (await Task.WhenAny(op, Task.Delay(DisconnectTimeout)) != op)
                {
                    // Ответ может прийти позже, в том числе исключением. Без наблюдателя
                    // оно всплыло бы «непрочитанным» при сборке мусора.
                    var ignored = op.ContinueWith(t => { var x = t.Exception; },
                        TaskContinuationOptions.OnlyOnFaulted);
                    AppLog.W($"  отключение профиля '{name}': нет ответа ({sw.ElapsedMilliseconds} мс)");
                    return;
                }

                var status = await op;
                AppLog.W($"  отключение профиля '{name}': {status} ({sw.ElapsedMilliseconds} мс)");
            }
            catch (Exception ex)
            {
                AppLog.W($"  отключить профиль '{name}' не вышло: {ex.Message} ({sw.ElapsedMilliseconds} мс)");
            }
        }
    }
}