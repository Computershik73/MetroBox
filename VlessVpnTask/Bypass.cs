using System;
using System.Collections.Generic;
using System.Text;

namespace VlessVpnTask
{
    // Сервисы, которые не пускают иностранные IP (Госуслуги, банки, маркетплейсы, онлайн-кино…),
    // идут мимо VPN: NatEngine открывает к ним обычное TCP-соединение через физический
    // интерфейс. Правила — как в routing xray: "domain:x" — x и его поддомены, "full:x" —
    // ровно x, "keyword:x" и голая строка — x встречается в имени. Чистый C# — проверяется на ПК.
    internal sealed class BypassRules
    {
        // Встроенный список, по образцу правил direct у российских VPN-провайдеров.
        // Поддомены входят (domain:).
        public static readonly string[] Default =
        {
            // государство и город
            "gosuslugi.ru", "gov.ru", "nalog.ru", "mos.ru", "mosmetro.ru", "emias.info", "mskobr.ru",
            "mosenergosbyt.ru", "pochta.ru", "russianpost.ru", "rzd.ru", "tutu.ru", "aeroflot.ru", "aviasales.ru",
            // банки и платежи
            "sberbank.ru", "sber.ru", "tbank.ru", "tinkoff.ru", "cdn-tinkoff.ru", "t-static.ru", "tinsurance.ru",
            "vtb.ru", "alfabank.ru", "gazprombank.ru", "yoomoney.ru", "yookassa.ru", "nspk.ru",
            // магазины и доставка
            "ozon.ru", "ozone.ru", "ozonusercontent.com", "ozonru.me", "wildberries.ru", "wb.ru", "wbbasket.ru", "avito.ru", "avito.st", "megamarket.ru",
            "lamoda.ru", "dns-shop.ru", "goldapple.ru", "detmir.ru", "vseinstrumenti.ru", "magnit.ru", "x5.ru",
            "perekrestok.ru", "5ka.ru", "dixy.ru", "vkusvill.ru", "metro-cc.ru", "samokat.ru", "kuper.ru", "chizhik.ru",
            "cdek.ru", "dodois.io", "burgerkingrus.ru", "vkusnoitochka.ru",
            // кино, ТВ, музыка
            "kinopoisk.ru", "ivi.ru", "okko.tv", "premier.one", "wink.ru", "rt.ru", "kion.ru", "rutube.ru",
            "vkvideo.ru", "dzen.ru", "smotrim.ru", "1tv.ru", "start.ru", "more.tv",
            // связь
            "mts.ru", "beeline.ru", "megafon.ru", "t2.ru", "tele2.ru",
            // VK, Яндекс, Mail.ru
            "vk.com", "vk.ru", "userapi.com", "vkuserphoto.ru", "mycdn.me", "okcdn.ru", "ok.ru", "mail.ru", "max.ru",
            "oneme.ru", "yandex.ru", "yandex.net", "yastatic.net", "ya.ru", "rambler.ru",
            // прочее
            "hh.ru", "profi.ru", "2gis.ru", "2gis.com", "gismeteo.ru", "auto.ru", "rustore.ru", "whoosh.bike",
            "urentbike.ru", "delimobil.ru"
        };

        private readonly HashSet<string> _full = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> _suffix = new List<string>();
        private readonly List<string> _keyword = new List<string>();

        public int Count { get { return _full.Count + _suffix.Count + _keyword.Count; } }

        // Встроенный список (если includeDefault) плюс правила из подписки — по одному в строке.
        public static BypassRules Build(bool includeDefault, string extraRules)
        {
            var r = new BypassRules();
            if (includeDefault)
                foreach (var d in Default) r.Add("domain:" + d);
            if (!string.IsNullOrEmpty(extraRules))
                foreach (var line in extraRules.Split(new[] { '\n', '\r', ',' }, StringSplitOptions.RemoveEmptyEntries))
                    r.Add(line);
            return r;
        }

        public void Add(string rule)
        {
            string s = (rule ?? "").Trim().ToLowerInvariant();
            if (s.Length == 0) return;
            if (s.StartsWith("domain:")) AddSuffix(s.Substring(7));
            else if (s.StartsWith("full:")) { string v = s.Substring(5).Trim('.'); if (v.Length > 0) _full.Add(v); }
            else if (s.StartsWith("keyword:")) { string v = s.Substring(8); if (v.Length > 0) _keyword.Add(v); }
            else if (s.StartsWith("regexp:") || s.StartsWith("geosite:") || s.StartsWith("ext:") || s.StartsWith("geoip:")) { }
            else if (s.StartsWith("dotless:")) { }
            else _keyword.Add(s);                     // голая строка в xray — подстрока имени
        }

        private void AddSuffix(string d)
        {
            d = d.Trim().Trim('.');
            if (d.Length > 0 && !_suffix.Contains(d)) _suffix.Add(d);
        }

        public bool Matches(string domain)
        {
            if (string.IsNullOrEmpty(domain)) return false;
            string d = domain.Trim().TrimEnd('.').ToLowerInvariant();
            if (_full.Contains(d)) return true;
            foreach (var s in _suffix)
                if (d == s || (d.Length > s.Length && d.EndsWith(s, StringComparison.Ordinal) && d[d.Length - s.Length - 1] == '.'))
                    return true;
            foreach (var k in _keyword)
                if (d.IndexOf(k, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        // Правила сеанса: подписка главнее. Если она задала свои правила «мимо VPN» (routing
        // direct в её конфиге) — работают только они, решает провайдер. Встроенный список —
        // запасной: для подписок без правил (ссылки vless://, hysteria2:// их передать не могут)
        // и для тех, чьи правила нам непонятны (только geosite:/regexp: — встроенный список
        // и есть ближайшая замена geosite:category-ru).
        public static BypassRules ForSession(string subscriptionRules, out bool fromSubscription)
        {
            var sub = Build(false, subscriptionRules);
            fromSubscription = sub.Count > 0;
            return fromSubscription ? sub : Build(true, null);
        }

        // Текущие правила туннеля (ставит VlessVpnPlugin при подключении); null — обход выключен.
        public static volatile BypassRules Current;
    }

    // DNS по UDP: запрос A и разбор ответа (RFC 1035). Для прямых соединений мимо туннеля,
    // когда системный резолвер уже отвечает нашими фиктивными адресами.
    internal static class DnsWire
    {
        public static byte[] BuildQueryA(ushort id, string name)
        {
            var o = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (var label in name.TrimEnd('.').Split('.'))
            {
                byte[] b = Encoding.ASCII.GetBytes(label);
                if (b.Length == 0 || b.Length > 63) throw new ArgumentException("DNS: неверное имя");
                o.Add((byte)b.Length);
                o.AddRange(b);
            }
            o.Add(0);
            o.Add(0); o.Add(1);     // QTYPE A
            o.Add(0); o.Add(1);     // QCLASS IN
            return o.ToArray();
        }

        // IPv4-адреса из ответа (CNAME по пути пропускаются) и наименьший TTL.
        // null — ответ не на наш запрос или ошибка сервера.
        public static List<byte[]> ParseA(byte[] r, ushort id, out int ttl, out int rcode)
        {
            ttl = 0; rcode = -1;
            if (r == null || r.Length < 12) return null;
            if (((r[0] << 8) | r[1]) != id || (r[2] & 0x80) == 0) return null;
            rcode = r[3] & 0x0F;
            int qd = (r[4] << 8) | r[5], an = (r[6] << 8) | r[7];
            int p = 12;
            for (int i = 0; i < qd; i++) { if (!SkipName(r, ref p) || p + 4 > r.Length) return null; p += 4; }
            var ips = new List<byte[]>();
            int minTtl = int.MaxValue;
            for (int i = 0; i < an; i++)
            {
                if (!SkipName(r, ref p) || p + 10 > r.Length) return null;
                int type = (r[p] << 8) | r[p + 1], cls = (r[p + 2] << 8) | r[p + 3];
                int t = (r[p + 4] << 24) | (r[p + 5] << 16) | (r[p + 6] << 8) | r[p + 7];
                int len = (r[p + 8] << 8) | r[p + 9];
                p += 10;
                if (p + len > r.Length) return null;
                if (type == 1 && cls == 1 && len == 4)
                {
                    ips.Add(new[] { r[p], r[p + 1], r[p + 2], r[p + 3] });
                    if (t >= 0 && t < minTtl) minTtl = t;
                }
                p += len;
            }
            ttl = minTtl == int.MaxValue ? 0 : minTtl;
            return ips;
        }

        private static bool SkipName(byte[] r, ref int p)
        {
            for (int guard = 0; guard < 128; guard++)
            {
                if (p >= r.Length) return false;
                int l = r[p];
                if (l == 0) { p++; return true; }
                if ((l & 0xC0) == 0xC0) { p += 2; return p <= r.Length; }   // указатель сжатия — конец имени
                p += 1 + l;
            }
            return false;
        }
    }
}
