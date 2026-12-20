# MetroBox

VPN-клиент для Windows 10 Mobile: VLESS (REALITY, Vision, xhttp, gRPC, WebSocket), Hysteria 2, Trojan, VMess, Shadowsocks и AmneziaWG.

*A VPN client for Windows 10 Mobile. English version below.*

<p align="center">
  <img src="docs/screenshots/connected-ping.webp" width="300" alt="MetroBox: подключено, настоящий пинг серверов / connected, real ping of servers">
  &nbsp;&nbsp;
  <img src="docs/screenshots/subscription-ping.webp" width="300" alt="MetroBox: подписка и пинг через каждый сервер / a subscription and per-server ping">
</p>

## Возможности

**Протоколы**
- **VLESS** — транспорты TCP, WebSocket, gRPC и xhttp; TLS или REALITY (REALITY — кроме WebSocket); поток xtls-rprx-vision.
- **Шифрование VLESS** (`mlkem768x25519plus`, xray 25.8+): ML-KEM-768 + X25519, 1-RTT и 0-RTT.
- **Trojan** и **VMess** — на тех же транспортах, что и VLESS.
- **Hysteria 2** — свой QUIC, написанный с нуля (в Windows 10 Mobile его нет), обфускация Salamander.
- **Shadowsocks / Outline** — AEAD-шифры aes-128/192/256-gcm и chacha20-ietf-poly1305.
- **AmneziaWG**.

REALITY отправляет постквантовый ключ X25519MLKEM768, как Chrome: свежие серверы без него не пускают.

**Подписки**
- Ссылки `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, подписки в base64 и JSON-конфиги xray.
- Разделители, понятные имена серверов из балансировщиков, описание и название подписки.
- Если подписка не загрузилась, приложение объясняет почему (например, сертификат сервера).

**Пинг**
- Настоящий пинг, как в Happ: через каждый сервер MetroBox открывает сайт (`generate_204`) и засекает время ответа. Работает для всех протоколов, включая Hysteria 2, и при включённом VPN. Серверы проверяются по четыре одновременно.
- «Проверить текущее подключение» делает настоящий запрос через VPN.

**Обход блокировок**
- Российские сервисы мимо VPN: Госуслуги, банки, маркетплейсы и другие сайты, которые не пускают иностранные IP. Список берётся из подписки, а если его там нет — встроенный.
- Нарезка ClientHello против блокировок по имени сервера: если её задаёт подписка и в мобильной сети для серверов с обычным TLS.

**Для слабых телефонов**
- Переключатель «Предпочитать ChaCha20» — для телефонов без аппаратного AES (например, Lumia 650).
- При включённых Wi-Fi и мобильных данных туннель идёт через Wi-Fi.
- Подробный журнал включается в настройках только при необходимости.

## Установка

Нужна Windows 10 Mobile версии 1607 (сборка 14393) или новее.

1. Скачайте архив `VlessApp_<версия>_x86_x64_arm.zip` со страницы [Releases](https://github.com/Computershik73/MetroBox/releases) и распакуйте.
2. На телефоне включите режим разработчика: «Параметры» → «Обновление и безопасность» → «Для разработчиков». Там же включите портал устройства (Device Portal).
3. Откройте портал устройства в браузере на ПК, раздел «Приложения», и установите `VlessApp_<версия>_x86_x64_arm.appxbundle` вместе с зависимостями из папки `Dependencies\arm`. Если портал просит сертификат, укажите файл `.cer` из архива.

На ПК с Windows 10 пакет ставится скриптом `Install.ps1` из той же папки.

После установки добавьте подписку или ссылку на сервер и нажмите кнопку подключения. После обновления приложения обновите подписки, чтобы подхватились новые возможности.

## Сборка

- Visual Studio 2022 с рабочей нагрузкой «Разработка приложений для универсальной платформы Windows», Windows SDK 10.0.15063 и 10.0.14393.
- Решение `VlessApp.sln`: приложение `VlessApp` и фоновая задача VPN `VlessVpnTask` (компонент WinRT).

Проверить компиляцию без подписи пакета:

```
MSBuild VlessApp.sln -t:Build -p:Configuration=Debug -p:Platform=ARM -p:AppxPackageSigningEnabled=false
```

Протокольный код проверяется на ПК самотестами (нужен .NET 9):

```
dotnet run --project tools/ProtoSelfTest      # Trojan, VMess, нарезка ClientHello, обход
dotnet run --project tools/Hy2SelfTest        # QUIC, HTTP/3, Hysteria 2, Salamander
dotnet run --project tools/VlessEncSelfTest   # ML-KEM-768, BLAKE3, шифрование VLESS
```

---

## English

MetroBox is a VPN client for Windows 10 Mobile.

**Protocols:** VLESS over TCP, WebSocket, gRPC and xhttp with TLS or REALITY (REALITY except WebSocket), xtls-rprx-vision; VLESS encryption (`mlkem768x25519plus`, ML-KEM-768 + X25519); Trojan and VMess over the same transports; Hysteria 2 on its own QUIC stack written from scratch (Windows 10 Mobile has none), with Salamander obfuscation; Shadowsocks/Outline AEAD ciphers; AmneziaWG. REALITY sends the post-quantum X25519MLKEM768 key share, like Chrome.

**Subscriptions:** `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://` links, base64 subscriptions and xray JSON configs, with separators and clear names for balancer servers.

**Real ping, like in Happ:** MetroBox loads a website (`generate_204`) through each server and times the answer. Works for every protocol including Hysteria 2, and with the VPN on.

**Censorship:** Russian services that reject foreign IPs bypass the VPN (the subscription's list wins, a built-in one is the fallback); ClientHello fragmentation against SNI blocking.

**Install:** Windows 10 Mobile 1607 (build 14393) or later. Download the zip from [Releases](https://github.com/Computershik73/MetroBox/releases), turn on developer mode and Device Portal on the phone, then install the `.appxbundle` with the dependencies from `Dependencies\arm` through Device Portal → Apps. On a Windows 10 PC, run `Install.ps1`.

**Build:** Visual Studio 2022 with the UWP workload and Windows SDK 10.0.15063 / 10.0.14393; open `VlessApp.sln`. Protocol self-tests run on a PC with .NET 9: `dotnet run --project tools/ProtoSelfTest`, `tools/Hy2SelfTest`, `tools/VlessEncSelfTest`.

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
