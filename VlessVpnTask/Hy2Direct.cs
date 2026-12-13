using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading;
using System.Threading.Tasks;
using Windows.Networking;
using Windows.Networking.Sockets;
using Windows.Storage.Streams;

// Hysteria 2 в задаче VPN: UDP-сокет WinRT в обход туннеля, одно общее QUIC-соединение
// на профиль (с переподключением) и адаптер IDirectConn — по QUIC-потоку на каждое
// TCP-соединение приложения, как у direct-режима VLESS/Shadowsocks.

namespace VlessVpnTask
{
    // DatagramSocket, привязанный к физическому адаптеру (как у AmneziaWG): иначе пакеты к
    // серверу ушли бы в наш же туннель. Отправка строго последовательная через один поток
    // вывода — один исходный порт, порядок сохраняется.
    internal sealed class UdpTransportWinRt : IUdpTransport
    {
        private DatagramSocket _socket;
        private IOutputStream _out;
        private Action<byte[]> _cb;
        private volatile bool _closed;
        private readonly ConcurrentQueue<byte[]> _q = new ConcurrentQueue<byte[]>();
        private int _pumping;

        public static async Task<UdpTransportWinRt> OpenAsync(string host, int port)
        {
            var t = new UdpTransportWinRt();
            t._socket = new DatagramSocket();
            // Загрузка идёт пачками: побольше приёмный буфер, чтобы ОС не роняла датаграммы.
            try { t._socket.Control.InboundBufferSizeInBytes = 1u << 20; } catch { }
            t._socket.MessageReceived += t.OnMessage;
            var remote = new HostName(host);
            if (VlessVpnPlugin.PhysicalIp != null)
                await t._socket.ConnectAsync(new EndpointPair(VlessVpnPlugin.PhysicalIp, "", remote, port.ToString()));
            else
                await t._socket.ConnectAsync(remote, port.ToString());
            t._out = t._socket.OutputStream;
            FileLog.Important($"[HY2] UDP к {host}:{port} открыт (через {VlessVpnPlugin.PhysicalIp?.RawName ?? "<без привязки>"}).");
            return t;
        }

        private void OnMessage(DatagramSocket s, DatagramSocketMessageReceivedEventArgs args)
        {
            if (_closed) return;
            try
            {
                byte[] data;
                using (var reader = args.GetDataReader())
                {
                    uint len = reader.UnconsumedBufferLength;
                    if (len == 0) return;
                    data = new byte[len];
                    reader.ReadBytes(data);
                }
                _cb?.Invoke(data);
            }
            catch (Exception ex)
            {
                // Сокет закрыт или сеть сменилась — соединение QUIC само заметит тишину.
                if (!_closed) FileLog.W($"[HY2] Ошибка приёма UDP: {ex.Message}");
            }
        }

        public void Send(byte[] d)
        {
            if (_closed) return;
            _q.Enqueue(d);
            if (Interlocked.CompareExchange(ref _pumping, 1, 0) == 0) { var _ = PumpAsync(); }
        }

        private async Task PumpAsync()
        {
            while (true)
            {
                byte[] d;
                while (_q.TryDequeue(out d))
                {
                    if (_closed) return;
                    try { await _out.WriteAsync(d.AsBuffer()); }
                    catch (Exception ex) { if (!_closed) FileLog.W($"[HY2] Ошибка отправки UDP: {ex.Message}"); }
                }
                Volatile.Write(ref _pumping, 0);
                if (_q.IsEmpty || Interlocked.CompareExchange(ref _pumping, 1, 0) != 0) return;
            }
        }

        public void SetReceiver(Action<byte[]> cb) { _cb = cb; }

        public void Close()
        {
            if (_closed) return;
            _closed = true;
            try { _socket.MessageReceived -= OnMessage; } catch { }
            try { _socket.Dispose(); } catch { }
        }
    }

    // Одно соединение Hysteria 2 на профиль. Новые TCP-потоки открываются в нём; если оно
    // умерло (сеть сменилась, сервер закрыл, тайм-аут) — следующий запрос поднимает новое.
    internal static class Hy2Pool
    {
        private static readonly SemaphoreSlim Gate = new SemaphoreSlim(1, 1);
        private static Hy2Client _client;
        private static string _key;

        public static async Task<Hy2Client> GetAsync(VlessConfig cfg)
        {
            string key = cfg.Address + ":" + cfg.Port + "|" + cfg.Password + "|" + cfg.ObfsPassword + "|" + cfg.Sni;
            var c = _client;
            if (c != null && c.IsAlive && _key == key) return c;
            await Gate.WaitAsync();
            try
            {
                c = _client;
                if (c != null && c.IsAlive && _key == key) return c;
                if (c != null) { try { c.Conn.Close("замена соединения"); } catch { } }
                _client = null;

                ProtoBackendWinRt.Install();
                string host = string.IsNullOrEmpty(VlessVpnPlugin.ServerIp) ? cfg.Address : VlessVpnPlugin.ServerIp;
                string sni = !string.IsNullOrEmpty(cfg.Sni) ? cfg.Sni
                           : VlessConnection.TryParseIpv4Public(cfg.Address, out _) ? "" : cfg.Address;
                var sw = Stopwatch.StartNew();
                UdpTransportWinRt udp;
                try { udp = await UdpTransportWinRt.OpenAsync(host, cfg.Port); }
                catch (Exception ex) { FileLog.Important($"[HY2 ERROR] Не удалось открыть UDP к {host}:{cfg.Port}: {ex.Message}"); return null; }

                var opts = new Hy2Options
                {
                    Password = cfg.Password,
                    Sni = sni,
                    ObfsPassword = cfg.ObfsPassword
                };
                c = await Hy2Client.ConnectAsync(opts, udp, s => FileLog.Important(s));
                if (!c.IsAlive)
                {
                    FileLog.Important($"[HY2 ERROR] Подключение к {host}:{cfg.Port} не удалось: {c.Error}");
                    return null;
                }
                FileLog.Important($"[HY2] Подключено и авторизовано за {sw.ElapsedMilliseconds} мс" +
                                  (string.IsNullOrEmpty(cfg.ObfsPassword) ? "" : ", обфускация Salamander") +
                                  $", UDP на сервере {(c.UdpSupported ? "есть" : "нет")}, CC-RX сервера «{c.ServerCcRx}».");
                _client = c;
                _key = key;
                return c;
            }
            finally { Gate.Release(); }
        }

        // Смена сети, отключение, сторож: старое соединение сразу закрываем.
        public static void Reset()
        {
            var c = _client;
            _client = null;
            if (c != null)
            {
                FileLog.Important("[HY2] Соединение сброшено. " + c.Conn.Stats());
                try { c.Conn.Close("сброс"); } catch { }
            }
        }
    }

    internal sealed class Hy2DirectConn : IDirectConn
    {
        private readonly VlessConfig _cfg;
        private string _target;
        private Hy2TcpStream _s;
        private volatile bool _closed;
        private bool _errorLogged;

        public Hy2DirectConn(VlessConfig cfg) { _cfg = cfg; }

        public void ConfigureDirectIp(byte[] ip, bool isIpv6, ushort port)
        {
            _target = isIpv6 ? "[" + new System.Net.IPAddress(ip) + "]:" + port
                             : ip[0] + "." + ip[1] + "." + ip[2] + "." + ip[3] + ":" + port;
        }

        public void ConfigureDirectDomain(string domain, ushort port) { _target = domain + ":" + port; }

        public async Task<bool> StartAsync()
        {
            var c = await Hy2Pool.GetAsync(_cfg);
            if (c == null || _closed) return false;
            try { _s = await c.OpenTcpAsync(_target); }
            catch (Exception ex) { FileLog.W($"[HY2] Поток к {_target} не открылся: {ex.Message}"); return false; }
            return _s != null;
        }

        public async Task WriteUnderlyingAsync(byte[] data)
        {
            if (_closed || _s == null || data == null || data.Length == 0) return;
            try { await _s.WriteAsync(data); }
            catch (Exception ex)
            {
                if (!_closed) FileLog.W($"[HY2] Запись в поток к {_target}: {ex.Message}");
                Close();
            }
        }

        public async Task<byte[]> ReadPayloadAsync()
        {
            if (_s == null) return null;
            byte[] d = await _s.ReadAsync();
            if (d == null && _s.Error != null && !_errorLogged)
            {
                _errorLogged = true;
                FileLog.Important($"[HY2] {_target}: {_s.Error}");
            }
            return d;
        }

        public void Close()
        {
            if (_closed) return;
            _closed = true;
            try { _s?.Abort(); } catch { }
        }
    }
}
