using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading.Tasks;
using Windows.Networking;
using Windows.Networking.Sockets;
using Windows.Storage.Streams;

namespace VlessVpnTask
{
    // Резолвер мимо туннеля: системный DNS после подъёма TUN отвечает нашими фиктивными
    // 11.17.x.x, поэтому спрашиваем сами — UDP к Яндекс DNS через физический интерфейс.
    internal static class PhysicalDns
    {
        private static readonly string[] Servers = { "77.88.8.8", "77.88.8.1", "8.8.8.8" };
        private static readonly ConcurrentDictionary<string, Tuple<string, DateTime>> Cache =
            new ConcurrentDictionary<string, Tuple<string, DateTime>>(StringComparer.OrdinalIgnoreCase);
        private static readonly Random Rnd = new Random();

        public static async Task<string> ResolveAsync(string domain, int perServerMs = 2500)
        {
            Tuple<string, DateTime> hit;
            if (Cache.TryGetValue(domain, out hit) && hit.Item2 > DateTime.UtcNow) return hit.Item1;

            foreach (var server in Servers)
            {
                DatagramSocket sock = null;
                try
                {
                    ushort id;
                    lock (Rnd) id = (ushort)Rnd.Next(1, 65535);
                    var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                    sock = new DatagramSocket();
                    sock.MessageReceived += (s, a) =>
                    {
                        try
                        {
                            using (var r = a.GetDataReader())
                            {
                                var b = new byte[r.UnconsumedBufferLength];
                                r.ReadBytes(b);
                                tcs.TrySetResult(b);
                            }
                        }
                        catch (Exception ex) { tcs.TrySetException(ex); }
                    };
                    var remote = new HostName(server);
                    if (VlessVpnPlugin.PhysicalIp != null)
                        await sock.ConnectAsync(new EndpointPair(VlessVpnPlugin.PhysicalIp, "", remote, "53"));
                    else
                        await sock.ConnectAsync(remote, "53");
                    using (var w = new DataWriter(sock.OutputStream))
                    {
                        w.WriteBytes(DnsWire.BuildQueryA(id, domain));
                        await w.StoreAsync();
                        w.DetachStream();
                    }
                    if (await Task.WhenAny(tcs.Task, Task.Delay(perServerMs)) != tcs.Task) continue;
                    int ttl, rcode;
                    var ips = DnsWire.ParseA(await tcs.Task, id, out ttl, out rcode);
                    if (ips == null) continue;
                    if (ips.Count == 0)
                    {
                        if (rcode == 3) return null;          // NXDOMAIN — другие серверы не спасут
                        continue;
                    }
                    string ip = ips[0][0] + "." + ips[0][1] + "." + ips[0][2] + "." + ips[0][3];
                    Cache[domain] = Tuple.Create(ip, DateTime.UtcNow.AddSeconds(Math.Max(60, Math.Min(ttl, 3600))));
                    return ip;
                }
                catch (Exception ex)
                {
                    FileLog.W($"[BYPASS DNS] {domain} через {server}: {ex.Message}");
                }
                finally
                {
                    try { sock?.Dispose(); } catch { }
                }
            }
            return null;
        }
    }

    // Соединение мимо VPN: обычный TCP к настоящему адресу через Wi-Fi/LTE, без шифрования
    // и сервера. Тот же IDirectConn, что у VLESS/Shadowsocks, поэтому NatEngine гоняет его
    // теми же насосами.
    internal sealed class BypassConn : IDirectConn
    {
        private static readonly ConcurrentDictionary<string, byte> Logged = new ConcurrentDictionary<string, byte>();

        private string _domain;
        private string _ip;
        private ushort _port;
        private StreamSocket _socket;
        private DataReader _reader;
        private DataWriter _writer;
        private volatile bool _closed;

        public void ConfigureDirectIp(byte[] ip, bool isIpv6, ushort port)
        {
            _ip = new System.Net.IPAddress(ip).ToString();
            _port = port;
        }

        public void ConfigureDirectDomain(string domain, ushort port) { _domain = domain; _port = port; }

        public async Task<bool> StartAsync()
        {
            try
            {
                string target = _ip;
                if (_domain != null)
                {
                    target = await PhysicalDns.ResolveAsync(_domain);
                    if (target == null)
                    {
                        FileLog.Important($"[BYPASS] {_domain}: не удалось узнать адрес через DNS мимо туннеля.");
                        return false;
                    }
                }

                _socket = new StreamSocket();
                _socket.Control.NoDelay = true;
                _socket.Control.KeepAlive = true;
                var remote = new HostName(target);
                Windows.Foundation.IAsyncAction op = VlessVpnPlugin.PhysicalIp != null
                    ? _socket.ConnectAsync(new EndpointPair(VlessVpnPlugin.PhysicalIp, "", remote, _port.ToString()), SocketProtectionLevel.PlainSocket)
                    : _socket.ConnectAsync(remote, _port.ToString(), SocketProtectionLevel.PlainSocket);
                var t = op.AsTask();
                if (await Task.WhenAny(t, Task.Delay(8000)) != t)
                {
                    try { op.Cancel(); } catch { }
                    FileLog.Important($"[BYPASS] {_domain ?? target}:{_port}: таймаут TCP напрямую (8 с).");
                    return false;
                }
                await t;

                _reader = new DataReader(_socket.InputStream) { InputStreamOptions = InputStreamOptions.Partial };
                _writer = new DataWriter(_socket.OutputStream);
                string name = _domain ?? target;
                if (Logged.TryAdd(name, 0))
                    FileLog.Important($"[BYPASS] {name}:{_port} → {target} напрямую, мимо VPN (через {VlessVpnPlugin.PhysicalIp?.RawName ?? "<без привязки>"}).");
                return true;
            }
            catch (Exception ex)
            {
                FileLog.Important($"[BYPASS] {_domain ?? _ip}:{_port}: {ex.Message}");
                return false;
            }
        }

        public async Task WriteUnderlyingAsync(byte[] data)
        {
            if (_closed || data == null || data.Length == 0) return;
            _writer.WriteBytes(data);
            await _writer.StoreAsync();
        }

        public async Task<byte[]> ReadPayloadAsync()
        {
            if (_closed) return null;
            uint n = await _reader.LoadAsync(65536);
            if (n == 0) return null;                          // FIN с той стороны
            var b = new byte[n];
            _reader.ReadBytes(b);
            return b;
        }

        public void Close()
        {
            _closed = true;
            try { _reader?.Dispose(); } catch { }
            try { _writer?.Dispose(); } catch { }
            try { _socket?.Dispose(); } catch { }
        }
    }
}
