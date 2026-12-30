# Mock RouterOS API server. mode: "new" (duration supported) | "old" (no duration -> run until /cancel, legacy MD5 login)
import socket, sys, threading, hashlib, time
MODE = sys.argv[1]; PORT = int(sys.argv[2]); LOG = open(f"/tmp/mt/log_{MODE}.txt", "w")
def enc(n):
    if n < 0x80: return bytes([n])
    if n < 0x4000: n |= 0x8000; return n.to_bytes(2, 'big')
    if n < 0x200000: n |= 0xC00000; return n.to_bytes(3, 'big')
    n |= 0xE0000000; return n.to_bytes(4, 'big')
def rx(c, n):
    b = b''
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x: raise EOFError
        b += x
    return b
def word(c):
    b = rx(c, 1)[0]
    if b & 0x80 == 0: n = b
    elif b & 0xC0 == 0x80: n = ((b & 0x3F) << 8) | rx(c, 1)[0]
    elif b & 0xE0 == 0xC0: n = int.from_bytes(bytes([b & 0x1F]) + rx(c, 2), 'big')
    else: n = int.from_bytes(bytes([b & 0x0F]) + rx(c, 3), 'big')
    return rx(c, n).decode() if n else ''
def sentence(c):
    w = []
    while True:
        x = word(c)
        if x == '': return w
        w.append(x)
def send(c, *words):
    c.sendall(b''.join(enc(len(w.encode())) + w.encode() for w in words) + b'\x00')
def handle(c):
    chal = bytes(range(16))
    try:
        while True:
            s = sentence(c); LOG.write(repr(s) + "\n"); LOG.flush()
            cmd = s[0]; attrs = dict(x[1:].split('=', 1) for x in s[1:] if x.startswith('='))
            tag = next((x[5:] for x in s if x.startswith('.tag=')), None)
            T = [f'.tag={tag}'] if tag else []
            if cmd == '/login':
                if MODE == 'old' and 'response' not in attrs:
                    send(c, '!done', '=ret=' + chal.hex())
                elif MODE == 'old':
                    exp = '00' + hashlib.md5(b'\x00' + b'secret' + chal).hexdigest()
                    send(c, '!done') if attrs['response'] == exp else send(c, '!trap', '=message=invalid user name or password (6)')
                else:
                    send(c, '!done') if attrs.get('password') == 'secret' else (send(c, '!trap', '=message=invalid user name or password (6)'), send(c, '!done'))
            elif cmd == '/interface/ethernet/blink':
                if attrs.get('numbers') not in ('ether7', 'ether3'):
                    send(c, '!trap', '=message=no such item', *T); send(c, '!done', *T)
                elif 'duration' in attrs:
                    if MODE == 'old':
                        send(c, '!trap', '=message=unknown parameter duration', *T); send(c, '!done', *T)
                    else:
                        time.sleep(1); send(c, '!done', *T)
                else:
                    pass  # runs until cancelled
            elif cmd.endswith('/print'):
                rows = {
                    '/system/identity/print': [{'name': 'RB3011UiAS'}],
                    '/system/routerboard/print': [{'model': 'RB3011UiAS'}],
                    '/system/resource/print': [{'version': '7.23.5 (long-term)', 'board-name': 'RB3011UiAS'}],
                    '/interface/ethernet/print': [{'name': f'ether{i}', 'default-name': f'ether{i}', 'running': 'true' if i in (1, 2, 5) else 'false'} for i in range(1, 11)] + [{'name': 'sfp1', 'default-name': 'sfp1', 'running': 'false'}],
                    '/interface/bridge/host/print': [{'mac-address': 'DC:2C:6E:00:00:02', 'on-interface': 'ether2', 'interface': 'bridge', 'vid': '1'},
                                                     {'mac-address': 'A4:BB:6D:11:22:33', 'on-interface': 'ether5', 'interface': 'bridge'},
                                                     {'mac-address': 'DC:2C:6E:00:00:01', 'on-interface': 'bridge', 'interface': 'bridge', 'local': 'true'}],
                    '/ip/arp/print': [{'address': '192.168.88.10', 'mac-address': 'DC:2C:6E:00:00:02', 'interface': 'bridge'},
                                      {'address': '192.168.88.196', 'mac-address': 'A4:BB:6D:11:22:33', 'interface': 'bridge'}],
                    '/ip/dhcp-server/lease/print': [{'address': '192.168.88.10', 'mac-address': 'DC:2C:6E:00:00:02', 'host-name': 'FILESERVER01', 'status': 'bound'}],
                }.get(cmd)
                if rows is None:
                    send(c, '!trap', '=message=no such command', *T); send(c, '!done', *T)
                else:
                    for r in rows: send(c, '!re', *[f'={k}={v}' for k, v in r.items()], *T)
                    send(c, '!done', *T)
            elif cmd == '/cancel':
                send(c, '!trap', '=category=2', '=message=interrupted', f'.tag={attrs["tag"]}')
                send(c, '!done', f'.tag={attrs["tag"]}')
                send(c, '!done', *T)
    except EOFError:
        pass
    c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', PORT)); s.listen(5)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
