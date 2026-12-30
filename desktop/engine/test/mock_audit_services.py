import socket, threading, struct, sys, time
def serve(ip, port, handler):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, port)); s.listen(20)
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=lambda: (handler(c), c.close()), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
def nb(b): return b'\x00' + len(b).to_bytes(3, 'big') + b
def smb(insecure):
    def h(c):
        d = c.recv(4096)
        if d[4:8] == b'\xffSMB':
            if insecure: c.sendall(nb(b'\xffSMB\x72' + b'\x00' * 4 + b'\x98' + b'\x00' * 40))
            return
        if d[4:8] == b'\xfeSMB':
            hdr = b'\xfeSMB' + struct.pack('<H', 64) + b'\x00' * 58
            sec, dia = (0x01, 0x0210) if insecure else (0x03, 0x0311)
            body = struct.pack('<HHH', 65, sec, dia) + b'\x00' * 58
            c.sendall(nb(hdr + body))
    return h
def rdp(insecure):
    def h(c):
        d = c.recv(4096)
        req = struct.unpack('<I', d[15:19])[0]
        if insecure: neg = struct.pack('<BBHI', 2, 0, 8, req)
        elif not (req & 2): neg = struct.pack('<BBHI', 3, 0, 8, 5)
        else: neg = struct.pack('<BBHI', 2, 0, 8, 2)
        x = bytes([14, 0xD0, 0, 0, 0x12, 0x34, 0]) + neg
        c.sendall(b'\x03\x00' + (4 + len(x)).to_bytes(2, 'big') + x)
    return h
def vnc(noauth):
    def h(c):
        c.sendall(b'RFB 003.008\n'); c.recv(12)
        c.sendall(bytes([2, 1, 2]) if noauth else bytes([1, 2])); time.sleep(0.3)
    return h
def ftp(anon):
    def h(c):
        f = c.makefile('rwb')
        c.sendall(b'220 mock FTP\r\n')
        while True:
            l = f.readline()
            if not l: return
            if l.startswith(b'USER'): c.sendall(b'331 Please specify the password.\r\n')
            elif l.startswith(b'PASS'): c.sendall(b'230 Login successful.\r\n' if anon else b'530 Login incorrect.\r\n')
            elif l.startswith(b'QUIT'): c.sendall(b'221 bye\r\n'); return
    return h
def line(resp):
    def h(c): c.recv(100); c.sendall(resp); time.sleep(0.5)
    return h
def http(body):
    def h(c): c.recv(1000); c.sendall(b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n' + body)
    return h
A, B, C = '127.0.0.2', '127.0.0.3', '127.0.0.4'
serve(A, 445, smb(True)); serve(A, 3389, rdp(True)); serve(A, 5900, vnc(True)); serve(A, 21, ftp(True))
serve(B, 445, smb(False)); serve(B, 3389, rdp(False)); serve(B, 5900, vnc(False)); serve(B, 21, ftp(False)); serve(B, 6379, line(b'-NOAUTH Authentication required.\r\n'))
serve(C, 6379, line(b'+PONG\r\n')); serve(C, 11211, line(b'STAT pid 1\r\nSTAT uptime 5\r\nEND\r\n'))
serve(C, 9200, http(b'{"name":"n1","cluster_name":"elk","version":{"number":"7.10.2"}}')); serve(C, 2375, http(b'{"Version":"24.0.5","ApiVersion":"1.43"}'))
print("mocks up", flush=True)
while True: time.sleep(3600)
