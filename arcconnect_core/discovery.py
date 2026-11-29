import json
import socket
import struct
import threading
import time
import uuid

GROUP = "239.255.23.100"
PORT = 50000
INTERVAL = 2 
TIMEOUT = 3 * INTERVAL

class Discovery:
    def __init__(self, name, extra=None, in_join=None, in_out=None):
        self.id = str(uuid.uuid4())
        self.name = name
        self.extra = extra or {}
        self.inJoin = in_join
        self.inOut = in_out
        self.devices = { }
        self._lock = threading.Lock()
        self._running = threading.Event()
    
    def start(self):
        self._running.set()
        for target in (self._announce, self._listen, self._cleanup):
            threading.Thread(target=target,daemon=True).start()

    def stop(self):
        self._running.clear()

    def _announce(self):
        s = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        msg = json.dumps({"id": self.id, "name": self.name, **self.extra}).encode()
        while self._running.is_set():
            s.sendto(msg,(GROUP,PORT))
            time.sleep(INTERVAL)
    
    def _listen(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR, 1)
        s.bind(("", PORT))
        mreq = struct.pack("4sI",socket.inet_aton(GROUP),socket.INADDR_ANY)
        s.setsockopt(socket.IPPROTO_IP,socket.IP_ADD_MEMBERSHIP,mreq)
        s.settimeout(1)
        while self._running.is_set():
            try:
                data, (ip, _) = s.recvfrom(2048)
                info = json.loads(data)
            except (socket.timeout,ValueError):
                continue
            if info.get("id") == self.id:
                continue
            new = False
            with self._lock:
                new = info["id"] not in self.devices
                self.devices[info["id"]] = {**info, "ip":ip, "last_seen":time.time()}
            if new and self.inJoin:
                self.inJoin(self.devices[info["id"]])
    
    def _cleanup(self):
        while self._running.is_set():
            now = time.time()
            with self._lock:
                expired = [i for i,d in self.devices.items()
                            if now - d["last_seen"] > TIMEOUT]
                removed = [self.devices.pop(i) for i in expired]
            for d in removed:
                if self.inOut:
                    self.inOut(d)
            time.sleep(1)

if __name__ == "__main__":
    d = Discovery(
        socket.gethostname(),
        in_join=lambda x: print(f"+ {x['name']} ({x['ip']})"),
        in_out=lambda x: print(f"- {x['name']} ({x['ip']})"),
    )
    d.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:  
        d.stop()