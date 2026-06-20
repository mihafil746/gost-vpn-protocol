"""Несущий транспорт и подключаемый слой обфускации.

Транспорт реализует интерфейс из двух операций: отправить и принять датаграмму.
Слой обфускации реализует тот же интерфейс и располагается между ядром и
несущим транспортом — это и есть точка подключения, предусмотренная для
последующего этапа. В прототипе обфускация прозрачна (тождественное
преобразование), но интерфейс зафиксирован.
"""
import socket


class Transport:
    def send(self, data: bytes, addr):
        raise NotImplementedError

    def recv(self, timeout=None):
        raise NotImplementedError

    def close(self):
        pass


class UDPTransport(Transport):
    def __init__(self, bind_addr):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(bind_addr)
        self.local_addr = self.sock.getsockname()

    def send(self, data: bytes, addr):
        self.sock.sendto(data, addr)

    def recv(self, timeout=None):
        self.sock.settimeout(timeout)
        try:
            return self.sock.recvfrom(65535)
        except socket.timeout:
            return None, None

    def close(self):
        self.sock.close()


class ObfuscatingTransport(Transport):
    """Подключаемый слой обфускации. Базовая реализация прозрачна; для этапа 3
    достаточно переопределить transform_out / transform_in без изменения ядра."""

    def __init__(self, inner: Transport):
        self.inner = inner
        self.local_addr = getattr(inner, 'local_addr', None)

    def transform_out(self, data: bytes) -> bytes:
        return data

    def transform_in(self, data: bytes) -> bytes:
        return data

    def send(self, data: bytes, addr):
        self.inner.send(self.transform_out(data), addr)

    def recv(self, timeout=None):
        data, addr = self.inner.recv(timeout)
        if data is None:
            return None, None
        return self.transform_in(data), addr

    def close(self):
        self.inner.close()
