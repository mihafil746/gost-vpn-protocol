"""Транспортный сеанс: защита записей (AEAD), нумерация, скользящее окно защиты
от воспроизведения и пороги перевыработки ключей.
"""
import time
from . import messages

WINDOW_BITS = 1024            # ширина окна защиты от воспроизведения
COUNTER_MAX = (1 << 64) - 1

# пороги перевыработки; для шифра с коротким блоком («Магма») задаются жёстче
REKEY_AFTER_MESSAGES = 1 << 40
REKEY_AFTER_SECONDS = 120


class TransportSession:
    def __init__(self, send_key, recv_key, local_index, remote_index, suite):
        self.send_key = send_key
        self.recv_key = recv_key
        self.local_index = local_index      # наш индекс (его укажет партнёр как получателя)
        self.remote_index = remote_index    # индекс партнёра
        self.suite = suite
        self.send_counter = 0
        self._recv_max = 0
        self._recv_window = 0
        self.created = time.time()

    # ----- отправка -----
    def encrypt(self, packet: bytes) -> bytes:
        counter = self.send_counter
        if counter > COUNTER_MAX:
            raise OverflowError('счётчик исчерпан, требуется перевыработка ключей')
        header = messages.transport_header(self.remote_index, counter)
        ct = self.suite.aead_seal(self.send_key, counter, packet, header)
        self.send_counter += 1
        return messages.pack_transport(self.remote_index, counter, ct)

    # ----- приём -----
    def decrypt(self, data: bytes):
        msg = messages.unpack_transport(data)
        counter = msg['counter']
        if not self._replay_ok(counter):
            return None
        pt = self.suite.aead_open(self.recv_key, counter, msg['ciphertext'], msg['header'])
        if pt is None:
            return None
        self._replay_commit(counter)
        return pt

    def _replay_ok(self, counter):
        if counter > self._recv_max:
            return True
        if counter + WINDOW_BITS <= self._recv_max:
            return False                       # слишком старая запись
        return not (self._recv_window >> (self._recv_max - counter)) & 1

    def _replay_commit(self, counter):
        if counter > self._recv_max:
            shift = counter - self._recv_max
            self._recv_window = ((self._recv_window << shift) | 1) & ((1 << WINDOW_BITS) - 1)
            self._recv_max = counter
        else:
            self._recv_window |= 1 << (self._recv_max - counter)

    def needs_rekey(self):
        return (self.send_counter >= REKEY_AFTER_MESSAGES
                or time.time() - self.created >= REKEY_AFTER_SECONDS)

    def zeroize(self):
        self.send_key = self.recv_key = None
