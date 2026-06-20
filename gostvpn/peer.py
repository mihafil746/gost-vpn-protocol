"""Узел протокола: связывает рукопожатие, транспортные сеансы и несущий
транспорт; реализует диспетчеризацию входящих датаграмм и цикл приёма.
"""
import os
import time
import struct
import threading

from . import crypto, messages
from .noise import HandshakeState, HandshakeError
from .session import TransportSession

LABEL_MAC1 = b'mac1----GOSTVPN--'
ZERO_MAC = b'\x00' * messages.MAC_LEN


def _mac1(addressee_static_pub: bytes, msg_prefix: bytes) -> bytes:
    key = crypto.streebog(LABEL_MAC1 + addressee_static_pub)
    return crypto.hmac_streebog(key, msg_prefix)[:messages.MAC_LEN]


def _rand_index() -> int:
    return struct.unpack('>I', os.urandom(4))[0]


class Node:
    def __init__(self, transport, static_keypair, name='node'):
        self.transport = transport
        self.s_priv, self.s_pub = static_keypair
        self.name = name
        self.suite = crypto.SUITES[crypto.DEFAULT_SUITE_ID]
        self.offered = bytes([1]) + struct.pack('>H', crypto.DEFAULT_SUITE_ID)
        self.peers_addr = {}                 # pub -> addr
        self._pending = {}                   # local_index -> dict(hs, peer_pub, event)
        self._sessions_by_index = {}         # local_index -> TransportSession
        self._sessions_by_peer = {}          # peer_pub -> TransportSession
        self.inbox = []                      # принятые расшифрованные пакеты
        self._running = False
        self._lock = threading.Lock()

    def add_peer(self, pub: bytes, addr):
        self.peers_addr[pub] = addr

    # ------------------------- инициатор -------------------------
    def initiate(self, peer_pub: bytes):
        hs = HandshakeState(self.suite, initiator=True,
                            static_keypair=(self.s_priv, self.s_pub),
                            offered_suites=self.offered, remote_static_pub=peer_pub)
        local_index = _rand_index()
        ts = struct.pack('>Q', time.time_ns())[:12].ljust(12, b'\x00')
        e_pub, enc_static, enc_payload = hs.write_msg1(ts)
        body = messages.pack_hs1(local_index, [crypto.DEFAULT_SUITE_ID], e_pub,
                                 enc_static, enc_payload, ZERO_MAC, ZERO_MAC)
        prefix = body[:-2 * messages.MAC_LEN]
        mac1 = _mac1(peer_pub, prefix)
        msg = prefix + mac1 + ZERO_MAC
        event = threading.Event()
        self._pending[local_index] = dict(hs=hs, peer_pub=peer_pub, event=event)
        self.transport.send(msg, self.peers_addr[peer_pub])
        return event

    # ------------------------- диспетчер -------------------------
    def handle(self, data: bytes, addr):
        if not data:
            return
        t = data[0]
        if t == messages.TYPE_HS1:
            self._handle_hs1(data, addr)
        elif t == messages.TYPE_HS2:
            self._handle_hs2(data, addr)
        elif t == messages.TYPE_TRANSPORT:
            self._handle_transport(data, addr)

    def _handle_hs1(self, data, addr):
        m = messages.unpack_hs1(data)
        if _mac1(self.s_pub, data[:m['mac_offset']]) != m['mac1']:
            return                            # дешёвый отсев чужих датаграмм
        hs = HandshakeState(self.suite, initiator=False,
                            static_keypair=(self.s_priv, self.s_pub),
                            offered_suites=messages._suites_encode(m['suites']))
        try:
            hs.read_msg1(m['e_pub'], m['enc_static'], m['enc_payload'])
        except HandshakeError:
            return
        peer_pub = hs.peer_static
        local_index = _rand_index()
        e_pub, enc_payload = hs.write_msg2(struct.pack('>H', crypto.DEFAULT_SUITE_ID))
        body = messages.pack_hs2(local_index, m['sender_index'],
                                 crypto.DEFAULT_SUITE_ID, e_pub, enc_payload, ZERO_MAC, ZERO_MAC)
        prefix = body[:-2 * messages.MAC_LEN]
        msg = prefix + _mac1(peer_pub, prefix) + ZERO_MAC
        sess = TransportSession(hs.send_key, hs.recv_key, local_index,
                                m['sender_index'], self.suite)
        sess.peer_pub = peer_pub
        self._register(sess, peer_pub, addr)
        self.peers_addr[peer_pub] = addr
        self.transport.send(msg, addr)

    def _handle_hs2(self, data, addr):
        m = messages.unpack_hs2(data)
        pend = self._pending.get(m['receiver_index'])
        if pend is None:
            return
        hs = pend['hs']
        try:
            hs.read_msg2(struct.pack('>H', m['selected_suite']), m['e_pub'], m['enc_payload'])
        except HandshakeError:
            return
        sess = TransportSession(hs.send_key, hs.recv_key, m['receiver_index'],
                                m['sender_index'], self.suite)
        sess.peer_pub = pend['peer_pub']
        self._register(sess, pend['peer_pub'], addr)
        del self._pending[m['receiver_index']]
        pend['event'].set()

    def _handle_transport(self, data, addr):
        m = messages.unpack_transport(data)
        sess = self._sessions_by_index.get(m['receiver_index'])
        if sess is None:
            return
        pt = sess.decrypt(data)
        if pt is None:
            return
        self.peers_addr[sess.peer_pub] = addr        # поддержка мобильности
        with self._lock:
            self.inbox.append((sess.peer_pub, pt))

    def _register(self, sess, peer_pub, addr):
        self._sessions_by_index[sess.local_index] = sess
        self._sessions_by_peer[peer_pub] = sess

    # ------------------------- передача данных -------------------------
    def send_data(self, peer_pub: bytes, packet: bytes):
        sess = self._sessions_by_peer.get(peer_pub)
        if sess is None:
            raise RuntimeError('нет установленного сеанса с партнёром')
        self.transport.send(sess.encrypt(packet), self.peers_addr[peer_pub])

    def session_for(self, peer_pub):
        return self._sessions_by_peer.get(peer_pub)

    # ------------------------- цикл приёма -------------------------
    def run_forever(self):
        self._running = True
        while self._running:
            data, addr = self.transport.recv(timeout=0.2)
            if data is not None:
                self.handle(data, addr)

    def start(self):
        self._thread = threading.Thread(target=self.run_forever, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        self.transport.close()
