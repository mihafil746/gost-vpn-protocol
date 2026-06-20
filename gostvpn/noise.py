"""Установление соединения: симметричное состояние и рукопожатие по паттерну IK.

Реализованы операции каркаса Noise (MixHash, MixKey, EncryptAndHash,
DecryptAndHash, Split), инстанцированные примитивами криптопровайдера, и
конечный автомат рукопожатия из двух сообщений. Согласуемые криптонаборы
подмешиваются в стенограмму, что обеспечивает защиту от понижения стойкости.
"""


class HandshakeError(Exception):
    pass


class SymmetricState:
    def __init__(self, suite, protocol_name: bytes):
        self.suite = suite
        if len(protocol_name) <= suite.HASHLEN:
            self.h = protocol_name + b'\x00' * (suite.HASHLEN - len(protocol_name))
        else:
            self.h = suite.hash(protocol_name)
        self.ck = self.h
        self.k = None
        self.n = 0

    def mix_hash(self, data: bytes):
        self.h = self.suite.hash(self.h + data)

    def mix_key(self, ikm: bytes):
        self.ck, self.k = self.suite.hkdf(self.ck, ikm, 2)
        self.n = 0

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        if self.k is None:
            self.mix_hash(plaintext)
            return plaintext
        ct = self.suite.aead_seal(self.k, self.n, plaintext, self.h)
        self.n += 1
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        if self.k is None:
            self.mix_hash(ciphertext)
            return ciphertext
        pt = self.suite.aead_open(self.k, self.n, ciphertext, self.h)
        if pt is None:
            raise HandshakeError('ошибка проверки целостности при расшифровании')
        self.n += 1
        self.mix_hash(ciphertext)
        return pt

    def split(self):
        return self.suite.hkdf(self.ck, b'', 2)


class HandshakeState:
    """IK-рукопожатие. Инициатор заранее знает статический ключ ответчика."""

    def __init__(self, suite, initiator: bool, static_keypair, offered_suites: bytes,
                 remote_static_pub: bytes = None):
        self.suite = suite
        self.initiator = initiator
        self.s_priv, self.s_pub = static_keypair
        self.rs_pub = remote_static_pub          # известен инициатору заранее
        self.e_priv = self.e_pub = None
        self.re_pub = None                       # эфемерный ключ партнёра
        self.peer_static = remote_static_pub     # для ответчика заполняется из msg1
        self.send_key = self.recv_key = None
        self.handshake_hash = None
        self.ss = SymmetricState(suite, suite.NAME)
        # привязка согласования к стенограмме (защита от downgrade)
        self.ss.mix_hash(offered_suites)
        # предварительное сообщение паттерна IK: статический ключ ответчика
        pre = self.rs_pub if initiator else self.s_pub
        self.ss.mix_hash(pre)

    # ---- инициатор ----
    def write_msg1(self, payload: bytes):
        self.e_priv, self.e_pub = self.suite.generate_keypair()
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(self.suite.dh(self.e_priv, self.rs_pub))          # es
        enc_static = self.ss.encrypt_and_hash(self.s_pub)
        self.ss.mix_key(self.suite.dh(self.s_priv, self.rs_pub))          # ss
        enc_payload = self.ss.encrypt_and_hash(payload)
        return self.e_pub, enc_static, enc_payload

    def read_msg2(self, selected_suite: bytes, re_pub: bytes, enc_payload: bytes):
        self.ss.mix_hash(selected_suite)
        self.re_pub = re_pub
        self.ss.mix_hash(re_pub)
        self.ss.mix_key(self.suite.dh(self.e_priv, re_pub))               # ee
        self.ss.mix_key(self.suite.dh(self.s_priv, re_pub))               # se
        payload = self.ss.decrypt_and_hash(enc_payload)
        t1, t2 = self.ss.split()
        self.send_key, self.recv_key = t1, t2
        self.handshake_hash = self.ss.h
        return payload

    # ---- ответчик ----
    def read_msg1(self, re_pub: bytes, enc_static: bytes, enc_payload: bytes):
        self.re_pub = re_pub
        self.ss.mix_hash(re_pub)
        self.ss.mix_key(self.suite.dh(self.s_priv, re_pub))               # es
        self.peer_static = self.ss.decrypt_and_hash(enc_static)
        self.ss.mix_key(self.suite.dh(self.s_priv, self.peer_static))     # ss
        payload = self.ss.decrypt_and_hash(enc_payload)
        return payload

    def write_msg2(self, selected_suite: bytes, payload: bytes = b''):
        self.ss.mix_hash(selected_suite)
        self.e_priv, self.e_pub = self.suite.generate_keypair()
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(self.suite.dh(self.e_priv, self.re_pub))          # ee
        self.ss.mix_key(self.suite.dh(self.e_priv, self.peer_static))     # se
        enc_payload = self.ss.encrypt_and_hash(payload)
        t1, t2 = self.ss.split()
        self.recv_key, self.send_key = t1, t2          # зеркально инициатору
        self.handshake_hash = self.ss.h
        return self.e_pub, enc_payload
