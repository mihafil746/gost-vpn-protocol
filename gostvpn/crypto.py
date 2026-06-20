"""Криптопровайдер ядра протокола.

Реализует операции, требуемые ядром, на отечественных алгоритмах:
  - HASH / HMAC / HKDF        — на основе «Стрибог» (ГОСТ Р 34.11-2012);
  - DH                        — на эллиптической кривой ГОСТ Р 34.10-2012;
  - AEAD                      — Encrypt-then-MAC: «Кузнечик» в режиме гаммирования
                                + HMAC-«Стрибог» (в спецификации целевым является
                                режим MGM; он подключается через тот же интерфейс).

Все алгоритмы вызываются ядром только через объект набора (класс GostSuite),
что и обеспечивает криптоагильность: замена набора не затрагивает логику ядра.
"""
import os
from gostcrypto import gosthash, gosthmac, gostcipher, gostsignature

HASHLEN = 32      # длина результата «Стрибог-256», байт
DHLEN = 64        # сериализованный открытый ключ (x || y), байт
AEAD_TAG = 16     # длина метки целостности, байт
AEAD_KEY = 32     # длина ключа AEAD, байт

# --- параметры кривой ГОСТ Р 34.10-2012 (256 бит) берутся из библиотеки ---
_C = gostsignature.CURVES_R_1323565_1_024_2019['id-tc26-gost-3410-2012-256-paramSetA']
_P, _A, _B, _Q, _GX, _GY = _C['p'], _C['a'], _C['b'], _C['q'], _C['x'], _C['y']
_G = (_GX, _GY)


# ----------------------------- арифметика на кривой -----------------------------
def _inv(x):
    return pow(x % _P, _P - 2, _P)


def _padd(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if P == Q:
        lam = ((3 * x1 * x1 + _A) * _inv(2 * y1)) % _P
    else:
        lam = ((y2 - y1) * _inv(x2 - x1)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _pmul(k, P):
    R = None
    k %= _Q
    while k > 0:
        if k & 1:
            R = _padd(R, P)
        P = _padd(P, P)
        k >>= 1
    return R


def _point_to_bytes(P):
    x, y = P
    return x.to_bytes(32, 'big') + y.to_bytes(32, 'big')


def _bytes_to_point(b):
    return (int.from_bytes(b[:32], 'big'), int.from_bytes(b[32:64], 'big'))


# ------------------------------- симметричные примитивы -------------------------
def streebog(data: bytes) -> bytes:
    h = gosthash.new('streebog256')
    h.update(data)
    return h.digest()


def hmac_streebog(key: bytes, data: bytes) -> bytes:
    if len(key) < 32:
        key = key + b'\x00' * (32 - len(key))
    m = gosthmac.new('HMAC_GOSTR3411_2012_256', key)
    m.update(data)
    return m.digest()


def hkdf(chaining_key: bytes, ikm: bytes, num_outputs: int):
    """HKDF на HMAC-«Стрибог» (извлечение и расширение). Возвращает num_outputs
    блоков по HASHLEN байт (как операция HKDF в каркасе Noise)."""
    temp_key = hmac_streebog(chaining_key, ikm)
    out = []
    prev = b''
    for i in range(1, num_outputs + 1):
        prev = hmac_streebog(temp_key, prev + bytes([i]))
        out.append(prev)
    return out


def _ctr_iv(nonce: int) -> bytes:
    return nonce.to_bytes(8, 'big')


def aead_seal(key: bytes, nonce: int, plaintext: bytes, ad: bytes) -> bytes:
    enc_key = key[:32]
    mac_key = streebog(b'GOSTVPN-mac-key' + key)[:32]
    cipher = gostcipher.new('kuznechik', enc_key, gostcipher.MODE_CTR, init_vect=_ctr_iv(nonce))
    ct = bytes(cipher.encrypt(plaintext)) if plaintext else b''
    tag = hmac_streebog(mac_key, ad + len(ad).to_bytes(8, 'big') + ct + nonce.to_bytes(8, 'big'))[:AEAD_TAG]
    return ct + tag


def aead_open(key: bytes, nonce: int, blob: bytes, ad: bytes):
    if len(blob) < AEAD_TAG:
        return None
    enc_key = key[:32]
    mac_key = streebog(b'GOSTVPN-mac-key' + key)[:32]
    ct, tag = blob[:-AEAD_TAG], blob[-AEAD_TAG:]
    expect = hmac_streebog(mac_key, ad + len(ad).to_bytes(8, 'big') + ct + nonce.to_bytes(8, 'big'))[:AEAD_TAG]
    if not _ct_equal(expect, tag):
        return None
    if not ct:
        return b''
    cipher = gostcipher.new('kuznechik', enc_key, gostcipher.MODE_CTR, init_vect=_ctr_iv(nonce))
    return bytes(cipher.decrypt(ct))


def _ct_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0


# ------------------------------- объект набора ---------------------------------
class GostSuite:
    """Криптонабор по умолчанию (отечественный контур)."""
    SUITE_ID = 0x0001
    NAME = b'GOSTVPN_IK_GOST3410A_KuznechikCTR_Streebog256_v1'
    DHLEN = DHLEN
    HASHLEN = HASHLEN
    AEAD_TAG = AEAD_TAG

    def generate_keypair(self):
        priv = int.from_bytes(os.urandom(48), 'big') % (_Q - 1) + 1
        pub = _point_to_bytes(_pmul(priv, _G))
        return priv, pub

    def dh(self, priv: int, pub_bytes: bytes) -> bytes:
        shared_point = _pmul(priv, _bytes_to_point(pub_bytes))
        return streebog(_point_to_bytes(shared_point))

    hash = staticmethod(streebog)
    hmac = staticmethod(hmac_streebog)
    hkdf = staticmethod(hkdf)
    aead_seal = staticmethod(aead_seal)
    aead_open = staticmethod(aead_open)


# реестр наборов: основа криптоагильности (новый набор добавляется сюда)
SUITES = {GostSuite.SUITE_ID: GostSuite()}
DEFAULT_SUITE_ID = GostSuite.SUITE_ID


def get_suite(suite_id: int) -> GostSuite:
    return SUITES.get(suite_id)
