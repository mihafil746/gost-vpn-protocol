"""Функциональные проверки ядра на соответствие спецификации.

Запуск:  python -m pytest tests/test_core.py -v
или:      python tests/test_core.py
"""
import os
import sys
import struct

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gostvpn import crypto, messages
from gostvpn.noise import HandshakeState, HandshakeError
from gostvpn.session import TransportSession

SUITE = crypto.SUITES[crypto.DEFAULT_SUITE_ID]
OFFERED = bytes([1]) + struct.pack('>H', crypto.DEFAULT_SUITE_ID)
SEL = struct.pack('>H', crypto.DEFAULT_SUITE_ID)


def _run_handshake(offered_init=OFFERED, offered_resp=OFFERED):
    init_kp = SUITE.generate_keypair()
    resp_kp = SUITE.generate_keypair()
    hi = HandshakeState(SUITE, True, init_kp, offered_init, remote_static_pub=resp_kp[1])
    hr = HandshakeState(SUITE, False, resp_kp, offered_resp)
    e1, es, ep = hi.write_msg1(b'\x00' * 12)
    hr.read_msg1(e1, es, ep)
    e2, ep2 = hr.write_msg2(SEL)
    hi.read_msg2(SEL, e2, ep2)
    return hi, hr


def test_handshake_keys_agree():
    hi, hr = _run_handshake()
    assert hi.send_key == hr.recv_key
    assert hi.recv_key == hr.send_key
    assert hi.handshake_hash == hr.handshake_hash
    print('OK  рукопожатие: ключи и стенограмма согласованы')


def test_transport_roundtrip():
    hi, hr = _run_handshake()
    si = TransportSession(hi.send_key, hi.recv_key, 1, 2, SUITE)
    sr = TransportSession(hr.send_key, hr.recv_key, 2, 1, SUITE)
    msg = b'\x45\x00secret IP packet payload'
    blob = si.encrypt(msg)
    assert sr.decrypt(blob) == msg
    print('OK  транспорт: дешифрование совпадает с исходным пакетом')


def test_replay_rejected():
    hi, hr = _run_handshake()
    si = TransportSession(hi.send_key, hi.recv_key, 1, 2, SUITE)
    sr = TransportSession(hr.send_key, hr.recv_key, 2, 1, SUITE)
    blob = si.encrypt(b'once')
    assert sr.decrypt(blob) == b'once'
    assert sr.decrypt(blob) is None        # повтор отвергается
    print('OK  защита от воспроизведения: повтор отвергнут')


def test_tamper_rejected():
    hi, hr = _run_handshake()
    si = TransportSession(hi.send_key, hi.recv_key, 1, 2, SUITE)
    sr = TransportSession(hr.send_key, hr.recv_key, 2, 1, SUITE)
    blob = bytearray(si.encrypt(b'integrity'))
    blob[-1] ^= 0x01                        # искажение метки
    assert sr.decrypt(bytes(blob)) is None
    print('OK  целостность: искажённая запись отвергнута')


def test_downgrade_detected():
    # инициатор объявил один набор, противник подменил перечень -> рукопожатие срывается
    init_kp = SUITE.generate_keypair()
    resp_kp = SUITE.generate_keypair()
    hi = HandshakeState(SUITE, True, init_kp, OFFERED, remote_static_pub=resp_kp[1])
    tampered = bytes([1]) + struct.pack('>H', 0x00FF)   # искажённый перечень у ответчика
    hr = HandshakeState(SUITE, False, resp_kp, tampered)
    e1, es, ep = hi.write_msg1(b'\x00' * 12)
    try:
        hr.read_msg1(e1, es, ep)
        raise AssertionError('подмена согласования не обнаружена')
    except HandshakeError:
        print('OK  защита от downgrade: подмена перечня наборов обнаружена')


def test_reorder_within_window():
    hi, hr = _run_handshake()
    si = TransportSession(hi.send_key, hi.recv_key, 1, 2, SUITE)
    sr = TransportSession(hr.send_key, hr.recv_key, 2, 1, SUITE)
    blobs = [si.encrypt(b'pkt-%d' % i) for i in range(5)]
    # приём в обратном порядке (переупорядочение в пределах окна)
    for b in reversed(blobs):
        assert sr.decrypt(b) is not None
    # повтор любого из них теперь отвергается
    assert sr.decrypt(blobs[2]) is None
    print('OK  окно: переупорядочение принято, повтор отвергнут')


if __name__ == '__main__':
    for name in sorted(n for n in dir() if n.startswith('test_')):
        globals()[name]()
    print('\nВсе функциональные проверки пройдены.')
