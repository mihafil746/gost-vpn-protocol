"""Сверка криптографических примитивов с контрольными значениями стандартов.

Контрольные значения:
  - «Кузнечик» (один блок, ECB) — RFC 7801 / ГОСТ Р 34.12-2015;
  - «Стрибог-256» и «Стрибог-512» — ГОСТ Р 34.11-2012 / RFC 6986 (пример 1).

Запуск:  python tests/test_vectors.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gostcrypto import gostcipher
from gostvpn import crypto

# RFC 7801: K, открытый блок -> шифртекст
KUZ_KEY = bytes.fromhex('8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef')
KUZ_PT = bytes.fromhex('1122334455667700ffeeddccbbaa9988')
KUZ_CT = bytes.fromhex('7f679d90bebc24305a468d42b9d4edcd')

# ГОСТ Р 34.11-2012 / RFC 6986, пример 1 (сообщение длиной 63 байта)
M1 = b'012345678901234567890123456789012345678901234567890123456789012'
STREEBOG256_M1 = '9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500'
STREEBOG512_M1 = ('1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa'
                  '00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48')


def test_kuznechik_block():
    c = gostcipher.new('kuznechik', KUZ_KEY, gostcipher.MODE_ECB)
    assert c.encrypt(KUZ_PT) == KUZ_CT
    print('OK  «Кузнечик»: контрольное значение RFC 7801 совпало')


def test_streebog256():
    assert crypto.streebog(M1).hex() == STREEBOG256_M1
    print('OK  «Стрибог-256»: контрольное значение совпало')


def test_streebog512():
    from gostcrypto import gosthash
    h = gosthash.new('streebog512'); h.update(M1)
    assert h.digest().hex() == STREEBOG512_M1
    print('OK  «Стрибог-512»: контрольное значение совпало')


def test_dh_symmetry():
    s = crypto.SUITES[crypto.DEFAULT_SUITE_ID]
    da, qa = s.generate_keypair()
    db, qb = s.generate_keypair()
    assert s.dh(da, qb) == s.dh(db, qa)
    print('OK  обмен ключами: общий секрет симметричен')


def test_curve_order():
    # проверка корректности арифметики: q * G = точка в бесконечности
    assert crypto._pmul(crypto._Q, crypto._G) is None
    print('OK  кривая: порядок подгруппы подтверждён (q·G = O)')


if __name__ == '__main__':
    for name in sorted(n for n in dir() if n.startswith('test_')):
        globals()[name]()
    print('\nВсе контрольные значения совпали.')
