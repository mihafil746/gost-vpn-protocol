"""Формат сообщений на проводе: рукопожатие (сообщения 1 и 2) и транспортные
записи. Размеры полей соответствуют таблицам 5–7 спецификации.
"""
import struct

TYPE_HS1 = 1
TYPE_HS2 = 2
TYPE_TRANSPORT = 4

MAC_LEN = 16
INDEX_LEN = 4
EPUB_LEN = 64          # сериализованный открытый ключ ГОСТ Р 34.10-2012
ENC_STATIC_LEN = 64 + 16   # статический ключ + метка AEAD
ENC_TS_LEN = 12 + 16       # метка времени + метка AEAD


def _suites_encode(suites):
    return bytes([len(suites)]) + b''.join(struct.pack('>H', s) for s in suites)


def _suites_decode(buf, off):
    n = buf[off]
    off += 1
    suites = [struct.unpack_from('>H', buf, off + 2 * i)[0] for i in range(n)]
    return suites, off + 2 * n


def pack_hs1(sender_index, offered_suites, e_pub, enc_static, enc_payload, mac1, mac2):
    body = (bytes([TYPE_HS1]) + b'\x00\x00\x00'
            + struct.pack('>I', sender_index)
            + _suites_encode(offered_suites)
            + e_pub + enc_static + enc_payload)
    return body + mac1 + mac2


def unpack_hs1(data):
    if data[0] != TYPE_HS1:
        raise ValueError('не первое сообщение рукопожатия')
    off = 4
    sender_index = struct.unpack_from('>I', data, off)[0]; off += 4
    suites, off = _suites_decode(data, off)
    e_pub = data[off:off + EPUB_LEN]; off += EPUB_LEN
    enc_static = data[off:off + ENC_STATIC_LEN]; off += ENC_STATIC_LEN
    enc_payload = data[off:off + ENC_TS_LEN]; off += ENC_TS_LEN
    mac1 = data[off:off + MAC_LEN]; off += MAC_LEN
    mac2 = data[off:off + MAC_LEN]
    return dict(sender_index=sender_index, suites=suites, e_pub=e_pub,
                enc_static=enc_static, enc_payload=enc_payload, mac1=mac1, mac2=mac2,
                mac_offset=len(data) - 2 * MAC_LEN)


def pack_hs2(sender_index, receiver_index, selected_suite, e_pub, enc_payload, mac1, mac2):
    body = (bytes([TYPE_HS2]) + b'\x00\x00\x00'
            + struct.pack('>I', sender_index)
            + struct.pack('>I', receiver_index)
            + struct.pack('>H', selected_suite)
            + e_pub + enc_payload)
    return body + mac1 + mac2


def unpack_hs2(data):
    if data[0] != TYPE_HS2:
        raise ValueError('не второе сообщение рукопожатия')
    off = 4
    sender_index = struct.unpack_from('>I', data, off)[0]; off += 4
    receiver_index = struct.unpack_from('>I', data, off)[0]; off += 4
    selected_suite = struct.unpack_from('>H', data, off)[0]; off += 2
    e_pub = data[off:off + EPUB_LEN]; off += EPUB_LEN
    enc_payload = data[off:-2 * MAC_LEN]
    mac1 = data[-2 * MAC_LEN:-MAC_LEN]
    mac2 = data[-MAC_LEN:]
    return dict(sender_index=sender_index, receiver_index=receiver_index,
                selected_suite=selected_suite, e_pub=e_pub, enc_payload=enc_payload,
                mac1=mac1, mac2=mac2, mac_offset=len(data) - 2 * MAC_LEN)


def transport_header(receiver_index, counter):
    return bytes([TYPE_TRANSPORT]) + b'\x00\x00\x00' + struct.pack('>I', receiver_index) + struct.pack('>Q', counter)


def pack_transport(receiver_index, counter, ciphertext):
    return transport_header(receiver_index, counter) + ciphertext


def unpack_transport(data):
    if data[0] != TYPE_TRANSPORT:
        raise ValueError('не транспортное сообщение')
    receiver_index = struct.unpack_from('>I', data, 4)[0]
    counter = struct.unpack_from('>Q', data, 8)[0]
    header = data[:16]
    ciphertext = data[16:]
    return dict(receiver_index=receiver_index, counter=counter, header=header, ciphertext=ciphertext)
