"""Демонстрация: два узла на локальном интерфейсе устанавливают защищённый
сеанс и обмениваются зашифрованными пакетами. Выводит время рукопожатия и
пропускную способность ядра по пользовательскому полезному трафику.

Запуск:  python demo.py [N]
где N — число транспортных пакетов для замера (по умолчанию 2000).
"""
import sys
import time

from gostvpn import crypto
from gostvpn.transport import UDPTransport, ObfuscatingTransport
from gostvpn.peer import Node

RESP_ADDR = ('127.0.0.1', 51820)
INIT_ADDR = ('127.0.0.1', 51821)


def make_node(bind_addr, name):
    keypair = crypto.SUITES[crypto.DEFAULT_SUITE_ID].generate_keypair()
    transport = ObfuscatingTransport(UDPTransport(bind_addr))
    return Node(transport, keypair, name=name)


def main():
    n_packets = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    payload = b'\x45\x00' + b'\x00' * 62      # имитация IP-пакета, 64 байта

    responder = make_node(RESP_ADDR, 'responder')
    initiator = make_node(INIT_ADDR, 'initiator')
    responder.add_peer(initiator.s_pub, INIT_ADDR)
    initiator.add_peer(responder.s_pub, RESP_ADDR)

    responder.start()
    initiator.start()

    t0 = time.perf_counter()
    event = initiator.initiate(responder.s_pub)
    if not event.wait(timeout=5):
        print('РУКОПОЖАТИЕ: НЕ ВЫПОЛНЕНО')
        responder.stop(); initiator.stop(); return
    t_handshake = (time.perf_counter() - t0) * 1000
    print('Рукопожатие выполнено за %.2f мс' % t_handshake)

    # ждём, пока ответчик зарегистрирует сеанс
    for _ in range(50):
        if responder.session_for(initiator.s_pub):
            break
        time.sleep(0.02)

    # передача N пакетов
    t0 = time.perf_counter()
    for _ in range(n_packets):
        initiator.send_data(responder.s_pub, payload)
    # ждём приёма
    deadline = time.time() + 10
    while len(responder.inbox) < n_packets and time.time() < deadline:
        time.sleep(0.005)
    dt = time.perf_counter() - t0
    received = len(responder.inbox)

    ok_payload = all(p == payload for _, p in responder.inbox)
    mbps = (received * len(payload) * 8) / dt / 1e6 if dt > 0 else 0
    pps = received / dt if dt > 0 else 0

    print('Передано пакетов:      %d' % n_packets)
    print('Принято и расшифровано: %d' % received)
    print('Целостность нагрузки:   %s' % ('да' if ok_payload else 'НЕТ'))
    print('Время передачи:         %.3f с' % dt)
    print('Пропускная способность: %.2f Мбит/с  (%.0f пакетов/с)' % (mbps, pps))

    responder.stop()
    initiator.stop()


if __name__ == '__main__':
    main()
