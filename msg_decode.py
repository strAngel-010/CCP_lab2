from pathlib import Path
import struct
import socket


PCAP_PATH = "4.pcapng"
START_PACKET_NUMBER = 100
THRESHOLD = 1.25225


def parse_pcapng_packets(path: str):
    data = Path(path).read_bytes()
    offset = 0
    endian = "<"
    interfaces = []
    packets = []

    while offset + 12 <= len(data):
        block_type = struct.unpack_from(endian + "I", data, offset)[0]
        block_len = struct.unpack_from(endian + "I", data, offset + 4)[0]

        body = data[offset + 8 : offset + block_len - 4]

        if block_type == 0x0A0D0D0A:
            interfaces = []

        elif block_type == 0x00000001:
            ts_resolution = 1e-6
            pos = 8

            while pos + 4 <= len(body):
                code, length = struct.unpack_from(endian + "HH", body, pos)
                pos += 4

                if code == 0:
                    break

                value = body[pos : pos + length]

                if code == 9 and length >= 1:
                    raw = value[0]
                    if raw & 0x80:
                        ts_resolution = 2 ** -(raw & 0x7F)
                    else:
                        ts_resolution = 10 ** (-raw)

                pos += (length + 3) & ~3

            interfaces.append({"ts_resolution": ts_resolution})

        elif block_type == 0x00000006:
            interface_id, ts_high, ts_low, caplen, origlen = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            packet_data = body[20 : 20 + caplen]
            raw_ts = (ts_high << 32) | ts_low
            ts = raw_ts * interfaces[interface_id]["ts_resolution"]
            packets.append((ts, packet_data))

        offset += block_len

    return packets


def decode_loopback_udp(packet_bytes: bytes):
    if len(packet_bytes) < 4 + 20 + 8:
        return None

    af = struct.unpack("<I", packet_bytes[:4])[0]
    if af != 2:
        return None

    ip = packet_bytes[4:]
    if (ip[0] >> 4) != 4:
        return None

    ihl = (ip[0] & 0x0F) * 4
    if ip[9] != 17:
        return None

    src_ip = socket.inet_ntoa(ip[12:16])
    dst_ip = socket.inet_ntoa(ip[16:20])
    src_port, dst_port, udp_len, checksum = struct.unpack("!HHHH", ip[ihl : ihl + 8])

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
    }


def extract_udp_timestamps(path: str):
    packets = parse_pcapng_packets(path)
    timestamps = []

    for ts, raw in packets:
        info = decode_loopback_udp(raw)
        if info is not None:
            timestamps.append(ts)

    timestamps.sort()
    return timestamps


def intervals_to_bits(deltas, threshold: float):
    bits = []
    for delta in deltas:
        if delta < threshold:
            bits.append("0")
        else:
            bits.append("1")
    return "".join(bits)


def bits_to_text(bit_string: str, offset: int = 0):
    bit_string = bit_string[offset:]
    usable_len = (len(bit_string) // 8) * 8
    bit_string = bit_string[:usable_len]

    data = bytearray()
    for i in range(0, usable_len, 8):
        byte_bits = bit_string[i : i + 8]
        data.append(int(byte_bits, 2))

    return bytes(data).decode("ascii", errors="replace")


def main():
    timestamps = extract_udp_timestamps(PCAP_PATH)

    segment_timestamps = timestamps[START_PACKET_NUMBER - 1 :]

    deltas = [
        segment_timestamps[i] - segment_timestamps[i - 1]
        for i in range(1, len(segment_timestamps))
    ]

    bits = intervals_to_bits(deltas, THRESHOLD)
    message = bits_to_text(bits, offset=0)

    print(f"Всего UDP-пакетов: {len(timestamps)}")
    print(f"Начало участка: пакет №{START_PACKET_NUMBER}")
    print(f"Число пакетов в участке: {len(segment_timestamps)}")
    print(f"Число межпакетных интервалов: {len(deltas)}")
    print(f"Используемый порог: {THRESHOLD:.5f} с")
    print()
    print("Битовая последовательность:")
    print(bits)
    print()
    print("Декодированное сообщение:")
    print(message)


if __name__ == "__main__":
    main()