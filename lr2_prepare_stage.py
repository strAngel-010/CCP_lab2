from pathlib import Path
import struct
import socket
import numpy as np
import matplotlib.pyplot as plt


pcap_path = Path("4.pcapng")
out_img1 = Path("lr2_histogram_all_dump.png")
out_img2 = Path("lr2_histogram_100_dump.png")


def parse_pcapng_packets(path: Path):
    data = path.read_bytes()
    offset = 0
    endian = "<"
    interfaces = []
    packets = []

    while offset + 12 <= len(data):
        block_type = struct.unpack_from(endian + "I", data, offset)[0]
        block_len = struct.unpack_from(endian + "I", data, offset + 4)[0]

        body = data[offset + 8: offset + block_len - 4]

        if block_type == 0x0A0D0D0A:
            interfaces = []

        elif block_type == 0x00000001:
            linktype, _, snaplen = struct.unpack_from(endian + "HHI", body, 0)
            ts_resolution = 1e-6
            pos = 8

            while pos + 4 <= len(body):
                code, length = struct.unpack_from(endian + "HH", body, pos)
                pos += 4

                if code == 0:
                    break

                value = body[pos:pos + length]

                if code == 9 and length >= 1:
                    raw = value[0]
                    if raw & 0x80:
                        ts_resolution = 2 ** -(raw & 0x7F)
                    else:
                        ts_resolution = 10 ** (-raw)

                pos += (length + 3) & ~3

            interfaces.append({
                "linktype": linktype,
                "snaplen": snaplen,
                "ts_resolution": ts_resolution
            })

        elif block_type == 0x00000006:
            interface_id, ts_high, ts_low, caplen, origlen = struct.unpack_from(endian + "IIIII", body, 0)
            packet_data = body[20:20 + caplen]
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
    src_port, dst_port, udp_len, checksum = struct.unpack("!HHHH", ip[ihl:ihl + 8])

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
    }


packets = parse_pcapng_packets(pcap_path)

timestamps = []
for ts, raw in packets:
    info = decode_loopback_udp(raw)
    if info is not None:
        timestamps.append(ts)

timestamps = [ts for ts in timestamps]

timestamps = sorted(timestamps)
deltas = np.array([timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))], dtype=float)
sorted_deltas = np.sort(deltas)

print(f"Количество межпакетных интервалов: {len(deltas)}")
print("Первые 10 интервалов после сортировки по времени:")
for i, delta in enumerate(deltas[:10], start=1):
    print(i, f"{delta:.6f}")

mu = float(deltas.mean())

bin_width = 0.1
bins = np.arange(sorted_deltas.min(), sorted_deltas.max() + bin_width, bin_width)

counts, edges = np.histogram(deltas, bins=bins)

mu_idx = np.searchsorted(edges, mu, side="right") - 1
mu_idx = max(0, min(mu_idx, len(counts) - 1))

c_mu = int(counts[mu_idx])
c_max = int(counts.max())
probability = 1 - c_mu / c_max

print(f"\nВсего пакетов в анализируемом потоке: {len(timestamps)}")
print(f"Количество межпакетных интервалов: {len(deltas)}")
print(f"Среднее значение μ: {mu:.6f} с")
print(f"Cmax: {c_max}")
print(f"Cμ: {c_mu}")
print(f"P = 1 - Cμ/Cmax = {probability:.6f}")

plt.figure(figsize=(10, 6))
plt.hist(sorted_deltas, bins=bins)
plt.axvline(mu, linestyle="--", linewidth=1.5, label=f"μ = {mu:.3f} c")
plt.xlabel("Длина межпакетного интервала, с")
plt.ylabel("Количество интервалов")
plt.title("Гистограмма межпакетных интервалов для всего дампа")
plt.legend()
plt.tight_layout()
plt.savefig(out_img1, dpi=180, bbox_inches="tight")
plt.show()

print(f"Гистограмма сохранена в файл: {out_img1}")

start_packet_number = 100
segment_timestamps = timestamps[start_packet_number - 1:]

deltas = np.array(
    [segment_timestamps[i] - segment_timestamps[i - 1] for i in range(1, len(segment_timestamps))],
    dtype=float
)
sorted_deltas = np.sort(deltas)

mu = float(deltas.mean())

bin_width = 0.05
bins = np.arange(sorted_deltas.min(), sorted_deltas.max() + bin_width, bin_width)
counts, edges = np.histogram(deltas, bins=bins)

mu_idx = np.searchsorted(edges, mu, side="right") - 1
mu_idx = max(0, min(mu_idx, len(counts) - 1))
c_mu = int(counts[mu_idx])
c_max = int(counts.max())
probability = 1 - c_mu / c_max

plt.figure(figsize=(10, 6))
plt.hist(sorted_deltas, bins=bins)
plt.axvline(mu, linestyle="--", linewidth=1.5, label=f"μ = {mu:.3f} c")
plt.xlabel("Длина межпакетного интервала, с")
plt.ylabel("Количество интервалов")
plt.title("Гистограмма межпакетных интервалов с 100-го пакета до конца дампа")
plt.legend()
plt.tight_layout()
plt.savefig(out_img2, dpi=180, bbox_inches="tight")
plt.close()

print(f"\nНачало анализируемого участка: с пакета №{start_packet_number}")
print(f"Пакетов в участке: {len(segment_timestamps)}")
print(f"Количество межпакетных интервалов: {len(deltas)}")
print(f"Среднее значение μ: {mu:.6f} с")
print(f"Cmax: {c_max}")
print(f"Cμ: {c_mu}")
print(f"P = 1 - Cμ/Cmax = {probability:.6f}")
print(f"Гистограмма сохранена: {out_img2}")