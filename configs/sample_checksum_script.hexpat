// AGY-HEX Dynamic Template Script with Explicit Checksum Declarations (.hexpat)
// Supports dynamic runtime variables & expressions for start / length / end.

name "AGY_DYNAMIC_PACKET_CRC";
endian little;

char[4] magic;
u32 payload_len;
u32 packet_crc32;
bytes[payload_len] payload;

// 1. Dynamic range covering header + payload, excluding packet_crc32 itself
checksum(packet_crc32, "CRC-32", start=0, length=12 + payload_len, exclude_self=true, endian="little", label="전체 패킷 CRC-32");
