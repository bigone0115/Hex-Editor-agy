// AGY-HEX Dynamic Binary Template Script Example (.hexpat / .bt style)
// Supports: name, endian, seek/skip, variables, if/else, for, while, repeat, dynamic lengths

name "AGY Firmware Dynamic Script";
endian little;

// 1. Primary 32-byte Header
char[4] magic;
u8 version_major;
u8 version_minor;
u16 build_year;
u32 build_timestamp;
u32 entry_point;
u32 image_size;
u32 header_size;
u32 guard_magic;
char[4] rev_tag;

// 2. Conditional Section Directory Loop (if magic == "AGY\x01" or guard matches)
if (guard_magic == 0xA55A0FF0) {
    seek(0x20);
    for (let i = 0; i < 4; i = i + 1) {
        char[8] sec_name;
        u16 sec_offset;
        u16 sec_size;
        u32 sec_flags;
    }

    // 3. Sensor Calibration Table (6 entries)
    seek(0x60);
    repeat (6) {
        u32 sensor_id;
        f32 calib_coeff;
    }
}
