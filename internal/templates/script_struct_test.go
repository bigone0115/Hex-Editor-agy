package templates

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestTrackC1ScriptStructEnumAndBitfield(t *testing.T) {
	script := `
		name "C1_PROTOCOL_PACKET";
		endian be;

		enum PacketKind : u16 {
			PING = 1,
			DATA = 2,
			CLOSE = 0xFF
		};

		bitfield IPFlags : u8 {
			ihl : 4;
			version : 4;
		};

		struct Record {
			u16 id;
			u16 value;
		};

		struct PacketHeader {
			IPFlags ip_ver;
			u8 reserved;
			PacketKind kind;
			u16 count;
		};

		PacketHeader hdr;
		Record[count] records;
	`

	// Build 14-byte BE packet:
	// ip_ver = 0x45 (ihl=5 [bits 0..3], version=4 [bits 4..7])
	// reserved = 0x00, kind = 2 (DATA), count = 2
	// records[0] = (id=10, value=100), records[1] = (id=20, value=200)
	raw := make([]byte, 14)
	raw[0] = 0x45
	raw[1] = 0x00
	binary.BigEndian.PutUint16(raw[2:4], 2)
	binary.BigEndian.PutUint16(raw[4:6], 2)
	binary.BigEndian.PutUint16(raw[6:8], 10)
	binary.BigEndian.PutUint16(raw[8:10], 100)
	binary.BigEndian.PutUint16(raw[10:12], 20)
	binary.BigEndian.PutUint16(raw[12:14], 200)

	name, fields, err := ParseScriptTemplate(script, raw)
	if err != nil {
		t.Fatalf("ParseScriptTemplate failed: %v", err)
	}
	if name != "C1_PROTOCOL_PACKET" {
		t.Fatalf("unexpected template name: %q", name)
	}

	var gotHdr, gotEnum, gotIhl, gotVer, gotRec0, gotRec1 bool
	for _, f := range fields {
		if f.Name == "hdr" && f.Size == 6 && f.Depth == 1 {
			gotHdr = true
		}
		if f.Name == "kind" && strings.Contains(f.ValueStr, "DATA") && f.Depth == 2 {
			gotEnum = true
		}
		if strings.HasPrefix(f.Name, "ihl") && strings.HasPrefix(f.ValueStr, "5 ") && f.Depth == 3 {
			gotIhl = true
		}
		if strings.HasPrefix(f.Name, "version") && strings.HasPrefix(f.ValueStr, "4 ") && f.Depth == 3 {
			gotVer = true
		}
		if f.Name == "records[0]" && f.Offset == 6 && f.Size == 4 {
			gotRec0 = true
		}
		if f.Name == "records[1]" && f.Offset == 10 && f.Size == 4 {
			gotRec1 = true
		}
	}
	if !gotHdr || !gotEnum || !gotIhl || !gotVer || !gotRec0 || !gotRec1 {
		t.Fatalf("missing parsed struct/enum/bitfield nodes: hdr=%v enum=%v ihl=%v ver=%v r0=%v r1=%v\nfields=%+v",
			gotHdr, gotEnum, gotIhl, gotVer, gotRec0, gotRec1, fields)
	}

	// Self-recursive struct must be stopped cleanly by callDepth guard
	recScript := `struct Loop { u8 x; Loop next; }; Loop root;`
	if _, _, err := ParseScriptTemplate(recScript, make([]byte, 64)); err == nil {
		t.Fatal("expected recursive struct to fail with nesting limit error")
	}

	// Oversized bitfield exceeding container width must be rejected
	badBF := `bitfield Bad : u8 { a : 5; b : 5; }; Bad x;`
	if _, _, err := ParseScriptTemplate(badBF, make([]byte, 8)); err == nil {
		t.Fatal("expected bitfield exceeding container bits to fail")
	}
}
