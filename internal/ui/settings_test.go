package ui

import (
	"encoding/json"
	"testing"

	"hex_editor_agy/internal/checksum"
)

func TestZIPSettingsLegacyMigrationSaveReloadAndValidation(t *testing.T) {
	// 1. Legacy JSON without zip_max_decomp_mib / zip_max_comp_ratio -> defaults (32 MiB, 100:1)
	legacyJSON := []byte(`{"bytes_per_row":16,"theme_preset":"AMBER","backup_on_save":true}`)
	migrated := LoadSettingsFromJSON(legacyJSON)
	if migrated.ZIPMaxDecompMiB != 32 || migrated.ZIPMaxCompRatio != 100 {
		t.Fatalf("expected legacy migration to 32 MiB / 100:1, got %d / %d", migrated.ZIPMaxDecompMiB, migrated.ZIPMaxCompRatio)
	}

	// 2. Valid custom settings save & reload round-trip
	migrated.ZIPMaxDecompMiB = 64
	migrated.ZIPMaxCompRatio = 250
	raw, err := json.Marshal(migrated)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	reloaded := LoadSettingsFromJSON(raw)
	if reloaded.ZIPMaxDecompMiB != 64 || reloaded.ZIPMaxCompRatio != 250 {
		t.Fatalf("round-trip mismatch: got %d / %d", reloaded.ZIPMaxDecompMiB, reloaded.ZIPMaxCompRatio)
	}

	// 3. Invalid inputs (0, negative, non-numeric, excessive, overflow)
	badCases := [][2]string{
		{"0", "100"},
		{"-5", "100"},
		{"32", "0"},
		{"32", "1"},
		{"32", "-10"},
		{"abc", "100"},
		{"32", "xyz"},
		{"9999", "100"},
		{"32", "5000"},
		{"999999999999999999999999", "100"},
	}
	for _, tc := range badCases {
		if _, _, err := ValidateZIPSettingsInput(tc[0], tc[1]); err == nil {
			t.Fatalf("expected validation error for (%q, %q), got nil", tc[0], tc[1])
		}
	}

	// 4. Out-of-range JSON values sanitize back to safe defaults (no unlimited allowed)
	corruptJSON := []byte(`{"zip_max_decomp_mib":-1,"zip_max_comp_ratio":999999}`)
	sanitized := LoadSettingsFromJSON(corruptJSON)
	if sanitized.ZIPMaxDecompMiB != checksum.DefaultZIPMaxDecompMiB || sanitized.ZIPMaxCompRatio != checksum.DefaultZIPMaxCompRatio {
		t.Fatalf("expected sanitized defaults, got %d / %d", sanitized.ZIPMaxDecompMiB, sanitized.ZIPMaxCompRatio)
	}

	// 5. Immutable snapshot isolation: mutating settings after snapshot does not alter snapshot
	s := DefaultSettings()
	s.ZIPMaxDecompMiB = 16
	s.ZIPMaxCompRatio = 50
	snap := s.ChecksumOptionsSnapshot()
	s.ZIPMaxDecompMiB = 256
	s.ZIPMaxCompRatio = 500
	if snap.ZIPMaxDecompBytes != 16*1024*1024 || snap.ZIPMaxCompRatio != 50 {
		t.Fatalf("snapshot mutated after settings change: %+v", snap)
	}
}
