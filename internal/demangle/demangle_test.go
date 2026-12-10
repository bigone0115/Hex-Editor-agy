package demangle

import (
	"strings"
	"testing"
)

func TestTrackC4DemangleItaniumMSVCRust(t *testing.T) {
	cases := []struct {
		in       string
		contains []string
	}{
		{
			in:       "_ZN3foo3barEii",
			contains: []string{"foo::bar", "int, int"},
		},
		{
			in:       "_ZNK6crypto6Cipher7decryptEPKhj",
			contains: []string{"crypto::Cipher::decrypt", "const unsigned char*", "unsigned int", "const"},
		},
		{
			in:       "_ZN3std2io5stdio6_print17h9a1b2c3d4e5f6789E",
			contains: []string{"std::io::stdio::_print"},
		},
		{
			in:       "_RNvNtCs1234_6my_app4core12verify_token",
			contains: []string{"my_app::core::verify_token"},
		},
		{
			in:       "?DecryptPayload@Loader@Agent@@UEAAXPEBD@Z",
			contains: []string{"public: virtual", "Agent::Loader::DecryptPayload"},
		},
		{
			in:       "??1Session@Net@@QEAA@XZ",
			contains: []string{"Net::Session::~Session"},
		},
		{
			in:       "kernel32.dll!?Create@Engine@@SAXXZ",
			contains: []string{"kernel32.dll!", "Engine::Create"},
		},
	}

	for _, tc := range cases {
		got := Demangle(tc.in)
		for _, want := range tc.contains {
			if !strings.Contains(got, want) {
				t.Errorf("Demangle(%q) = %q, expected to contain %q", tc.in, got, want)
			}
		}
	}

	// Plain C symbol or malformed mangled symbol must safely return original unchanged
	for _, plain := range []string{"CreateFileW", "main", "_Z", "??", "_R999999999"} {
		if got := Demangle(plain); got != plain {
			t.Errorf("expected Demangle(%q) unchanged, got %q", plain, got)
		}
	}
}

func TestTrackD6DemangleSubstitutionsAndMSVCParams(t *testing.T) {
	// 1. Itanium C++ with std::vector<std::string> + const-ref substitution
	s1 := Demangle("_ZNSt6vectorISsSaISsEE9push_backERKSs")
	if !strings.Contains(s1, "std::vector<std::string, std::allocator<std::string>>::push_back(const std::string&)") {
		t.Errorf("Itanium std::vector push_back mismatch: got %q", s1)
	}

	// 2. Itanium C++ ABI substitution back-references:
	// S_ = net, S0_ = net::Packet, S1_ = const unsigned char, S2_ = const unsigned char*
	s2 := Demangle("_ZN3net6Packet5writeEPKhS2_")
	if !strings.Contains(s2, "net::Packet::write(const unsigned char*, const unsigned char*)") {
		t.Errorf("Itanium substitution back-reference mismatch: got %q", s2)
	}

	// 3. MSVC x64 method with concrete return type & parameters (int, const char*, unsigned __int64)
	s3 := Demangle("?Parse@Parser@Core@@QEAAHPEBD_K@Z")
	if !strings.Contains(s3, "public: int Core::Parser::Parse(const char*, unsigned __int64)") {
		t.Errorf("MSVC concrete signature mismatch: got %q", s3)
	}

	// 4. MSVC void(void) static method
	s4 := Demangle("?Reset@Cache@@SAXXZ")
	if !strings.Contains(s4, "public: static void Cache::Reset()") {
		t.Errorf("MSVC static void() mismatch: got %q", s4)
	}
}
