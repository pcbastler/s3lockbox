package crypto

import (
	"bytes"
	"testing"
)

func TestBase62RoundTrip(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"single zero", []byte{0}},
		{"single byte", []byte{42}},
		{"two bytes", []byte{0xDE, 0xAD}},
		{"leading zeros", []byte{0, 0, 0, 1}},
		{"all zeros", []byte{0, 0, 0, 0}},
		{"max byte", []byte{255}},
		{"random data", []byte{0x48, 0x65, 0x6c, 0x6c, 0x6f}}, // "Hello"
		{"crypto output", []byte{
			0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
			0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded := Base62Encode(tt.data)
			decoded, err := Base62Decode(encoded)
			if err != nil {
				t.Fatalf("decode error: %v", err)
			}

			if !bytes.Equal(decoded, tt.data) {
				t.Errorf("round-trip failed: got %v, want %v", decoded, tt.data)
			}
		})
	}
}

func TestBase62EncodeKnownValues(t *testing.T) {
	tests := []struct {
		data     []byte
		expected string
	}{
		{[]byte{}, ""},
		{[]byte{0}, "0"},
		{[]byte{0, 0}, "00"},
		{[]byte{1}, "1"},
		{[]byte{61}, "z"},
		{[]byte{62}, "10"},
	}

	for _, tt := range tests {
		encoded := Base62Encode(tt.data)
		if encoded != tt.expected {
			t.Errorf("encode(%v) = %q, want %q", tt.data, encoded, tt.expected)
		}
	}
}

func TestBase62DecodeInvalid(t *testing.T) {
	invalid := []string{
		"hello!",
		"test@123",
		"abc-def",
		"foo_bar",
		"test space",
	}

	for _, s := range invalid {
		_, err := Base62Decode(s)
		if err != ErrInvalidBase62 {
			t.Errorf("decode(%q) should return ErrInvalidBase62, got %v", s, err)
		}
	}
}

func TestBase62ValidCharacters(t *testing.T) {
	// All valid characters should decode without error
	valid := "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	_, err := Base62Decode(valid)
	if err != nil {
		t.Errorf("valid characters should decode: %v", err)
	}
}

func TestIsValidBase62(t *testing.T) {
	tests := []struct {
		input string
		valid bool
	}{
		{"abc123", true},
		{"ABC123xyz", true},
		{"", true},
		{"test!", false},
		{"hello world", false},
		{"abc-def", false},
	}

	for _, tt := range tests {
		if got := isValidBase62(tt.input); got != tt.valid {
			t.Errorf("isValidBase62(%q) = %v, want %v", tt.input, got, tt.valid)
		}
	}
}

func BenchmarkBase62Encode(b *testing.B) {
	data := make([]byte, 32) // Typical crypto output size
	for i := range data {
		data[i] = byte(i)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Base62Encode(data)
	}
}

func BenchmarkBase62Decode(b *testing.B) {
	data := make([]byte, 32)
	for i := range data {
		data[i] = byte(i)
	}
	encoded := Base62Encode(data)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Base62Decode(encoded)
	}
}
