package valeturl

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		raw string
		ok  bool
	}{
		{"https://api.example.com", true},
		{"https://api.example.com/", true},
		{"http://127.0.0.1:8787", true},
		{"http://[::1]:8787", true},
		{"http://localhost:8787", true},
		{"http://api.example.com", false},
		{"http://127.0.0.1.example.com", false},
		{"http://localhost.example.com", false},
		{"http://10.0.0.1:8787", false},
		{"https://user:pw@api.example.com", false},
		{"https://api.example.com/v1", false},
		{"https://api.example.com?x=1", false},
		{"https://api.example.com?", false},
		{"ftp://127.0.0.1", false},
		{"127.0.0.1:8787", false},
		{"", false},
	}
	for _, tt := range tests {
		if _, err := Parse(tt.raw); (err == nil) != tt.ok {
			t.Errorf("Parse(%q) err = %v, want ok = %v", tt.raw, err, tt.ok)
		}
	}
}
