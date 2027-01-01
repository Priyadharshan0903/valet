package auth

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDevClient(t *testing.T) {
	token := strings.Repeat("t", 32)
	tests := []struct {
		name, header string
		ok           bool
	}{
		{"right token", "Bearer " + token, true},
		{"wrong token", "Bearer " + strings.Repeat("u", 32), false},
		{"prefix of the token", "Bearer " + token[:31], false},
		{"longer token", "Bearer " + token + "t", false},
		{"no scheme", token, false},
		{"other scheme", "Basic " + token, false},
		{"empty token", "Bearer ", false},
		{"missing", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/v1/proxy", nil)
			r.Header.Set("Authorization", tt.header)
			c, err := NewDevClient(token).Authenticate(r)
			if (err == nil) != tt.ok || c.Scope.AllSecrets != tt.ok {
				t.Fatalf("client %+v, err %v; want ok = %v", c, err, tt.ok)
			}
			if _, err := (DenyAll{}).Authenticate(r); err == nil {
				t.Fatal("DenyAll accepted a request")
			}
		})
	}
}
