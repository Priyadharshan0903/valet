package httpjson

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

func TestDecode(t *testing.T) {
	tests := []struct {
		name, body, wantCode string
	}{
		{"valid", `{"name":"a"}`, ""},
		{"unknown field", `{"name":"a","TESTONLY":1}`, "invalid_body"},
		{"duplicate field", `{"name":"a","name":"TESTONLY"}`, "invalid_body"},
		{"trailing data", `{"name":"a"} TESTONLY`, "invalid_body"},
		{"wrong type", `{"name":["TESTONLY"]}`, "invalid_body"},
		{"empty", ``, "invalid_body"},
		{"too large", `{"name":"` + strings.Repeat("a", 100) + `"}`, "body_too_large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v struct {
				Name string `json:"name"`
			}
			err := Decode(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(tt.body)), 64, &v)
			if tt.wantCode == "" {
				if err != nil || v.Name != "a" {
					t.Fatalf("got %+v, err %v", v, err)
				}
				return
			}
			p, ok := errors.AsType[*problem.Problem](err)
			if !ok || p.Code != tt.wantCode {
				t.Fatalf("err = %v, want code %s", err, tt.wantCode)
			}
			if strings.Contains(p.Detail, "TESTONLY") {
				t.Fatalf("the error quotes the body: %s", p.Detail)
			}
		})
	}
}
