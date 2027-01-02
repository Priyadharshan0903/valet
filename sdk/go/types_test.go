package valet

import (
	"reflect"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/api"
)

// The SDK defines its own CatalogEntry, ProxyRequest and ProxyResponse so
// that the package documentation shows their fields. This test keeps them
// in step with the same types in internal/api, which the server uses: if a
// field is added, renamed, retyped or given a new JSON name on one side,
// it has to change on the other side too.
func TestTypesMatchAPI(t *testing.T) {
	pairs := []struct {
		name string
		sdk  reflect.Type
		api  reflect.Type
	}{
		{"CatalogEntry", reflect.TypeOf(CatalogEntry{}), reflect.TypeOf(api.CatalogEntry{})},
		{"ProxyRequest", reflect.TypeOf(ProxyRequest{}), reflect.TypeOf(api.ProxyRequest{})},
		{"ProxyResponse", reflect.TypeOf(ProxyResponse{}), reflect.TypeOf(api.ProxyResponse{})},
	}
	for _, pair := range pairs {
		if pair.sdk.NumField() != pair.api.NumField() {
			t.Errorf("%s has %d fields in the SDK and %d in internal/api", pair.name, pair.sdk.NumField(), pair.api.NumField())
			continue
		}
		for i := range pair.sdk.NumField() {
			sdkField := pair.sdk.Field(i)
			apiField := pair.api.Field(i)
			if sdkField.Name != apiField.Name || sdkField.Type != apiField.Type || sdkField.Tag.Get("json") != apiField.Tag.Get("json") {
				t.Errorf("%s field %d is %s %s `json:%q` in the SDK and %s %s `json:%q` in internal/api",
					pair.name, i, sdkField.Name, sdkField.Type, sdkField.Tag.Get("json"),
					apiField.Name, apiField.Type, apiField.Tag.Get("json"))
			}
		}
	}
	if EncodingUTF8 != api.EncodingUTF8 || EncodingBase64 != api.EncodingBase64 {
		t.Errorf("body encodings are %q and %q in the SDK and %q and %q in internal/api",
			EncodingUTF8, EncodingBase64, api.EncodingUTF8, api.EncodingBase64)
	}
}
