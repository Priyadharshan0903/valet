package valet_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

// This example stands up a fake Valet, so it runs anywhere. Against a real
// Valet, load the key of a registered client with valet.LoadKey and pass
// the address of Valet to valet.New instead.
func Example() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/token":
			fmt.Fprint(w, `{"access_token":"example-token","token_type":"DPoP","expires_in":300}`)
		case "/v1/catalog":
			fmt.Fprint(w, `[{"name":"GITHUB_TOKEN","placeholder":"{{secret:GITHUB_TOKEN}}","allowed_hosts":["api.github.com"],"allowed_routes":["GET /user"],"allowed_in":["headers"],"example":"Authorization: Bearer {{secret:GITHUB_TOKEN}}"}]`)
		case "/v1/proxy":
			fmt.Fprint(w, `{"status":200,"headers":{"Content-Type":["application/json"]},"body":"{\"login\":\"octocat\"}","body_encoding":"utf8","request_id":"req_123"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	key, err := valet.GenerateKey()
	if err != nil {
		fmt.Println(err)
		return
	}
	client, err := valet.New(server.URL, key)
	if err != nil {
		fmt.Println(err)
		return
	}
	ctx := context.Background()

	catalog, err := client.Catalog(ctx)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, entry := range catalog {
		fmt.Println(entry.Name, entry.Placeholder, entry.AllowedHosts)
	}

	answer, err := client.Proxy(ctx, valet.ProxyRequest{
		Method:  "GET",
		URL:     "https://api.github.com/user",
		Headers: map[string]string{"Authorization": "Bearer {{secret:GITHUB_TOKEN}}"},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(answer.Status, answer.Body)

	// Output:
	// GITHUB_TOKEN {{secret:GITHUB_TOKEN}} [api.github.com]
	// 200 {"login":"octocat"}
}
