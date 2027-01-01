package server

import (
	"encoding/json/v2"
	"os"
	"slices"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/approval"
)

// Terraform creates the tables from infra/tables.json, so that file must agree
// with the code.
func TestTerraformHasTheSameTables(t *testing.T) {
	type index struct{ Name, Key, Sort string }
	var infra map[string]struct {
		Key     string   `json:"key"`
		Sort    string   `json:"sort"`
		Index   *index   `json:"index"`
		TTL     bool     `json:"ttl"`
		Actions []string `json:"actions"`
	}
	raw, err := os.ReadFile("../../infra/tables.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &infra, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	for _, want := range Tables {
		got, ok := infra[want.Name]
		if !ok {
			t.Errorf("%s is missing", want.Name)
			continue
		}
		if got.Key != want.Key || got.Sort != want.Sort || got.TTL != want.TTL {
			t.Errorf("%s = %+v, want %+v", want.Name, got, want)
		}
		if (got.Index == nil) != (want.Index == nil) || got.Index != nil && *got.Index != index(*want.Index) {
			t.Errorf("%s: index = %+v, want %+v", want.Name, got.Index, want.Index)
		}
		if len(got.Actions) == 0 || slices.Contains(got.Actions, "*") {
			t.Errorf("%s: actions = %v, want the few that the code needs", want.Name, got.Actions)
		}
	}
	// DynamoDB Local checks no permissions, so a missing one shows only on AWS.
	if got := infra[approval.Table.Name].Actions; !slices.Contains(got, "DeleteItem") {
		t.Errorf("%s: actions = %v, but a failed Create deletes its approval", approval.Table.Name, got)
	}
}
