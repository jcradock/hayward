package github

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestTeamParentPayload(t *testing.T) {
	parent := int64(42)
	for _, tc := range []struct {
		name   string
		method string
		parent *int64
		want   string
	}{
		{"create root", "POST", nil, ""},
		{"create child", "POST", &parent, "42"},
		{"detach child", "PATCH", nil, "null"},
		{"move child", "PATCH", &parent, "42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					ParentID json.RawMessage `json:"parent_team_id"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if r.Method != tc.method || string(body.ParentID) != tc.want {
					t.Errorf("got %s parent_team_id=%q, want %s parent_team_id=%q", r.Method, body.ParentID, tc.method, tc.want)
				}
			})
			settings := TeamSettings{Name: "Core", ParentID: tc.parent}
			var err error
			if tc.method == "POST" {
				_, _, err = client.CreateTeam(t.Context(), "acme", settings)
			} else {
				_, _, err = client.UpdateTeam(t.Context(), "acme", "core", settings)
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
