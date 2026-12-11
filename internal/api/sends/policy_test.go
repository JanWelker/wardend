package sends

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/model"
)

type stubPolicies struct {
	app.NoPolicies
	applies map[app.PolicyType]bool
	data    map[app.PolicyType][]string
}

func (s stubPolicies) Applies(_ context.Context, _ string, t app.PolicyType) (bool, error) {
	return s.applies[t], nil
}
func (s stubPolicies) PolicyData(_ context.Context, _ string, t app.PolicyType) ([]string, error) {
	return s.data[t], nil
}

func TestEnforcePolicy(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name    string
		sends   bool
		pol     stubPolicies
		hide    *bool
		wantErr string
	}{
		{"none", true, stubPolicies{}, nil, ""},
		{"config off", false, stubPolicies{}, nil, "only able to delete"},
		{"disable send", true, stubPolicies{applies: map[app.PolicyType]bool{app.PolicyDisableSend: true}}, nil, "only able to delete"},
		{"hide email forbidden", true, stubPolicies{data: map[app.PolicyType][]string{app.PolicySendOptions: {`{"disableHideEmail":true}`}}}, &yes, "hide your email"},
		{"hide email forbidden, not hiding", true, stubPolicies{data: map[app.PolicyType][]string{app.PolicySendOptions: {`{"disableHideEmail":true}`}}}, &no, ""},
		{"send options without flag", true, stubPolicies{data: map[app.PolicyType][]string{app.PolicySendOptions: {`{"disableHideEmail":false}`}}}, &yes, ""},
		{"malformed policy data fails closed", true, stubPolicies{data: map[app.PolicyType][]string{app.PolicySendOptions: {`{`}}}, &yes, "hide your email"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hooks := app.NewHooks()
			hooks.SetPolicies(tt.pol)
			cfg := config.Default()
			cfg.SendsAllowed = tt.sends
			h := &handler{d: &app.Deps{Config: cfg, Hooks: hooks, Log: slog.Default()}}
			err := h.enforcePolicy(t.Context(), "u", &model.Send{HideEmail: tt.hide})
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("error %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseSendRef(t *testing.T) {
	id := "0d4e8f3a-6b1c-4d57-9a2e-1f3b5c7d9e01"
	aid := accessID(id)
	if len(aid) != 22 {
		t.Fatalf("access id %q", aid)
	}
	for _, in := range []string{aid, id} {
		if got, ok := parseSendRef(in); !ok || got != id {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "x", aid + "A", "!!!!!!!!!!!!!!!!!!!!!!", id[:35] + "z"} {
		if _, ok := parseSendRef(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func FuzzParseSendRef(f *testing.F) {
	f.Add("0d4e8f3a-6b1c-4d57-9a2e-1f3b5c7d9e01")
	f.Add("DU6POmsc")
	f.Fuzz(func(t *testing.T, s string) {
		if id, ok := parseSendRef(s); ok && accessID(id) == "" {
			t.Fatalf("parsed %q to unusable id %q", s, id)
		}
	})
}

func FuzzFileData(f *testing.F) {
	f.Add(`{"fileName":"x","Size":"3"}`)
	f.Add(`[]`)
	f.Add(`null`)
	f.Fuzz(func(t *testing.T, raw string) {
		out, err := fileData([]byte(raw), "fid", 5, false)
		if err == nil {
			m := fileMetaOf(parseData(out))
			if m.ID != "fid" || m.Size != 5 || m.Validated {
				t.Fatalf("bad meta %+v from %q", m, raw)
			}
		}
	})
}

func TestLowerFirstKeys(t *testing.T) {
	in := map[string]any{"FileName": "a", "Nested": map[string]any{"Hidden": true}, "list": []any{map[string]any{"X": 1}}}
	out := lowerFirstKeys(in).(map[string]any)
	if out["fileName"] != "a" || out["nested"].(map[string]any)["hidden"] != true || out["list"].([]any)[0].(map[string]any)["x"] != 1 {
		t.Fatalf("%v", out)
	}
}
