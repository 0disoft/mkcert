package managed

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestManagedComposeComponentsUseCertificateAndServiceDependencies(t *testing.T) {
	client := "client"
	p := Project{
		Targets: []Target{
			{Service: "api", Certificate: "server"}, {Service: "replica", Certificate: "server"},
			{Service: "client", Certificate: client}, {Service: "frontend", Certificate: "front"},
			{Service: "independent", Certificate: "own"},
		},
		Checks: []Check{
			{Kind: "tls", Certificate: "server", ClientCertificate: &client},
			{Kind: "node", Certificate: "front", Service: "probe"},
		},
	}
	cfg := ComposeConfiguration{Services: map[string]ComposeServiceConfig{
		"probe":  {DependsOn: json.RawMessage(`{"worker":{}}`)},
		"worker": {NetworkMode: "service:client"},
	}}
	want := [][]string{{"api", "client", "frontend", "replica"}, {"independent"}}
	if got, ok := ComposeComponents(p, cfg); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("groups %v, want %v", got, want)
	}
	cfg.Services["probe"] = ComposeServiceConfig{DependsOn: json.RawMessage("true")}
	if _, ok := ComposeComponents(p, cfg); ok {
		t.Fatal("unrecognized dependencies did not force a full rollout")
	}
}
