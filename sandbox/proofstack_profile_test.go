package sandbox

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProofStackComposeProfileRequiresWorkerIsolation(t *testing.T) {
	raw, err := os.ReadFile("../docker-compose.proofstack.yml")
	if err != nil {
		t.Fatal(err)
	}
	var project struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &project); err != nil {
		t.Fatalf("parse ProofStack compose profile: %v", err)
	}

	want := map[string]map[string]string{
		"artex": {
			"ARTEX_SANDBOX":                    "required",
			"ARTEX_SANDBOX_INTERACTIVE_SHELL":  "",
			"ARTEX_SHARED_BROWSER":             "false",
			"ARTEX_BROWSER_HEADED":             "false",
			"ARTEX_UNTRUSTED_BOUNDARY":         "1",
		},
		"artex-runner": {
			"ARTEX_RUNNER_BACKEND":             "docker",
			"ARTEX_LANDLOCK":                   "required",
			"ARTEX_WORKER_KVM":                 "false",
			"ARTEX_WORKER_EXTRA_BINDS":         "",
			"ARTEX_WORKER_EXTRA_BIND_ROOTS":    "",
			"ARTEX_TASK_DNS":                   "",
			"ARTEX_TASK_EXTRA_HOSTS":           "",
			"ARTEX_ADB_ENDPOINTS":              "",
			"ARTEX_ADB_SERIAL":                 "",
		},
	}
	for service, vars := range want {
		got, ok := project.Services[service]
		if !ok {
			t.Fatalf("ProofStack profile is missing service %q", service)
		}
		for name, expected := range vars {
			if actual, ok := got.Environment[name]; !ok || actual != expected {
				t.Errorf("%s %s = %q (present=%t), want %q", service, name, actual, ok, expected)
			}
		}
	}
	if len(project.Services) != len(want) {
		t.Fatalf("profile should override only the panel and runner, got services %v", project.Services)
	}
}
