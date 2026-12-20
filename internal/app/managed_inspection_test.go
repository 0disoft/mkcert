package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"filippo.io/mkcert/internal/certificate"
	"filippo.io/mkcert/internal/managed"
)

func inspectionFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			files[path] = "dir"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = certificate.Fingerprint(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestManagedInspection(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	v3OK(t, root, "init", "--ecdsa")
	var cfg managed.Project
	for _, id := range []string{"beta", "alpha"} {
		cfg = managed.Project{Version: 6, CA: "dev", ID: id, FileTarget: id, Certificates: []managed.Certificate{{ID: "web", Names: []string{"localhost"}, ECDSA: true}}}
		path := filepath.Join(dir, id+".json")
		if err := writeCAState(path, cfg); err != nil {
			t.Fatal(err)
		}
		v3OK(t, root, "register", "--config", path)
	}
	before := inspectionFiles(t, dir)
	preview := v3OK(t, root, "diff", "--project", "alpha").Diff
	if preview.Create != 1 || preview.Affected != 1 || preview.Deployments[0].Action != "create" {
		t.Fatalf("preview: %+v", preview)
	}
	r, err := v3Command(t, root, nil, "doctor", "--all")
	if !errors.Is(err, errDoctorAttention) || r.Status != "action_required" || r.Doctor.Projects[0].Issues[0].Code != "not_deployed" {
		t.Fatalf("%+v %v", r, err)
	}
	if !reflect.DeepEqual(before, inspectionFiles(t, dir)) {
		t.Fatal("inspection wrote files")
	}
	v3OK(t, root, "renew", "--all", "--independent", "--apply")
	before = inspectionFiles(t, dir)
	if r := v3OK(t, root, "doctor", "--all"); r.Doctor.Healthy != 2 {
		t.Fatal(r)
	}
	if d := v3OK(t, root, "diff", "--project", "alpha").Diff; d.Reuse != 1 || d.Deployments[0].Action != "update" {
		t.Fatal(d)
	}
	call := func(args ...string) string {
		var stdout, stderr bytes.Buffer
		if code := Run(append([]string{"managed", "status", "--state", root, "--ca", "dev"}, args...), nil, &stdout, &stderr, ""); code != 0 {
			t.Fatalf("status: %d %s", code, stderr.String())
		}
		return stdout.String()
	}
	if call() != call("--format", "json") {
		t.Fatal("default JSON changed")
	}
	if text := call("--project", "alpha", "--format", "table"); !strings.Contains(text, "alpha") || strings.Contains(text, "beta") {
		t.Fatal(text)
	}
	if text := call("--format", "summary"); !strings.Contains(text, "deployed 2") {
		t.Fatal(text)
	}
	if !reflect.DeepEqual(before, inspectionFiles(t, dir)) {
		t.Fatal("inspection modified deployment")
	}
	cfg.Certificates[0].Names = []string{"changed.localhost"}
	path := filepath.Join(dir, "alpha.json")
	if err := writeCAState(path, cfg); err != nil {
		t.Fatal(err)
	}
	r, err = v3Command(t, root, nil, "doctor", "--all")
	if !errors.Is(err, errDoctorAttention) || r.Doctor.Healthy != 1 || r.Doctor.Projects[0].Issues[0].Code != "registration_invalid" {
		t.Fatal(r, err)
	}
	next := r.Doctor.Projects[0].Issues[0].Next
	if len(next) < 3 || !reflect.DeepEqual(next[:3], []string{"mkcert", "managed", "validate"}) {
		t.Fatalf("unexpected diagnostic command: %v", next)
	}
	var stdout, stderr bytes.Buffer
	if code := Run(next[1:], nil, &stdout, &stderr, ""); code != 0 {
		t.Fatalf("doctor command %v exited %d: %s", next, code, stderr.String())
	}
	var validation managedResponse
	if err := json.Unmarshal(stdout.Bytes(), &validation); err != nil || validation.Validation == nil || validation.CA != "dev" || validation.Project != "alpha" {
		t.Fatalf("unexpected validation result: %s (%v)", stdout.String(), err)
	}
	v3OK(t, root, "register", "--config", path)
	if d := v3OK(t, root, "diff", "--project", "alpha").Diff; d.Renew != 1 {
		t.Fatal(d)
	}
	if err := os.Remove(filepath.Join(dir, "beta", managedFileManifestName)); err != nil {
		t.Fatal(err)
	}
	r, err = v3Command(t, root, nil, "doctor", "--project", "beta")
	if !errors.Is(err, errDoctorAttention) || r.Doctor.Projects[0].Issues[0].Code != "file_invalid" {
		t.Fatal(r, err)
	}
	s, err := openManagedStore(root, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.loadIndex()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.projectSnapshot("alpha", a.ProjectRefs["alpha"])); err != nil {
		t.Fatal(err)
	}
	r, err = v3Command(t, root, nil, "doctor", "--all")
	if !errors.Is(err, errDoctorAttention) || len(r.Doctor.Projects) != 2 || r.Doctor.Projects[0].Issues[0].Code != "snapshot_invalid" {
		t.Fatal(r, err)
	}
}
