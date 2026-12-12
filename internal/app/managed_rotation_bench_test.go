package app

import (
	"fmt"
	"path/filepath"
	"testing"

	"filippo.io/mkcert/internal/managed"
)

func BenchmarkRotationPreflight(b *testing.B) {
	for _, n := range []int{100, 500} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			dir := b.TempDir()
			s, err := openManagedStore(filepath.Join(dir, "state"), "dev", true)
			if err != nil {
				b.Fatal(err)
			}
			var r managedReport
			if err := s.initialize("", true, false, &r); err != nil {
				b.Fatal(err)
			}
			a := r.State
			pub, err := generateManagedVerifier(filepath.Join(dir, "key"))
			if err != nil {
				b.Fatal(err)
			}
			for i := range n {
				id := fmt.Sprintf("p%d", i)
				cfg := managed.Project{Version: 6, ID: id, CA: "dev", FileTarget: filepath.Join("outputs", id), Certificates: []managed.Certificate{{ID: "api", Names: []string{"localhost"}, ECDSA: true}}, Checks: []managed.Check{{ID: "remote", Kind: "external_tls", Certificate: "api", Address: "localhost:8443", VerifierKey: pub}}}
				path := filepath.Join(dir, id+".json")
				if err := writeCAState(path, cfg); err != nil {
					b.Fatal(err)
				}
				input, err := loadManagedProject(path, "dev")
				if err != nil {
					b.Fatal(err)
				}
				a.SetProject(managed.ProjectState{Registration: managed.Registration{ID: id, Config: path, Digest: input.digest}, Revision: 1})
			}
			if err := s.save(a); err != nil {
				b.Fatal(err)
			}
			state, err := s.load()
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				var report managedReport
				if err := s.inspectRotation(b.Context(), state, &report); err != nil || report.RotationPlan.Ready != n {
					b.Fatalf("%v %+v", err, report.RotationPlan.Projects[0])
				}
			}
		})
	}
}

func TestRotationClaimIndexMatchesReservations(t *testing.T) {
	base := t.TempDir()
	file := func(dir string) string { return "file/" + projectPathKey(filepath.Join(base, dir)) }
	idx := &resourceIndex{entries: map[string]resourceClaim{
		"alpha": {resources: []string{"project/alpha", file("shared"), file("shared"), file("only-alpha/one")}},
		"beta":  {resources: []string{"project/beta", file("shared"), file("nested/a/b")}},
		"gamma": {resources: []string{"project/gamma", file("shared"), file("nested/a/c")}},
	}}
	owners := indexRotationClaims(idx)
	for _, id := range []string{"alpha", "beta", "gamma", "delta"} {
		for _, path := range []string{"shared", "shared/child", "shared-other", "only-alpha", "only-alpha/one", "only-alpha/one/two", "nested", "nested/a", "nested/a/b", "nested/a/b/c", "nested/a/d", "."} {
			resources := []string{"project/" + id, file(path)}
			want := idx.checkClaims(id, resources)
			got := owners.check(id, resources)
			if (want == nil) != (got == nil) {
				t.Fatalf("%s %s: index=%v reservation=%v", id, path, got, want)
			}
		}
	}
}
