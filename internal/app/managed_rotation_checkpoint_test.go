package app

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"filippo.io/mkcert/internal/truststore"
)

func TestRotationActivationCheckpoints(t *testing.T) {
	for _, boundary := range []string{"prepared", "activated", "unavailable_store", "rolled_back"} {
		t.Run(boundary, func(t *testing.T) {
			root := rotationOutputs(t, "local")
			s, err := openManagedStore(root, "dev", false)
			if err != nil {
				t.Fatal(err)
			}
			a, err := s.load()
			if err != nil {
				t.Fatal(err)
			}
			if boundary == "unavailable_store" {
				home := t.TempDir()
				t.Setenv("JAVA_HOME", home)
				a.Location = map[string][]truststore.Location{a.Current: {{Store: "java", Path: filepath.Join(home, "lib", "security", "cacerts")}}}
				if err := s.saveChanges(&a); err != nil {
					t.Fatal(err)
				}
			}
			j := managedRotationRun{Version: 1, ID: newOperationID(), CA: a.ID, Old: a.Current, Registry: a.RegistryRevision, ECDSA: true, Timeout: 30 * time.Second, Parallel: 2, Projects: []rotationStep{{ID: "alpha", Status: "pending"}}}
			// Simulate the gap between publishing each CA change and updating the rotation journal.
			if err := s.checkpointRotation(&j, "preparing"); err != nil {
				t.Fatal(err)
			}
			prepared := v3OK(t, root, "prepare-ca", "--ecdsa").Authority
			next := prepared.Next
			if next == "" || next == j.Old {
				t.Fatal("missing prepared CA")
			}
			if boundary == "unavailable_store" {
				for i := 0; i < 2; i++ {
					r, err := v3Command(t, root, nil, "rotate", "--resume")
					if err == nil || !strings.Contains(err.Error(), "next CA is not trusted") || r.Phase != "trust" || r.Rotation == nil || r.Rotation.ID != j.ID || r.Rotation.Next != next || r.Rotation.Recovery == nil || r.Rotation.Recovery.Next != "verify_next_trust" || !r.Rotation.Recovery.CanRollbackCA {
						t.Fatalf("expected a resumable trust stop: %+v %v", r, err)
					}
					if got := v3OK(t, root, "status").Authority; !reflect.DeepEqual(got, prepared) {
						t.Fatalf("authority changed without verified trust: %+v", got)
					}
				}
				return
			}
			if boundary != "prepared" {
				j.Next = next
				if err := s.checkpointRotation(&j, "trust"); err != nil {
					t.Fatal(err)
				}
				v3OK(t, root, "activate-ca")
			}
			if boundary == "rolled_back" {
				v3OK(t, root, "rollback-ca")
				replacement := v3OK(t, root, "prepare-ca", "--ecdsa").Authority
				if replacement.Next == next || replacement.Current != j.Old {
					t.Fatal("expected a different pending generation")
				}
				before := inspectionFiles(t, filepath.Dir(root))
				if _, err := v3Command(t, root, nil, "rotate", "--resume"); err == nil || !strings.Contains(err.Error(), "changed or rolled back") {
					t.Fatalf("stale rotation was not rejected: %v", err)
				}
				if !reflect.DeepEqual(before, inspectionFiles(t, filepath.Dir(root))) {
					t.Fatal("stale resume changed files")
				}
				return
			}
			r := v3OK(t, root, "rotate", "--resume")
			if r.Phase != "awaiting_confirmation" || r.Rotation.ID != j.ID || r.Rotation.Next != next || r.Authority.Current != next || r.Authority.Previous != j.Old || r.Authority.Next != "" || r.Authority.Epoch != prepared.Epoch+1 {
				t.Fatalf("unexpected CA transition: %+v", r.Authority)
			}
			slot := r.Authority.Projects["alpha"]
			if slot.Pending != "" || slot.Last == "" || slot.Last != r.Rotation.Projects[0].Plan || slot.Deployment == nil || slot.Deployment.Issuer != next {
				t.Fatalf("unexpected migration: %+v", slot)
			}
		})
	}
}
