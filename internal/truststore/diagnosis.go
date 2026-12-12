package truststore

import (
	"errors"
	"io/fs"
	"os/exec"
	"strings"
)

type DiagnosisCode string

const (
	DiagnosisReady            DiagnosisCode = "ready"
	DiagnosisNoCA             DiagnosisCode = "ca_missing"
	DiagnosisInvalidCA        DiagnosisCode = "ca_unreadable"
	DiagnosisExpiredCA        DiagnosisCode = "ca_expired"
	DiagnosisNoProfile        DiagnosisCode = "profile_missing"
	DiagnosisMissingTool      DiagnosisCode = "tool_missing"
	DiagnosisNoJavaHome       DiagnosisCode = "java_home_unset"
	DiagnosisNoKeystore       DiagnosisCode = "keystore_missing"
	DiagnosisUnsupported      DiagnosisCode = "unsupported"
	DiagnosisPermission       DiagnosisCode = "permission_denied"
	DiagnosisTimeout          DiagnosisCode = "inspection_timeout"
	DiagnosisInspectionFailed DiagnosisCode = "inspection_failed"
	DiagnosisAliasConflict    DiagnosisCode = "alias_conflict"
	DiagnosisIncompletePolicy DiagnosisCode = "trust_policy_incomplete"
	DiagnosisUntrusted        DiagnosisCode = "not_trusted"
	DiagnosisNotRegistered    DiagnosisCode = "not_registered"
	DiagnosisTrustedElsewhere DiagnosisCode = "trusted_elsewhere"
)

func inspectionFailure(err error) DiagnosisCode {
	switch {
	case trustCommandTimedOut(err):
		return DiagnosisTimeout
	case errors.Is(err, fs.ErrPermission):
		return DiagnosisPermission
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		message := strings.ToLower(err.Error())
		for _, fragment := range []string{"permission denied", "access is denied", "access denied", "operation not permitted", "sec_error_read_only"} {
			if strings.Contains(message, fragment) {
				return DiagnosisPermission
			}
		}
	}
	return DiagnosisInspectionFailed
}
