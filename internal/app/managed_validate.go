package app

import (
	"context"
	"encoding/json"
	"errors"

	"filippo.io/mkcert/internal/fileio"
)

type managedValidation struct {
	ComposeStatus string `json:"compose_status"`
	Field         string `json:"field,omitempty"`
	ResourceID    string `json:"resource_id,omitempty"`
}

type managedValidationError struct {
	reason, field, resourceID string
	err                       error
}

func (e *managedValidationError) Error() string { return e.err.Error() }
func (e *managedValidationError) Unwrap() error { return e.err }

func managedManifestIssue(field, id string, err error) error {
	return &managedValidationError{reason: "invalid_manifest", field: field, resourceID: id, err: err}
}

func (c managedCommand) validateProject(ctx context.Context, run composeCommand, report *managedReport) error {
	validation := &managedValidation{ComposeStatus: "not_requested"}
	report.Validation = validation
	if c.checkCompose {
		validation.ComposeStatus = "not_run"
	}
	path, err := fileio.ResolvedPath(c.config)
	if err != nil {
		report.Reason, validation.Field = "invalid_manifest", "config"
		return err
	}
	input, err := loadManagedProject(path, c.authority)
	if err != nil {
		report.Reason, validation.Field = "invalid_manifest", "config"
		var issue *managedValidationError
		var fieldError *json.UnmarshalTypeError
		if errors.As(err, &issue) {
			validation.Field, validation.ResourceID = issue.field, issue.resourceID
		} else if errors.As(err, &fieldError) && fieldError.Field != "" {
			validation.Field = fieldError.Field
		}
		return err
	}
	report.CA, report.Project = input.config.CA, input.config.ID
	if !c.checkCompose {
		return nil
	}
	if input.composeFile == "" {
		validation.ComposeStatus = "not_configured"
		return nil
	}
	_, config, err := managedComposeConfig(ctx, run, input.composeFile, "", c.timeout)
	if err != nil {
		report.Reason, validation.Field, validation.ComposeStatus = "compose_config_failed", "compose_file", "failed"
		return err
	}
	if issue := validateManagedServices(input, config); issue != nil {
		report.Reason, validation.Field, validation.ResourceID = issue.reason, issue.field, issue.resourceID
		validation.ComposeStatus = "failed"
		return issue
	}
	validation.ComposeStatus = "verified"
	return nil
}
