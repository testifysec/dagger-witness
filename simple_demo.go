// SimpleDemo shows basic attestation with witness-lite
package main

import (
	"context"
	"github.com/testifysec/dagger-witness/internal/dagger"
	"encoding/json"
	"fmt"
	"os"
)

// SimpleDemo runs a build with attestations
func (w *WitnessLite) SimpleDemo(
	ctx context.Context,
	// Source directory to build
	src *dagger.Directory,
) (*dagger.Directory, error) {
	// Build container
	ctr := dag.Container().
		From("golang:1.22").
		WithDirectory("/src", src).
		WithWorkdir("/src")

	// Build with attestation
	ctr, err := w.WitnessExec(ctx, ctr, "build", []string{"go", "build", "-o", "hello", "."}, nil)
	if err != nil {
		return nil, err
	}

	// Run tests with attestation
	ctr, err = w.WitnessExec(ctx, ctr, "test", []string{"go", "test", "./..."}, nil)
	if err != nil {
		return nil, err
	}

	// Generate SBOM with attestation
	sbomCtr := dag.Container().
		From("anchore/syft:latest").
		WithDirectory("/src", src).
		WithWorkdir("/src")

	sbomCtr, err = w.WitnessExec(ctx, sbomCtr, "sbom", []string{"syft", ".", "-o", "json"}, &ExecOpts{Products: true})
	if err != nil {
		return nil, err
	}

	// Create directory with attestations
	attestDir := dag.Directory()
	for i, record := range w.attestations {
		data, _ := json.Marshal(record.envelope)
		attestDir = attestDir.WithNewFile(record.filename, string(data))
		_ = i
	}

	return attestDir, nil
}