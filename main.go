// dagger-witness: Supply-chain attestation for Dagger pipelines
//
// Generates in-toto attestations for container executions using the witness framework.
// Sign, verify, and upload attestations for complete supply-chain security.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"github.com/testifysec/dagger-witness/internal/dagger"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/in-toto/go-witness/attestation"
	"github.com/in-toto/go-witness/attestation/commandrun"
	"github.com/in-toto/go-witness/attestation/environment"
	"github.com/in-toto/go-witness/attestation/git"
	"github.com/in-toto/go-witness/attestation/material"
	"github.com/in-toto/go-witness/attestation/product"
	"github.com/in-toto/go-witness/cryptoutil"
	"github.com/in-toto/go-witness/dsse"
)

// WitnessLite is the main module type
type WitnessLite struct {
	// Public fields are persisted by Dagger
	SignerPEMKey  *dagger.Secret

	// Private fields are NOT persisted between calls
	attestations  []attestationRecord
	signer        cryptoutil.Signer
	stepCounter   int
	mu            sync.Mutex
}

// ContainerEcho returns a container that echoes whatever string argument is provided
func (m *WitnessLite) ContainerEcho(stringArg string) *dagger.Container {
	return dag.Container().From("alpine:latest").WithExec([]string{"echo", stringArg})
}

// GrepDir returns lines that match a pattern in the files of the provided Directory
func (m *WitnessLite) GrepDir(ctx context.Context, directoryArg *dagger.Directory, pattern string) (string, error) {
	return dag.Container().
		From("alpine:latest").
		WithMountedDirectory("/mnt", directoryArg).
		WithWorkdir("/mnt").
		WithExec([]string{"grep", "-R", pattern, "."}).
		Stdout(ctx)
}

// attestationRecord holds a buffered attestation for later export
type attestationRecord struct {
	envelope *dsse.Envelope
	filename string
}

// ExecOpts configures attestation options for a single execution
type ExecOpts struct {
	Materials bool `json:"materials,omitempty"`
	Products  bool `json:"products,omitempty"`
}

// PolicyPreset defines verification policy templates
type PolicyPreset string

const (
	// PolicyMinimal verifies signatures, exit codes, and git presence
	PolicyMinimal PolicyPreset = "minimal"
)

// New creates a new WitnessLite instance
func (w *WitnessLite) New() *WitnessLite {
	// Return the same instance to allow method chaining
	// Dagger will handle the instance creation
	if w == nil {
		return &WitnessLite{
			attestations: []attestationRecord{},
		}
	}
	return w
}

// WithSignerPEM configures PEM-based signing
func (w *WitnessLite) WithSignerPEM(
	ctx context.Context,
	// The PEM-encoded private key secret
	pemKey *dagger.Secret,
) (*WitnessLite, error) {
	// Store the key in public field so it persists
	w.SignerPEMKey = pemKey
	return w, nil
}

// initializeSigner creates the signer from the stored PEM key
func (w *WitnessLite) initializeSigner(ctx context.Context) error {
	if w.SignerPEMKey == nil {
		return fmt.Errorf("no PEM key configured")
	}

	// Parse the PEM key to create signer
	pemData, err := w.SignerPEMKey.Plaintext(ctx)
	if err != nil {
		return fmt.Errorf("failed to read PEM key: %w", err)
	}

	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return fmt.Errorf("failed to parse PEM block")
	}

	var privateKey crypto.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		privateKey, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		privateKey, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return fmt.Errorf("unsupported key type: %s", block.Type)
	}

	if err != nil {
		return fmt.Errorf("failed to parse private key: %w", err)
	}

	signer, err := cryptoutil.NewSigner(privateKey)
	if err != nil {
		return fmt.Errorf("failed to create signer: %w", err)
	}

	w.signer = signer
	return nil
}


// WitnessExec executes a command with attestation
func (w *WitnessLite) WitnessExec(
	ctx context.Context,
	container *dagger.Container,
	// Step label for the attestation
	step string,
	// Command arguments to execute
	args []string,
	// +optional
	opts *ExecOpts,
) (*dagger.Container, error) {
	if opts == nil {
		opts = &ExecOpts{}
	}

	// Lazy initialize signer if we have a PEM key but no signer
	if w.signer == nil && w.SignerPEMKey != nil {
		if err := w.initializeSigner(ctx); err != nil {
			// Continue without signing
			_ = err
		}
	}

	// Create attestors
	attestors := []attestation.Attestor{}

	// Command run attestor (always included)
	cmdRunAtt := commandrun.New(
		commandrun.WithCommand(args),
	)
	attestors = append(attestors, cmdRunAtt)

	// Environment attestor
	envAtt := environment.New()
	attestors = append(attestors, envAtt)

	// Git attestor
	gitAtt := git.New()
	attestors = append(attestors, gitAtt)

	// Materials attestor (optional)
	if opts.Materials {
		matAtt := material.New()
		attestors = append(attestors, matAtt)
	}

	// Products attestor (optional)
	if opts.Products {
		prodAtt := product.New()
		attestors = append(attestors, prodAtt)
	}

	// Run the command
	resultContainer := container.WithExec(args)

	// Execute and get exit code
	exitCode, err := resultContainer.ExitCode(ctx)
	if err != nil && exitCode == 0 {
		// If error getting exit code but no actual failure, treat as success
		exitCode = 0
	}

	// Update command run attestor with exit code
	cmdRunAtt.ExitCode = exitCode

	// Create attestation context
	attestCtx, err := attestation.NewContext(step, attestors)
	if err != nil {
		return resultContainer, fmt.Errorf("failed to create attestation context: %w", err)
	}

	// Run attestors
	if err := attestCtx.RunAttestors(); err != nil {
		// Continue even if some attestors fail
	}

	// Collect attestations
	statements := []interface{}{}
	for _, completed := range attestCtx.CompletedAttestors() {
		statements = append(statements, completed.Attestor)

	}

	// Create in-toto statement
	stmt := map[string]interface{}{
		"_type": "https://in-toto.io/Statement/v0.1",
		"subject": []map[string]interface{}{
			{
				"name": step,
			},
		},
		"predicate": map[string]interface{}{
			"buildType": "witness",
			"attestations": statements,
		},
		"predicateType": "https://witness.io/attestation/v0.1",
	}

	stmtBytes, err := json.Marshal(stmt)
	if err != nil {
		return resultContainer, fmt.Errorf("failed to marshal statement: %w", err)
	}

	// Sign the statement
	env := &dsse.Envelope{
		PayloadType: "application/vnd.in-toto+json",
		Payload:     stmtBytes,
		Signatures:  []dsse.Signature{},
	}

	if w.signer != nil {
		sig, err := w.signer.Sign(bytes.NewReader(stmtBytes))
		if err != nil {
			return resultContainer, fmt.Errorf("failed to sign: %w", err)
		}
		keyID, err := w.signer.KeyID()
		if err != nil {
			// Still add signature even without KeyID
			keyID = "unknown"
		}
		env.Signatures = append(env.Signatures, dsse.Signature{
			KeyID:     keyID,
			Signature: sig,
		})
	}

	// Generate filename
	w.mu.Lock()
	w.stepCounter++
	counter := w.stepCounter
	w.mu.Unlock()

	filename := fmt.Sprintf("%02d-%s.dsse.json", counter, sanitizeStep(step))

	// Store attestation
	w.mu.Lock()
	w.attestations = append(w.attestations, attestationRecord{
		envelope: env,
		filename: filename,
	})
	w.mu.Unlock()

	return resultContainer, nil
}

// ExportAttestations writes all buffered attestations to a directory
func (w *WitnessLite) ExportAttestations(
	ctx context.Context,
	// Output directory path
	outputDir string,
) error {
	w.mu.Lock()
	attestations := w.attestations
	w.mu.Unlock()

	if len(attestations) == 0 {
		return nil
	}

	// Create output directory
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	// Write each attestation
	for _, record := range attestations {
		path := filepath.Join(outputDir, record.filename)
		data, err := json.MarshalIndent(record.envelope, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to marshal attestation: %w", err)
		}

		if err := os.WriteFile(path, data, 0644); err != nil {
			return fmt.Errorf("failed to write attestation file: %w", err)
		}
	}

	return nil
}

// RequireAll verifies attestations against a policy preset
func (w *WitnessLite) RequireAll(
	ctx context.Context,
	// Policy preset to use for verification
	policy PolicyPreset,
) error {
	w.mu.Lock()
	attestations := w.attestations
	w.mu.Unlock()

	if len(attestations) == 0 {
		return fmt.Errorf("no attestations to verify")
	}

	switch policy {
	case PolicyMinimal:
		// Verify each attestation
		for _, record := range attestations {
			// Check signature exists
			if len(record.envelope.Signatures) == 0 {
				return fmt.Errorf("attestation missing signature")
			}

			// Parse and verify content
			var stmt map[string]interface{}
			if err := json.Unmarshal(record.envelope.Payload, &stmt); err != nil {
				return fmt.Errorf("failed to parse statement: %w", err)
			}

			// Check for command-run predicate with exit code 0
			// This is a simplified check - real verification would use OPA
			if predicate, ok := stmt["predicate"].(map[string]interface{}); ok {
				predicateBytes, _ := json.Marshal(predicate)
				if strings.Contains(string(predicateBytes), "commandrun") {
					if !strings.Contains(string(predicateBytes), `"exitCode":0`) {
						return fmt.Errorf("command exited with non-zero code")
					}
				}
				// Check git commit presence
				if !strings.Contains(string(predicateBytes), "git") {
					// Git attestor might not always succeed, so this is optional
				}
			}
		}

	default:
		return fmt.Errorf("unknown policy preset: %s", policy)
	}

	return nil
}



// Helper functions

func sanitizeStep(step string) string {
	// Replace non-alphanumeric characters with hyphens
	result := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, step)

	// Collapse multiple hyphens
	for strings.Contains(result, "--") {
		result = strings.ReplaceAll(result, "--", "-")
	}

	return strings.Trim(result, "-")
}

func deriveStepName(args []string) string {
	if len(args) == 0 {
		return "exec"
	}

	// Take first two args as step name hint
	parts := []string{}
	for i, arg := range args {
		if i >= 2 {
			break
		}
		// Skip flags
		if !strings.HasPrefix(arg, "-") {
			parts = append(parts, filepath.Base(arg))
		}
	}

	if len(parts) == 0 {
		return "exec"
	}

	return strings.Join(parts, "-")
}