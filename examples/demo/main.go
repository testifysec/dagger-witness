// Demo: witness-lite usage with hello + lint + SBOM
package main

import (
	"context"
	"fmt"
	"log"

	"dagger.io/dagger"
)

func main() {
	ctx := context.Background()

	// Initialize Dagger client
	client, err := dagger.Connect(ctx, dagger.WithLogOutput(log.Writer()))
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	// Create PEM private key for signing (in production, load from secure storage)
	pemKey := client.SetSecret("witness_key", `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAwJZlUaA1R3sLfSQp7ysz6mDm6bN6xCmVUhR3j5qoXzDz6Pgz
V3gW0S3SXhMudmunXcqSkNmLqA1xBvqLdLPNMPXLBTkp8EEq0jPEbzBPCQxF0b7i
DJdLJpOjPT7ruKNVGCnVYFM9xXhqhJHHdj6hPBFKeC3P8Z7ysXBkdFuKKJJfQsZr
bvbH8iBkJuA7Tn6qztV8pnNPqpGe7Aq+mXDJtjGPKeq2GemtfVnHJLW72aOmz4xh
rFSH7XpBHVJ9wGmW4s1uzh3Ao/vFzVoU3YF1PwCfP1r5pY/jXYaLwQYDfgE0TR3B
9m3dWYCmZ3cN5Dhjsx8xGYl8G4xa0MNW2xKHYQIDAQABAoIBADKr3Y5EFRvBkCWe
oNJUvfLd0fNiPm0tCMXe5F1cFGP0Y9Y8s5TDJPQUcNWULhtF2cG+xjN/JXQJmfNT
uzBXuLQlCX8p0HYlSfLKQbJB5nCDdIXqCOwnPlGQ1FEwqDEYQVVMIJpF0qGivCB1
HpJK6riLX7R8xYaE9wVs+GtRaVRqB3cNsFVfgsRw8r0gEVh8pcnJvj+vVT3LcVBT
tFxH1kxBMclHvd/rmXcJ1Cn2oVa0Q7lVLqnVPCCA8x9mr7+C0qXoXlGHzN5x3rDi
K3kiJx1zB9VmuR8hBFJYA7RxWkW2xKS4FPovzj7kfBPCEAhvsYmL3V5pEBVsGZ8V
mZrYMAECgYEA9LKKJNqwQ+9H7apPLPT9sFnUqzRGKU6L+V7Hj7L6nq5MYmQfE0NU
fHBGxIGE/gVLhx7m5Jyp7nNkYPBYxqKCwC2VhHYV/J7FFF3aBqSQ1iVYnxjJqL9Y
VJx6cVtkPAIS8yPqn6MjJTf3LqYzV8bNwDJPXBQGJBvGxGR+0wJJ4uECgYEAyX9E
E5h+vNJdR7OKlPkVjO6p6ZDXZ9XHPOGFfr3M1vhOJRQzNMJRqX0vy9YvP1VGNhXy
zvJG3JLKzYzLxXRCdMPCCo6zYN2kJXPKVL6YPrOBwQqLAJvGqLXYqZ4v6bXYJP8f
1yGQ0NobVqHVFNsJCXxH3JYX9Rq5+0JZX0z4YcECgYEA8OQRjYKGjMqJQkLzD8LS
Y6VJgXL9VjNqJ3Lnmf9SFXmRCpYnHMQMQpCJQKmOqJ1RWLVX3VJQJJqXJx8vJQVF
2F0LqXJx8JLqJY8zJQJLKLJqYLwQYqJxjQVJ2LqYXJxJqJx8zJQJqVJgXL9VjNq
J3Lnmf9SFXmRCpYnHMQMQpCJQKmOqJ1RWLVX3VJQJJqXJx8vJQVF2F0LqXJx8JLq
JY8zJQJLKLJqYLwQYqJxjQVJ2LqYXJxJqJx8zJQJqVJgXL9VjNqJ3Lnmf9SFXmRC
pYnHMQMQpCJQKmOqJ1RWLVX3VJQJJqXJx8vJQVF2F0LqXJx8JLqJY8zJQJLKLJqY
LwQYqJxjQVJ2LqYXJxJqJx8zJQJqVJgXL9VjNqJ3Lnmf9SFXmRCpYnHMQMQpCJQ=
-----END RSA PRIVATE KEY-----`)

	// Initialize witness module
	witness := client.WitnessLite().
		New(client).
		WithSignerPEM(pemKey)

	// Option 1: Auto mode (automatic attestation for all WithExec)
	autoExample(ctx, witness, client)

	// Option 2: Explicit mode (manual control over attestation)
	explicitExample(ctx, witness, client)
}

func autoExample(ctx context.Context, witness *dagger.WitnessLite, client *dagger.Client) {
	fmt.Println("\n=== Auto Mode Example ===")

	// Get auto proxy client
	w := witness.Auto()
	defer witness.ExportAttestations("dist/attestations/auto")

	// Load source code
	src := client.Host().Directory("./testapp")

	// Build container - WithExec automatically creates attestations
	ctr := w.Container().
		From("golang:1.22").
		WithDirectory("/src", src).
		WithWorkdir("/src")

	// Build step (automatically attested)
	ctr = ctr.WithExec([]string{"go", "build", "-o", "hello", "."})

	// Run linter (automatically attested)
	ctr = ctr.WithExec([]string{"go", "vet", "./..."})

	// Generate SBOM (automatically attested)
	sbomCtr := w.Container().
		From("anchore/syft:latest").
		WithDirectory("/src", src).
		WithWorkdir("/src").
		WithExec([]string{"syft", ".", "-o", "spdx-json", "--file", "sbom.spdx.json"})

	// Export the SBOM
	sbom, err := sbomCtr.File("sbom.spdx.json").Contents(ctx)
	if err == nil {
		fmt.Printf("SBOM generated: %d bytes\n", len(sbom))
	}

	// Verify attestations meet minimal policy
	if err := witness.RequireAll(ctx, "minimal"); err != nil {
		fmt.Printf("Policy verification failed: %v\n", err)
	} else {
		fmt.Println("✓ All attestations verified successfully")
	}
}

func explicitExample(ctx context.Context, witness *dagger.WitnessLite, client *dagger.Client) {
	fmt.Println("\n=== Explicit Mode Example ===")

	// Load source code
	src := client.Host().Directory("./testapp")

	// Create base container
	ctr := client.Container().
		From("golang:1.22").
		WithDirectory("/src", src).
		WithWorkdir("/src")

	// Wrap container for explicit attestation control
	wrapped := witness.Wrap(ctr)

	// Build with explicit attestation
	ctr, err := wrapped.Exec(ctx, "build", []string{"go", "build", "-o", "hello", "."}, nil)
	if err == nil {
		fmt.Println("✓ Build attestation created")
	}

	// Lint with explicit attestation
	ctr, err = wrapped.Exec(ctx, "lint", []string{"go", "vet", "./..."}, nil)
	if err == nil {
		fmt.Println("✓ Lint attestation created")
	}

	// SBOM generation with materials and products
	sbomCtr := client.Container().
		From("anchore/syft:latest").
		WithDirectory("/src", src).
		WithWorkdir("/src")

	sbomCtr, err = witness.WitnessExec(
		ctx,
		sbomCtr,
		"sbom",
		[]string{"syft", ".", "-o", "spdx-json", "--file", "sbom.spdx.json"},
		&dagger.ExecOpts{Materials: true, Products: true},
	)

	if err == nil {
		fmt.Println("✓ SBOM attestation created (with materials/products)")
	}

	// Export all buffered attestations
	witness.ExportAttestations(ctx, "dist/attestations/explicit/buffered")

	fmt.Println("\n✓ Demo complete - check dist/attestations/ for DSSE files")
}