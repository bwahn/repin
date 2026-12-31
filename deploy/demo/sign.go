//go:build ignore

// sign.go is a standalone demo-lab helper: it generates an Ed25519 keypair
// and signs a manifest payload for local E2E testing against the Docker
// demo lab. It is built with `//go:build ignore` so it is never compiled
// into the repin-agent binary and never reachable from production code;
// run it with `go run deploy/demo/sign.go <keygen|sign> ...`.
//
// Key/manifest encoding matches cmd/repin-agent/main.go exactly: a pubkey
// file is base64 (std encoding) of the raw 32-byte Ed25519 public key, and
// a signed manifest's "signature" field is base64 (std encoding) of the
// raw 64-byte Ed25519 signature over manifest.CanonicalBytes.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/bwahn/repin/internal/manifest"
	"github.com/bwahn/repin/pkg/spec"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "keygen":
		if len(os.Args) != 4 {
			usage()
		}
		keygen(os.Args[2], os.Args[3])
	case "sign":
		if len(os.Args) != 5 {
			usage()
		}
		sign(os.Args[2], os.Args[3], os.Args[4])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  go run deploy/demo/sign.go keygen <priv-out> <pub-out>")
	fmt.Fprintln(os.Stderr, "  go run deploy/demo/sign.go sign <priv-path> <payload-json> <manifest-out>")
	os.Exit(1)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// keygen writes a base64-encoded raw Ed25519 private key (64 bytes) to
// privOut and the corresponding base64-encoded raw public key (32 bytes,
// the exact format cmd/repin-agent's --pubkey flag expects) to pubOut.
func keygen(privOut, pubOut string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	must(os.WriteFile(privOut, []byte(base64.StdEncoding.EncodeToString(priv)), 0o600))
	must(os.WriteFile(pubOut, []byte(base64.StdEncoding.EncodeToString(pub)), 0o644))
	fmt.Printf("wrote demo keypair: priv=%s pub=%s\n", privOut, pubOut)
}

// sign reads a spec.ManifestPayload from payloadPath (plain JSON, no
// "signature" field), canonicalizes it with manifest.CanonicalBytes (the
// same function Verify uses), signs it with the private key at privPath,
// and writes the full spec.Manifest (payload + signature) to outPath.
func sign(privPath, payloadPath, outPath string) {
	privRaw, err := os.ReadFile(privPath)
	must(err)
	privBytes, err := base64.StdEncoding.Strict().DecodeString(string(privRaw))
	must(err)
	if len(privBytes) != ed25519.PrivateKeySize {
		must(fmt.Errorf("private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(privBytes)))
	}
	priv := ed25519.PrivateKey(privBytes)

	payloadRaw, err := os.ReadFile(payloadPath)
	must(err)
	var payload spec.ManifestPayload
	must(json.Unmarshal(payloadRaw, &payload))

	canonical, err := manifest.CanonicalBytes(payload)
	must(err)
	sig := ed25519.Sign(priv, canonical)

	m := spec.Manifest{
		ManifestPayload: payload,
		Signature:       base64.StdEncoding.EncodeToString(sig),
	}
	out, err := json.MarshalIndent(m, "", "  ")
	must(err)
	must(os.WriteFile(outPath, out, 0o644))
	fmt.Printf("wrote signed manifest: %s\n", outPath)
}
