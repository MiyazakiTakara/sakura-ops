// Command labinfo is test tooling of the lab upgrade drill (scripts/lab-upgrade-drill.sh, docs/dev/lab-deploy.md). It asks the running signer or
// issuer on its Unix socket what THE APPLICATION reports as its public identity, so that the drill can compare it before and after an update.
// It prints public information only (a public key, a certificate fingerprint, key ids); it reads no key and writes nothing. It is linked by no
// product binary and is run in a throw-away container with the peer uid and group the service admits.
//
//	labinfo signer SOCKET   key_id=..., public_key_hex=...
//	labinfo issuer SOCKET   issuer_key_id=..., ca_cert_sha256=...
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || !filepath.IsAbs(args[1]) {
		fmt.Fprintln(stderr, "usage: labinfo signer|issuer ABSOLUTE_SOCKET_PATH")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var err error
	switch args[0] {
	case "signer":
		err = signer(ctx, args[1], stdout)
	case "issuer":
		err = issuer(ctx, args[1], stdout)
	default:
		fmt.Fprintln(stderr, "usage: labinfo signer|issuer ABSOLUTE_SOCKET_PATH")
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "labinfo:", args[0]+":", err)
		return 1
	}
	return 0
}

func signer(ctx context.Context, socket string, out io.Writer) error {
	pub, keyID, err := signerclient.Client{Socket: socket}.Info(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "key_id=%s\npublic_key_hex=%s\n", keyID, hex.EncodeToString(pub))
	return nil
}

func issuer(ctx context.Context, socket string, out io.Writer) error {
	caPEM, keyID, err := issuerwire.Client{Socket: socket}.Info(ctx)
	if err != nil {
		return err
	}
	blk, _ := pem.Decode([]byte(caPEM))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return errors.New("the issuer returned no CA certificate")
	}
	sum := sha256.Sum256(blk.Bytes)
	fmt.Fprintf(out, "issuer_key_id=%s\nca_cert_sha256=%s\n", keyID, hex.EncodeToString(sum[:]))
	return nil
}
