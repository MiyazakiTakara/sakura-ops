// Command sakuraops-release builds, signs and verifies the SakuraOps agent release artefacts (NEXT-024, ADR-0004,
// docs/dev/release.md). It never publishes, tags or uploads anything and holds no key: the signing key is a file the caller names,
// and it must be 0600/0400, owned by the caller and not a symlink.
//
//	sakuraops-release build  -out DIR -version V -commit HEX -public-key FILE [-source-date-epoch N] [-arch amd64,arm64] [-repo DIR]
//	sakuraops-release sign   -dir DIR -key FILE
//	sakuraops-release verify -dir DIR -public-key FILE -min-version V [-arch amd64|arm64]
//
// Exit codes: 0 ok, 1 refusal or failure, 2 usage.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/release"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: sakuraops-release build -out DIR -version V -commit HEX -public-key FILE [-source-date-epoch N] [-arch amd64,arm64] [-repo DIR]")
	fmt.Fprintln(w, "       sakuraops-release sign -dir DIR -key FILE")
	fmt.Fprintln(w, "       sakuraops-release verify -dir DIR -public-key FILE -min-version V [-arch amd64|arm64]")
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "build":
		out := fs.String("out", "", "output directory (must not exist or be empty)")
		version := fs.String("version", "", "SemVer version without build metadata")
		commit := fs.String("commit", "", "source commit, lower-case hex")
		pub := fs.String("public-key", "", "release public key (SPKI PEM); only its key id is used")
		sde := fs.String("source-date-epoch", os.Getenv("SOURCE_DATE_EPOCH"), "fixed build time in seconds (default $SOURCE_DATE_EPOCH)")
		arch := fs.String("arch", "amd64,arm64", "comma-separated architectures; arm64 is build-only and untested")
		repo := fs.String("repo", ".", "repository root")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *out == "" || *version == "" || *commit == "" || *pub == "" || *sde == "" {
			usage(stderr)
			return 2
		}
		epoch, err := strconv.ParseInt(*sde, 10, 64)
		if err != nil {
			fmt.Fprintln(stderr, "sakuraops-release: source-date-epoch is not an integer")
			return 2
		}
		pk, err := release.LoadPublicKey(*pub)
		if err != nil {
			return fail(stderr, err)
		}
		m, err := release.Build(ctx, release.BuildOptions{RepoDir: *repo, OutDir: *out, Version: *version, Commit: *commit, SourceDateEpoch: epoch,
			Arches: strings.Split(*arch, ","), PublicKey: pk, MinProtocol: release.Protocol{Major: transport.ProtocolMajor, Minor: transport.ProtocolMinor}})
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "built %s %s (unsigned): %d artefacts in %s\n", m.Product, m.Version, len(m.Artefacts), *out)
		for _, a := range m.Artefacts {
			fmt.Fprintf(stdout, "  %s  %s  %s\n", a.SHA256, a.Arch, a.File)
		}
		return 0
	case "sign":
		dir := fs.String("dir", "", "release directory holding manifest.json")
		key := fs.String("key", "", "Ed25519 private key file (PKCS#8 PEM, mode 0600 or 0400, owned by you, not a symlink)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *dir == "" || *key == "" {
			usage(stderr)
			return 2
		}
		priv, err := release.LoadPrivateKey(*key)
		if err != nil {
			return fail(stderr, err)
		}
		m, err := release.SignDir(*dir, priv)
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "signed %s %s with %s\n", m.Product, m.Version, m.KeyID)
		return 0
	case "verify":
		dir := fs.String("dir", "", "release directory (manifest.json, manifest.json.sig and the artefacts)")
		pub := fs.String("public-key", "", "pinned release public key (SPKI PEM) from the panel or an independent channel, never from the download")
		minV := fs.String("min-version", "", "lowest acceptable version (anti-downgrade); 0.0.0 only on purpose")
		arch := fs.String("arch", "", "require an artefact for this architecture")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *dir == "" || *pub == "" || *minV == "" {
			usage(stderr)
			return 2
		}
		pk, err := release.LoadPublicKey(*pub)
		if err != nil {
			return fail(stderr, err)
		}
		v, err := release.Verify(release.VerifyOptions{Dir: *dir, PublicKey: pk, MinVersion: *minV, Arch: *arch})
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "verified %s %s signed by %s\n", v.Manifest.Product, v.Manifest.Version, v.Manifest.KeyID)
		for _, a := range v.Manifest.Artefacts {
			fmt.Fprintf(stdout, "  ok  %s  %s  %s  %s\n", a.Arch, a.Format, a.Maturity, a.File)
		}
		return 0
	}
	usage(stderr)
	return 2
}

func fail(w io.Writer, err error) int {
	fmt.Fprintln(w, "sakuraops-release:", err)
	return 1
}
