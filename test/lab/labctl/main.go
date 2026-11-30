// Command labctl is the lab's helper for scripts/lab.sh (NEXT-020): it seeds the lab through the hub's public API, lists the real
// agents, waits for them to connect and runs the smoke scenario. Test tooling; not part of the product and linked by no product
// binary. It never prints passwords, keys or tokens.
//
//	labctl seed        -dir DIR
//	labctl agents      -dir DIR                  (TSV: alias, agent_id, config, certificate)
//	labctl wait-online -dir DIR [-timeout 60s]
//	labctl smoke       -dir DIR [-timeout 120s]
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/test/lab/labkit"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: labctl seed|agents|wait-online|smoke -dir DIR")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("dir", "", "lab directory")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall bound")
	if err := fs.Parse(args[1:]); err != nil || *dir == "" || fs.NArg() != 0 {
		return 2
	}
	lab, err := labkit.Load(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "labctl:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "labctl:", args[0]+":", err); return 1 }
	switch args[0] {
	case "seed":
		if err := lab.Seed(ctx); err != nil {
			return fail(err)
		}
	case "agents":
		nodes, err := lab.Nodes("agents")
		if err != nil {
			return fail(err)
		}
		for _, n := range nodes {
			if !strings.HasPrefix(n.Alias, "lab-sim-") {
				continue
			}
			fmt.Printf("%s\t%s\t%s\t%s\n", n.Alias, n.AgentID, n.Config(), n.Cert())
		}
	case "wait-online":
		admin, err := lab.AdminClient(ctx)
		if err != nil {
			return fail(err)
		}
		nodes, err := lab.Nodes("agents")
		if err != nil {
			return fail(err)
		}
		if err := lab.WaitOnline(ctx, admin, nodes, *timeout); err != nil {
			return fail(err)
		}
	case "smoke":
		if _, err := lab.Smoke(ctx, os.Stdout, *timeout); err != nil {
			return fail(err)
		}
		fmt.Println("smoke: PASS")
	default:
		return 2
	}
	return 0
}
