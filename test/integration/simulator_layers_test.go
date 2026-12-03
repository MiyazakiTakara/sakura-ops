//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Review of #113: each layer of the switch is tested on its own, so a mutation of one layer cannot hide behind the other.

// TestSimulatorOffRunStartEachLayerAlone: run start has two layers. (A) the plan recheck, which uses the hub's availability rule, and (B) the
// store's capability rule, which uses NewRun.Simulator. A plan is made while the simulator is on; then a hub with ONLY layer A off, and a hub
// with ONLY layer B off, must each refuse it with 423 simulator_disabled and create nothing.
func TestSimulatorOffRunStartEachLayerAlone(t *testing.T) {
	d := newDelWorld(t)
	lab := task.AvailabilityFor(task.SimulatorLab)
	off := task.AvailabilityFor(task.SimulatorOff)
	for name, o := range map[string]authOpts{
		// A alone: the availability rule says off, the Simulator setting says lab (layer B would pass).
		"recheck layer alone (availability off, store lab)": {planAvail: off},
		// B alone: the availability rule says lab (the recheck passes), the Simulator setting says off.
		"store layer alone (availability lab, store off)": {planAvail: lab, simOff: true},
	} {
		t.Run(name, func(t *testing.T) {
			p := d.plan("cap-two", d.host.Id)
			hub := startAuthEnv(t, d.e.c, d.e.db, d.e.clock, o)
			runsBefore := hub.count(`SELECT count(*) FROM sakuraops.runs`)
			k, _ := newUUID()
			r := hub.as(d.bob, "POST", "/api/v1/plans/"+p.Id+"/runs", nil, withHeader("Idempotency-Key", "key-"+k))
			if r.code != 423 || r.errCode() != "simulator_disabled" {
				t.Fatalf("run start: %d %s", r.code, r.body)
			}
			if n := hub.count(`SELECT count(*) FROM sakuraops.runs`); n != runsBefore {
				t.Fatalf("a run was created: %d -> %d", runsBefore, n)
			}
		})
	}
}

// TestSimulatorOffGatewayLeavesAnOfferedCommandAlone: a command already offered at epoch N, then a Hello (epoch N+1) and a gateway with
// the default switch: it is neither offered again nor rejected (an agent may hold it), and stays `offered`.
func TestSimulatorOffGatewayLeavesAnOfferedCommandAlone(t *testing.T) {
	d := newDelWorld(t)
	_, cmd, agent := d.readyCommand(t)
	if ok, err := d.markOffered(agent, cmd, d.epoch(agent)); err != nil || !ok { // lab store, epoch N
		t.Fatalf("offer with the simulator on: %v %v", ok, err)
	}
	d.e.reportCaps(d.host.Id, echoCap) // a Hello: epoch N+1, the agent still reports the action
	d.openStream(agent)
	off := gwsql.NewCommands(d.gst) // the default: off
	ok, err := off.MarkOffered(context.Background(), agent, "gw-cap", d.epoch(agent), cmd, time.Second)
	ref := refusedErr(t, err)
	if ok || ref.Rejected || ref.Code != "simulator_disabled" {
		t.Fatalf("%v %+v", ok, ref)
	}
	if got := d.cmdRow(cmd); got != "offered/-/1/true" {
		t.Fatalf("an offered command must stay offered: %s", got)
	}
}

// TestMigration00026Upgrade: a database at 00025 upgrades by applying only 00026. Before it the commands guard refuses
// ready -> rejected with simulator_disabled; after it the guard allows exactly that reason (and the 00025 ones) and no other; a second up is a no-op.
func TestMigration00026Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 25)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	guardKnows := func() bool {
		var b bool
		if err := su.QueryRow(ctx, `SELECT prosrc LIKE '%simulator_disabled%' FROM pg_proc WHERE proname = 'commands_guard'`).Scan(&b); err != nil {
			t.Fatal(describe(err))
		}
		return b
	}
	if guardKnows() {
		t.Fatal("before 00026 the commands guard must not know simulator_disabled")
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 26)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 26 {
		t.Fatalf("the upgrade must apply only 00026: %v %v", applied, err)
	}
	if !guardKnows() {
		t.Fatal("after 00026 the commands guard allows ready -> rejected with simulator_disabled")
	}
	var keeps bool
	if err := su.QueryRow(ctx, `SELECT prosrc LIKE '%capability_missing%' AND prosrc LIKE '%capability_unknown%' FROM pg_proc WHERE proname = 'commands_guard'`).Scan(&keeps); err != nil || !keeps {
		t.Fatalf("the 00025 reasons must survive: %v %v", keeps, err)
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 26)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// TestReadyCommandMayBeRejectedForSimulatorDisabled: the guard's behaviour on a real command: simulator_disabled is allowed, a made-up
// reason is not (the transition stays as narrow as the migration says).
func TestReadyCommandMayBeRejectedForSimulatorDisabled(t *testing.T) {
	d := newDelWorld(t)
	_, cmd, _ := d.readyCommand(t)
	ctx := context.Background()
	su := d.e.c.superConn(t, d.e.db)
	if _, err := su.Exec(ctx, `UPDATE sakuraops.commands SET status = 'rejected', reason = 'simulator_disabled_x', finished_at = now() WHERE command_id = $1`, cmd); pgCode(err) != "23000" {
		t.Fatalf("a look-alike reason must be refused: %v", err)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.commands SET status = 'rejected', reason = 'simulator_disabled', finished_at = now() WHERE command_id = $1`, cmd); err != nil {
		t.Fatalf("ready -> rejected with simulator_disabled: %v", describe(err))
	}
}
