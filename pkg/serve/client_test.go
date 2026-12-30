package serve

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestParseLine(t *testing.T) {
	cases := []struct {
		line string
		typ  string
	}{
		{`{"type":"ready","generation":"g1-2","kernel":"6.8.0","bpfLsm":true,"syscallHooksSkipped":0,"pinRoot":"/sys/fs/bpf/rogueguard","version":"0.2.0"}`, "ready"},
		{`{"type":"ack","cmd":"add","ok":true,"path":"/sys/fs/cgroup/x","cgid":1234,"flags":7}`, "ack"},
		{`{"type":"status","generation":"g1-2","cgroups":[{"cgid":1,"flags":0}],"links":6,"allow":2,"deny":10,"fqdn":{"exact":3,"wild":1,"learned":12}}`, "status"},
		{`{"type":"event","tsNs":1765123456789012345,"pid":4242,"tgid":4242,"cgid":1234,"root":1200,"action":"connect","blocked":true,"arg":1,"reason":"not-allowlisted","proto":"tcp","family":4,"daddr":"1.1.1.1","dport":443,"comm":"python3","name":""}`, "event"},
		{`{"type":"event","tsNs":1765123456789012346,"pid":0,"tgid":0,"cgid":1234,"root":1200,"action":"dns","blocked":false,"arg":0,"reason":"learn","proto":"","family":4,"daddr":"140.82.112.5","dport":0,"comm":"","name":""}`, "event"},
		{`{"type":"event","tsNs":1765123456789012347,"pid":7,"tgid":7,"cgid":1234,"root":1200,"action":"syscall","blocked":true,"arg":136,"abi":"ia32","reason":"personality","proto":"","family":0,"daddr":"","dport":0,"comm":"setarch","name":""}`, "event"},
	}
	for _, c := range cases {
		m, err := ParseLine([]byte(c.line))
		if err != nil {
			t.Fatalf("%s: %v", c.typ, err)
		}
		if m.Type != c.typ {
			t.Fatalf("got type %q want %q", m.Type, c.typ)
		}
	}
	m, _ := ParseLine([]byte(cases[2].line))
	if m.Status.Fqdn.Exact != 3 || m.Status.Fqdn.Wild != 1 || m.Status.Fqdn.Learned != 12 {
		t.Fatalf("status fqdn: %+v", m.Status)
	}
	m, _ = ParseLine([]byte(cases[3].line))
	if m.Event.Dport != 443 || m.Event.Reason != "not-allowlisted" || !m.Event.Blocked || m.Event.TsNs != 1765123456789012345 {
		t.Fatalf("event fields: %+v", m.Event)
	}
	m, _ = ParseLine([]byte(cases[4].line))
	if m.Event.Action != "dns" || m.Event.Reason != "learn" || m.Event.Blocked || m.Event.Daddr != "140.82.112.5" {
		t.Fatalf("dns event fields: %+v", m.Event)
	}
	m, _ = ParseLine([]byte(cases[5].line))
	if m.Event.Abi != "ia32" || m.Event.Arg != 136 || m.Event.Reason != "personality" {
		t.Fatalf("ia32 event fields: %+v", m.Event)
	}
	m, _ = ParseLine([]byte(cases[3].line))
	if m.Event.Abi != "" {
		t.Fatalf("abi should be empty when the loader did not send it: %+v", m.Event)
	}
	if _, err := ParseLine([]byte(`{"type":"nope"}`)); err == nil {
		t.Fatal("unknown type accepted")
	}
	if _, err := ParseLine([]byte(`not json`)); err == nil {
		t.Fatal("garbage accepted")
	}
}

// fakeChild answers commands like rogueguard serve and injects one event.
func fakeChild(t *testing.T, in io.Reader, out io.WriteCloser) {
	defer out.Close()
	fmt.Fprintln(out, `{"type":"ready","generation":"g9-9","kernel":"5.15.0-test","bpfLsm":false,"syscallHooksSkipped":1,"pinRoot":"/sys/fs/bpf/rogueguard","version":"0.3.0"}`)
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		switch {
		case len(f) == 1 && f[0] == "ping":
			fmt.Fprintln(out, `{"type":"ack","cmd":"ping","ok":true}`)
		case len(f) == 3 && f[0] == "add" && f[1] == "/missing":
			fmt.Fprintln(out, `{"type":"ack","cmd":"add","ok":false,"path":"/missing","error":"stat: No such file or directory"}`)
		case len(f) == 3 && f[0] == "add":
			fmt.Fprintf(out, `{"type":"event","tsNs":1,"pid":1,"tgid":1,"cgid":77,"action":"syscall","blocked":false,"arg":165,"reason":"mount","proto":"","family":0,"daddr":"","dport":0,"comm":"mount","name":""}`+"\n")
			fmt.Fprintf(out, `{"type":"ack","cmd":"add","ok":true,"path":%q,"cgid":77,"flags":%s}`+"\n", f[1], f[2])
		case len(f) == 2 && f[0] == "del":
			fmt.Fprintln(out, `{"type":"ack","cmd":"del","ok":true,"cgid":77}`)
		case len(f) == 1 && f[0] == "status":
			fmt.Fprintln(out, `{"type":"status","generation":"g9-9","cgroups":[{"cgid":77,"flags":5}],"links":6,"allow":1,"deny":10}`)
		default:
			fmt.Fprintf(out, `{"type":"ack","cmd":%q,"ok":false,"error":"unknown command"}`+"\n", f[0])
		}
	}
}

func TestClientRoundTrip(t *testing.T) {
	toChild, fromClient := io.Pipe()
	fromChild, toClient := io.Pipe()
	go fakeChild(t, toChild, toClient)
	c := NewClient(fromClient, fromChild)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := c.WaitReady(ctx)
	if err != nil || r.Generation != "g9-9" || r.BpfLsm || r.SyscallHooksSkipped != 1 {
		t.Fatalf("ready: %+v %v", r, err)
	}
	if err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	ack, err := c.Add(ctx, "/sys/fs/cgroup/kubepods.slice/x.scope", EnforceActions|EnforceNet)
	if err != nil || ack.Cgid != 77 || ack.Flags != 5 {
		t.Fatalf("add: %+v %v", ack, err)
	}
	select {
	case ev := <-c.Events():
		if ev.Action != "syscall" || ev.Reason != "mount" || ev.Cgid != 77 {
			t.Fatalf("event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event delivered")
	}
	if _, err := c.Add(ctx, "/missing", 0); err == nil || !strings.Contains(err.Error(), "stat") {
		t.Fatalf("missing path should fail with the child's error, got %v", err)
	}
	if _, err := c.Add(ctx, "/has space", 0); err == nil {
		t.Fatal("path with whitespace accepted")
	}
	st, err := c.Status(ctx)
	if err != nil || len(st.Cgroups) != 1 || st.Cgroups[0].Flags != 5 || st.Deny != 10 {
		t.Fatalf("status: %+v %v", st, err)
	}
	if _, err := c.DelCgid(ctx, 77); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("child did not close")
	}
	if err := c.Ping(ctx); err == nil {
		t.Fatal("ping after close succeeded")
	}
}
