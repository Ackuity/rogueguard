// SPDX-License-Identifier: GPL-2.0-or-later

// Package serve drives `rogueguard serve`: commands go in on stdin, one JSON
// object per line comes back on stdout (a ready line, acks, status and events).
// The wire format is documented at the top of src/rogueguard.c.
package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
)

// Flags byte stored per cgroup; 0 observes every layer. Skip, alone, marks a
// cgroup under a confined one (a helper container in the pod) that is left
// alone together with everything under it.
const (
	EnforceActions uint8 = 1
	EnforceSyscall uint8 = 2
	EnforceNet     uint8 = 4
	EnforceAll     uint8 = 7
	Skip           uint8 = 8
)

// Ready is the first line serve prints.
type Ready struct {
	Type       string `json:"type"`
	Generation string `json:"generation"`
	Kernel     string `json:"kernel"`
	BpfLsm     bool   `json:"bpfLsm"`
	PinRoot    string `json:"pinRoot"`
	Version    string `json:"version"`
	// SyscallHooksSkipped counts denylist syscalls the loader could not hook
	// on this kernel (absent, or present without an ftrace site).
	SyscallHooksSkipped int `json:"syscallHooksSkipped"`
}

// Ack answers one command.
type Ack struct {
	Type  string `json:"type"`
	Cmd   string `json:"cmd"`
	OK    bool   `json:"ok"`
	Path  string `json:"path,omitempty"`
	Cgid  uint64 `json:"cgid,omitempty"`
	Flags uint8  `json:"flags,omitempty"`
	Error string `json:"error,omitempty"`
	Note  string `json:"note,omitempty"`
}

// CgroupStatus is one confined cgroup in a Status.
type CgroupStatus struct {
	Cgid  uint64 `json:"cgid"`
	Flags uint8  `json:"flags"`
}

// Status answers the status command.
type Status struct {
	Type       string         `json:"type"`
	Generation string         `json:"generation"`
	Cgroups    []CgroupStatus `json:"cgroups"`
	Links      int            `json:"links"`
	Allow      int            `json:"allow"`
	Deny       int            `json:"deny"`
	Fqdn       FqdnStatus     `json:"fqdn"`
}

// FqdnStatus counts the domain allowlist: exact and wildcard rules, and the
// IPs currently learned from DNS answers.
type FqdnStatus struct {
	Exact   int `json:"exact"`
	Wild    int `json:"wild"`
	Learned int `json:"learned"`
}

// Event is one ring-buffer record. Action is one of file, kill, exec, connect,
// syscall, egress, cap or dns; a dns event (reason "learn") records an IP the
// resolver returned for an allowed name, and its Arg is the rule's index. A
// syscall event's Arg is a number in the table its Abi names: i386 numbering
// when Abi is "ia32", so use Reason for the name.
// Cgid is the caller's own cgroup, Root the registered cgroup (the pod's) it
// descends from, which is what Add acknowledged.
type Event struct {
	Type    string `json:"type"`
	TsNs    int64  `json:"tsNs"`
	Pid     uint32 `json:"pid"`
	Tgid    uint32 `json:"tgid"`
	Cgid    uint64 `json:"cgid"`
	Root    uint64 `json:"root"`
	Action  string `json:"action"`
	Blocked bool   `json:"blocked"`
	Arg     uint32 `json:"arg"`
	Abi     string `json:"abi"` // x64, ia32 or x32: the syscall entry; x64 on other events
	Reason  string `json:"reason"`
	Proto   string `json:"proto"`
	Family  uint8  `json:"family"`
	Daddr   string `json:"daddr"`
	Dport   uint16 `json:"dport"`
	Comm    string `json:"comm"`
	Name    string `json:"name"`
}

// Message is one parsed stdout line; exactly one pointer is set.
type Message struct {
	Type   string
	Ready  *Ready
	Ack    *Ack
	Status *Status
	Event  *Event
}

// ParseLine decodes one stdout line.
func ParseLine(line []byte) (Message, error) {
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return Message{}, fmt.Errorf("serve: bad line %q: %w", string(line), err)
	}
	m := Message{Type: head.Type}
	var err error
	switch head.Type {
	case "ready":
		m.Ready = &Ready{}
		err = json.Unmarshal(line, m.Ready)
	case "ack":
		m.Ack = &Ack{}
		err = json.Unmarshal(line, m.Ack)
	case "status":
		m.Status = &Status{}
		err = json.Unmarshal(line, m.Status)
	case "event":
		m.Event = &Event{}
		err = json.Unmarshal(line, m.Event)
	default:
		return m, fmt.Errorf("serve: unknown message type %q", head.Type)
	}
	if err != nil {
		return Message{}, fmt.Errorf("serve: bad %s line: %w", head.Type, err)
	}
	return m, nil
}

// ErrClosed is returned once the child has exited or its stdout closed.
var ErrClosed = errors.New("serve: child closed")

// Client talks to one serve process. Commands are serialised: one in flight.
type Client struct {
	w       io.WriteCloser
	cmd     *exec.Cmd
	mu      sync.Mutex
	replies chan Message
	events  chan Event
	readyCh chan struct{}
	ready   Ready
	done    chan struct{}
	err     error
	dropped atomic.Int64
}

// NewClient wraps an already running protocol peer (used by Start and tests).
func NewClient(w io.WriteCloser, r io.Reader) *Client {
	c := &Client{
		w:       w,
		replies: make(chan Message, 1),
		events:  make(chan Event, 4096),
		readyCh: make(chan struct{}),
		done:    make(chan struct{}),
	}
	go c.read(r)
	return c
}

// Start runs `bin serve args...`, forwards its stderr to this process's
// stderr and waits for the ready line.
func Start(ctx context.Context, bin string, args []string) (*Client, error) {
	cmd := exec.Command(bin, append([]string{"serve"}, args...)...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("serve: start %s: %w", bin, err)
	}
	c := NewClient(stdin, stdout)
	c.cmd = cmd
	if _, err := c.WaitReady(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) read(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	readyDone := false
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		m, err := ParseLine(line)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		switch m.Type {
		case "ready":
			if !readyDone {
				c.ready = *m.Ready
				readyDone = true
				close(c.readyCh)
			}
		case "event":
			select {
			case c.events <- *m.Event:
			default:
				c.dropped.Add(1)
			}
		default:
			select {
			case c.replies <- m:
			default:
				fmt.Fprintf(os.Stderr, "serve: unexpected reply dropped: %s\n", line)
			}
		}
	}
	c.err = sc.Err()
	if c.err == nil {
		c.err = ErrClosed
	}
	close(c.done)
	close(c.events)
}

// WaitReady blocks for the ready line.
func (c *Client) WaitReady(ctx context.Context) (Ready, error) {
	select {
	case <-c.readyCh:
		return c.ready, nil
	case <-c.done:
		return Ready{}, c.err
	case <-ctx.Done():
		return Ready{}, ctx.Err()
	}
}

// Ready returns the ready line (zero until WaitReady succeeded).
func (c *Client) Ready() Ready { return c.ready }

// Events streams ring-buffer events; closed when the child closes.
func (c *Client) Events() <-chan Event { return c.events }

// Dropped counts events discarded because Events was not drained.
func (c *Client) Dropped() int64 { return c.dropped.Load() }

// Done is closed when the child's stdout closes.
func (c *Client) Done() <-chan struct{} { return c.done }

func (c *Client) roundTrip(ctx context.Context, line string) (Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return Message{}, c.err
	default:
	}
	if _, err := io.WriteString(c.w, line+"\n"); err != nil {
		return Message{}, fmt.Errorf("serve: write: %w", err)
	}
	select {
	case m := <-c.replies:
		return m, nil
	case <-c.done:
		return Message{}, c.err
	case <-ctx.Done():
		return Message{}, ctx.Err()
	}
}

func (c *Client) ack(ctx context.Context, line string) (Ack, error) {
	m, err := c.roundTrip(ctx, line)
	if err != nil {
		return Ack{}, err
	}
	if m.Ack == nil {
		return Ack{}, fmt.Errorf("serve: expected ack, got %s", m.Type)
	}
	if !m.Ack.OK {
		return *m.Ack, fmt.Errorf("serve: %s: %s", m.Ack.Cmd, m.Ack.Error)
	}
	return *m.Ack, nil
}

func checkToken(what, s string) error {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return fmt.Errorf("serve: %s must be non-empty and contain no whitespace: %q", what, s)
	}
	return nil
}

// Add confines the cgroup at path with flags (idempotent: updates flags).
func (c *Client) Add(ctx context.Context, path string, flags uint8) (Ack, error) {
	if err := checkToken("cgroup path", path); err != nil {
		return Ack{}, err
	}
	if flags > EnforceAll {
		return Ack{}, fmt.Errorf("serve: flags %d out of range", flags)
	}
	return c.ack(ctx, fmt.Sprintf("add %s %d", path, flags))
}

// Del releases the cgroup at path.
func (c *Client) Del(ctx context.Context, path string) (Ack, error) {
	if err := checkToken("cgroup path", path); err != nil {
		return Ack{}, err
	}
	return c.ack(ctx, "del "+path)
}

// DelCgid releases a cgroup by id, for containers whose directory is gone.
func (c *Client) DelCgid(ctx context.Context, cgid uint64) (Ack, error) {
	return c.ack(ctx, fmt.Sprintf("del cgid:%d", cgid))
}

// Allow adds or removes one proto,cidr,port allowlist entry.
func (c *Client) Allow(ctx context.Context, add bool, spec string) (Ack, error) {
	if err := checkToken("allow spec", spec); err != nil {
		return Ack{}, err
	}
	return c.ack(ctx, "allow "+addDel(add)+" "+spec)
}

// Fqdn adds or removes one domain allowlist rule: an exact name such as
// api.example.com or a subdomain wildcard such as *.example.com.
func (c *Client) Fqdn(ctx context.Context, add bool, pattern string) (Ack, error) {
	if err := checkToken("fqdn pattern", pattern); err != nil {
		return Ack{}, err
	}
	return c.ack(ctx, "fqdn "+addDel(add)+" "+pattern)
}

// Deny adds or removes one exec denylist basename.
func (c *Client) Deny(ctx context.Context, add bool, name string) (Ack, error) {
	if err := checkToken("deny name", name); err != nil {
		return Ack{}, err
	}
	return c.ack(ctx, "deny "+addDel(add)+" "+name)
}

func addDel(add bool) string {
	if add {
		return "add"
	}
	return "del"
}

// Ping checks the child answers.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.ack(ctx, "ping")
	return err
}

// Status returns the child's view of what is confined.
func (c *Client) Status(ctx context.Context) (Status, error) {
	m, err := c.roundTrip(ctx, "status")
	if err != nil {
		return Status{}, err
	}
	if m.Status == nil {
		return Status{}, fmt.Errorf("serve: expected status, got %s", m.Type)
	}
	return *m.Status, nil
}

// Close ends the session: stdin closes, the child exits 0 and leaves its
// pins (enforcement) in place. Waits for the process when Start was used.
func (c *Client) Close() error {
	err := c.w.Close()
	if c.cmd != nil {
		if werr := c.cmd.Wait(); werr != nil && err == nil {
			err = werr
		}
	}
	return err
}
