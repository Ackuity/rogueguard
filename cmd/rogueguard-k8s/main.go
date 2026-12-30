// SPDX-License-Identifier: GPL-2.0-or-later

// rogueguard-k8s runs `rogueguard serve` on one node and confines the pods
// selected by label, or belonging to the Deployments and StatefulSets named
// with -deployments and -statefulsets (in one namespace with -namespace), at
// their pod cgroup, which covers every container under it, also one that
// restarts later;
// containers named in -skip-containers are left out. By default it stays
// resident and keeps the confined set current; with -once it confines the
// node's current pods and exits, leaving the
// pinned programs enforcing. Events are printed as JSON lines, enriched with
// the pod the cgroup belongs to.
//
//	rogueguard-k8s [-once] [flags] [-- rogueguard load flags...]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/ackuity/rogueguard/pkg/discovery"
	"github.com/ackuity/rogueguard/pkg/serve"
)

// enrichedEvent adds the pod registered as the event's root cgroup. The
// container is not named: the pod cgroup is registered as one tree and the
// event's cgid is the container's own cgroup.
type enrichedEvent struct {
	serve.Event
	Namespace  string `json:"namespace,omitempty"`
	Pod        string `json:"pod,omitempty"`
	AgentLabel string `json:"agentLabel,omitempty"`
}

func main() {
	var (
		nodeName  = flag.String("node-name", discovery.NodeNameFromEnv(), "node to watch (default $NODE_NAME)")
		selector  = flag.String("label-selector", discovery.DefaultLabelSelector, "pods to confine")
		namespace = flag.String("namespace", "", "namespace of the pods to confine (default: all namespaces)")
		deploys   = flag.String("deployments", "", "Deployments whose pods to confine, comma-separated <namespace>/<name>")
		ssets     = flag.String("statefulsets", "", "StatefulSets whose pods to confine, comma-separated <namespace>/<name>")
		agentKey  = flag.String("agent-label-key", discovery.DefaultAgentLabelKey, "pod label naming the agent")
		skip      = flag.String("skip-containers", strings.Join(discovery.DefaultSkipContainers, ","), "container names never confined")
		require   = flag.String("require-container", discovery.DefaultRequireContainer, "skip pods without this container (empty: confine all)")
		flags     = flag.Uint("flags", 0, "AG flags for every cgroup: 1 actions, 2 syscall, 4 net (0 observes)")
		bin       = flag.String("rogueguard-bin", "/usr/local/bin/rogueguard", "loader binary")
		cgRoot    = flag.String("cgroup-root", discovery.DefaultCgroupRoot, "host cgroup v2 mount")
		resync    = flag.Duration("resync", discovery.DefaultResync, "full reconcile period")
		kubeconf  = flag.String("kubeconfig", os.Getenv("KUBECONFIG"), "kubeconfig outside a cluster")
		noEvents  = flag.Bool("quiet", false, "do not print events")
		readyWait = flag.Duration("ready-timeout", 60*time.Second, "time allowed for the loader to install")
		once      = flag.Bool("once", false, "confine the node's current pods once, then exit; the pins keep enforcing")
	)
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s [-once] [flags] [-- rogueguard load flags...]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if *nodeName == "" {
		log.Fatal("--node-name or NODE_NAME is required")
	}
	if *flags > uint(serve.EnforceAll) {
		log.Fatalf("--flags %d out of range (0-7)", *flags)
	}
	log.SetOutput(os.Stderr)
	log.SetFlags(log.LstdFlags | log.LUTC)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg, err := rest.InClusterConfig()
	if err != nil {
		cfg, err = clientcmd.BuildConfigFromFlags("", *kubeconf)
		if err != nil {
			log.Fatalf("kubernetes config: %v", err)
		}
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		log.Fatalf("kubernetes client: %v", err)
	}

	readyCtx, readyCancel := context.WithTimeout(ctx, *readyWait)
	guard, err := serve.Start(readyCtx, *bin, flag.Args())
	readyCancel()
	if err != nil {
		log.Fatalf("rogueguard serve: %v", err)
	}
	r := guard.Ready()
	log.Printf("rogueguard %s ready: generation %s kernel %s bpfLsm=%v syscallHooksSkipped=%d", r.Version, r.Generation, r.Kernel, r.BpfLsm, r.SyscallHooksSkipped)

	var mu sync.Mutex
	byCgid := map[uint64]discovery.Target{}
	cgidOf := map[string]uint64{} // target key -> cgid
	cmdCtx := func() (context.Context, context.CancelFunc) { return context.WithTimeout(ctx, 10*time.Second) }

	h := discovery.Handler{
		Add: func(t discovery.Target) error {
			c, done := cmdCtx()
			defer done()
			fl := uint8(*flags)
			if t.Skip {
				fl = serve.Skip
			}
			ack, err := guard.Add(c, t.CgroupPath, fl)
			if err != nil {
				return err
			}
			mu.Lock()
			byCgid[ack.Cgid] = t
			cgidOf[t.Key()] = ack.Cgid
			mu.Unlock()
			if t.Skip {
				log.Printf("skipped container %s/%s/%s cgid=%d", t.Namespace, t.Pod, t.Container, ack.Cgid)
			} else {
				log.Printf("confined %s/%s cgid=%d flags=%d", t.Namespace, t.Pod, ack.Cgid, ack.Flags)
			}
			return nil
		},
		Del: func(t discovery.Target) {
			mu.Lock()
			cgid, ok := cgidOf[t.Key()]
			delete(cgidOf, t.Key())
			delete(byCgid, cgid)
			mu.Unlock()
			if !ok {
				return
			}
			c, done := cmdCtx()
			defer done()
			if _, err := guard.DelCgid(c, cgid); err != nil {
				log.Printf("release %s/%s %s: %v", t.Namespace, t.Pod, t.Container, err)
				return
			}
			log.Printf("released %s/%s %s cgid=%d", t.Namespace, t.Pod, t.Container, cgid)
		},
		Skipped: func(ns, pod, reason string) { log.Printf("skipped %s/%s: %s", ns, pod, reason) },
		Warn:    func(msg string) { log.Printf("warning: %s", msg) },
	}
	w := discovery.New(client, discovery.Config{
		NodeName:         *nodeName,
		Namespace:        *namespace,
		LabelSelector:    *selector,
		Deployments:      splitList(*deploys),
		StatefulSets:     splitList(*ssets),
		AgentLabelKey:    *agentKey,
		SkipContainers:   splitList(*skip),
		RequireContainer: *require,
		CgroupRoot:       *cgRoot,
		Resync:           *resync,
	}, h)

	go func() {
		enc := json.NewEncoder(os.Stdout)
		for ev := range guard.Events() {
			if *noEvents {
				continue
			}
			out := enrichedEvent{Event: ev}
			mu.Lock()
			if t, ok := byCgid[ev.Root]; ok {
				out.Namespace, out.Pod, out.AgentLabel = t.Namespace, t.Pod, t.AgentLabel
			}
			mu.Unlock()
			_ = enc.Encode(out)
		}
	}()
	go func() {
		<-guard.Done()
		log.Printf("rogueguard serve exited; stopping")
		cancel()
	}()

	if *once {
		if err := w.Once(ctx); err != nil {
			log.Fatalf("discovery: %v", err)
		}
		pods := 0
		for _, t := range w.Attached() {
			if !t.Skip {
				pods++
			}
		}
		log.Printf("confined %d pods on %s; exiting, pins keep enforcing", pods, *nodeName)
	} else if err := w.Run(ctx); err != nil && ctx.Err() == nil {
		log.Printf("discovery: %v", err)
	}
	// stdin closes, the loader exits 0 and the pins keep enforcing
	if err := guard.Close(); err != nil {
		log.Printf("rogueguard exit: %v", err)
	}
	if d := guard.Dropped(); d > 0 {
		log.Printf("%d events dropped (stdout not drained)", d)
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}
