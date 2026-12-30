// SPDX-License-Identifier: GPL-2.0-or-later

// Package discovery finds the cgroups to confine on one node: it watches (or,
// with Once, lists) the node's pods by label selector and by the pod selectors
// of named Deployments and StatefulSets, turns each pod into a target (its pod
// cgroup, which covers every container under it, also one created later) and
// each running container of the skip list into a skip target, and locates
// their cgroup directories under /sys/fs/cgroup.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// Defaults: confine every container of a pod labelled rogueguard/confine=true.
const (
	DefaultLabelSelector    = "rogueguard/confine=true"
	DefaultAgentLabelKey    = "rogueguard/agent"
	DefaultRequireContainer = "" // no rule: a selected pod is always confined
	DefaultCgroupRoot       = "/sys/fs/cgroup"
	DefaultResync           = 60 * time.Second
)

// DefaultSkipContainers are never confined; empty, so every container of a
// selected pod is. Name helper containers here (a log shipper, a proxy) that
// must keep their own egress.
var DefaultSkipContainers []string

// Target is one cgroup to register: a pod (Skip false; Container empty), whose
// cgroup confines every container under it, or a container of a selected pod
// that is left out (Skip true).
type Target struct {
	Namespace      string
	Pod            string
	PodUID         string
	Container      string // skip targets only
	ContainerID    string // skip targets only; runtime prefix stripped
	AgentLabel     string // value of Config.AgentLabelKey on the pod
	ServiceAccount string
	Skip           bool   // leave this container out of the pod's confinement
	CgroupPath     string // set once resolved
}

// Key identifies a target across pod updates: a pod keeps its key while its
// containers restart, a skipped container changes key with its id.
func (t Target) Key() string {
	if t.Skip {
		return t.ContainerID
	}
	return "pod/" + t.PodUID
}

// Config selects pods and containers.
type Config struct {
	NodeName  string
	Namespace string // discover pods in this namespace only; empty = every namespace
	// LabelSelector selects pods by their own labels. Empty means
	// DefaultLabelSelector, unless Deployments or StatefulSets are given: then
	// empty turns the label path off and only their pods are confined.
	LabelSelector string
	// Deployments and StatefulSets name workloads as "<namespace>/<name>"
	// (or "<name>" in Namespace). Their pod selectors are read from the API, so
	// a pod is confined as long as it carries the workload's selector labels,
	// whatever its name; Run re-reads them every Resync.
	Deployments      []string
	StatefulSets     []string
	AgentLabelKey    string
	SkipContainers   []string
	RequireContainer string // pods without this container are skipped; empty = no rule
	CgroupRoot       string
	Resync           time.Duration
	// ResolveCgroup maps a container id to its cgroup directory; default
	// FindCgroup under CgroupRoot.
	ResolveCgroup func(containerID string) (string, error)
	// ResolvePodCgroup maps a pod UID to its cgroup directory; default
	// FindPodCgroup under CgroupRoot.
	ResolvePodCgroup func(podUID string) (string, error)
}

func (c Config) withDefaults() Config {
	if c.LabelSelector == "" && !c.workloads() {
		c.LabelSelector = DefaultLabelSelector
	}
	if c.AgentLabelKey == "" {
		c.AgentLabelKey = DefaultAgentLabelKey
	}
	if c.SkipContainers == nil {
		c.SkipContainers = DefaultSkipContainers
	}
	if c.CgroupRoot == "" {
		c.CgroupRoot = DefaultCgroupRoot
	}
	if c.Resync == 0 {
		c.Resync = DefaultResync
	}
	if c.ResolveCgroup == nil {
		root := c.CgroupRoot
		c.ResolveCgroup = func(id string) (string, error) { return FindCgroup(root, id) }
	}
	if c.ResolvePodCgroup == nil {
		root := c.CgroupRoot
		c.ResolvePodCgroup = func(uid string) (string, error) { return FindPodCgroup(root, uid) }
	}
	return c
}

// workloads reports whether any Deployment or StatefulSet is named.
func (c Config) workloads() bool { return len(c.Deployments)+len(c.StatefulSets) > 0 }

// Handler receives the reconciled changes. Add returning an error leaves the
// target unattached; it is retried on the next event or resync. Warn reports
// a named workload that could not be read (its pods stay unconfined until the
// next resync) and a workload reference that is not <namespace>/<name>.
type Handler struct {
	Add     func(Target) error
	Del     func(Target)
	Skipped func(namespace, pod, reason string)
	Warn    func(msg string)
}

// StripRuntime removes the "containerd://" style prefix of a status id.
func StripRuntime(id string) string {
	if i := strings.Index(id, "://"); i >= 0 {
		return id[i+3:]
	}
	return id
}

// Targets lists what to register for pod: the pod itself, whose cgroup
// confines every container under it, then one skip target per running
// container named in SkipContainers (init and ephemeral containers included).
// Or it returns a non-empty reason why the pod is skipped as a whole.
func Targets(pod *corev1.Pod, cfg Config) ([]Target, string) {
	cfg = cfg.withDefaults()
	if cfg.NodeName != "" && pod.Spec.NodeName != cfg.NodeName {
		return nil, "other node"
	}
	if pod.DeletionTimestamp != nil {
		return nil, "terminating"
	}
	if cfg.RequireContainer != "" {
		found := false
		for _, c := range pod.Spec.Containers {
			if c.Name == cfg.RequireContainer {
				found = true
			}
		}
		if !found {
			return nil, "missing container " + cfg.RequireContainer
		}
	}
	skip := map[string]bool{}
	for _, n := range cfg.SkipContainers {
		skip[n] = true
	}
	base := Target{
		Namespace:      pod.Namespace,
		Pod:            pod.Name,
		PodUID:         string(pod.UID),
		AgentLabel:     pod.Labels[cfg.AgentLabelKey],
		ServiceAccount: pod.Spec.ServiceAccountName,
	}
	out := []Target{base}
	add := func(statuses []corev1.ContainerStatus) {
		for _, s := range statuses {
			if !skip[s.Name] || s.State.Running == nil || s.ContainerID == "" {
				continue
			}
			t := base
			t.Container = s.Name
			t.ContainerID = StripRuntime(s.ContainerID)
			t.Skip = true
			out = append(out, t)
		}
	}
	add(pod.Status.InitContainerStatuses)
	add(pod.Status.ContainerStatuses)
	add(pod.Status.EphemeralContainerStatuses)
	return out, ""
}

// ErrNoCgroup means no directory under root/kubepods* names the container or pod.
var ErrNoCgroup = errors.New("cgroup not found")

// FindPodCgroup returns the first directory under <root>/kubepods*/ whose name
// contains pod<uid>: kubepods-<qos>-pod<uid>.slice with the dashes of the UID
// turned into underscores (systemd driver) or pod<uid> (cgroupfs driver). The
// directory exists from the pod sandbox on, before any container runs.
func FindPodCgroup(root, podUID string) (string, error) {
	if podUID == "" {
		return "", ErrNoCgroup
	}
	return findDir(root, func(name string) bool {
		return strings.Contains(name, "pod"+podUID) ||
			strings.Contains(name, "pod"+strings.ReplaceAll(podUID, "-", "_"))
	})
}

// FindCgroup returns the first directory under <root>/kubepods*/ whose name
// contains containerID: cri-containerd-<id>.scope (containerd, systemd
// driver), crio-<id>.scope (CRI-O) or <id> (cgroupfs driver).
func FindCgroup(root, containerID string) (string, error) {
	if containerID == "" {
		return "", ErrNoCgroup
	}
	return findDir(root, func(name string) bool { return strings.Contains(name, containerID) })
}

// findDir walks <root>/kubepods*/ for the first directory whose name matches.
func findDir(root string, match func(name string) bool) (string, error) {
	tops, err := filepath.Glob(filepath.Join(root, "kubepods*"))
	if err != nil {
		return "", err
	}
	sort.Strings(tops)
	var found string
	for _, top := range tops {
		err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable subtree: keep looking
			}
			if !d.IsDir() {
				return nil
			}
			if match(d.Name()) {
				found = p
				return filepath.SkipAll
			}
			return nil
		})
		if err != nil {
			return "", err
		}
		if found != "" {
			return found, nil
		}
	}
	return "", ErrNoCgroup
}

// Watcher keeps the confined set equal to the node's targets.
type Watcher struct {
	cfg      Config
	h        Handler
	client   kubernetes.Interface
	mu       sync.Mutex
	attached map[string]Target // by Key

	// Set when workloads are named: the API then lists the node's pods without
	// a label selector and selected filters them here.
	selMu     sync.Mutex
	label     labels.Selector // nil: no label path
	workloads []workloadSelector
}

// workloadSelector is the pod selector of one named Deployment or StatefulSet,
// which only matches pods of its own namespace.
type workloadSelector struct {
	namespace string
	sel       labels.Selector
}

// New builds a Watcher; cfg.NodeName is required for Run.
func New(client kubernetes.Interface, cfg Config, h Handler) *Watcher {
	return &Watcher{cfg: cfg.withDefaults(), h: h, client: client, attached: map[string]Target{}}
}

// Attached returns a copy of the confined targets.
func (w *Watcher) Attached() []Target {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]Target, 0, len(w.attached))
	for _, t := range w.attached {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Reconcile makes the attached set match pods: new targets are resolved and
// added, vanished ones removed. Safe to call from any goroutine.
func (w *Watcher) Reconcile(pods []*corev1.Pod) {
	w.mu.Lock()
	defer w.mu.Unlock()
	desired := map[string]Target{}
	for _, pod := range pods {
		ts, reason := Targets(pod, w.cfg)
		if reason != "" {
			if reason != "other node" && w.h.Skipped != nil {
				w.h.Skipped(pod.Namespace, pod.Name, reason)
			}
			continue
		}
		for _, t := range ts {
			desired[t.Key()] = t
		}
	}
	for key, t := range w.attached {
		if _, ok := desired[key]; !ok {
			delete(w.attached, key)
			if w.h.Del != nil {
				w.h.Del(t)
			}
		}
	}
	keys := make([]string, 0, len(desired))
	for k := range desired {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, ok := w.attached[key]; ok {
			continue
		}
		t := desired[key]
		what := "pod cgroup"
		var path string
		var err error
		if t.Skip {
			what = "container " + t.Container
			path, err = w.cfg.ResolveCgroup(t.ContainerID)
		} else {
			path, err = w.cfg.ResolvePodCgroup(t.PodUID)
		}
		if err != nil {
			if w.h.Skipped != nil {
				w.h.Skipped(t.Namespace, t.Pod, fmt.Sprintf("%s: %v", what, err))
			}
			continue
		}
		t.CgroupPath = path
		if w.h.Add != nil {
			if err := w.h.Add(t); err != nil {
				if w.h.Skipped != nil {
					w.h.Skipped(t.Namespace, t.Pod, fmt.Sprintf("%s: %v", what, err))
				}
				continue
			}
		}
		w.attached[key] = t
	}
}

func (w *Watcher) warn(msg string) {
	if w.h.Warn != nil {
		w.h.Warn(msg)
	}
}

// splitRef parses "<namespace>/<name>", or "<name>" with defaultNS.
func splitRef(ref, defaultNS string) (ns, name string, ok bool) {
	ns, name = defaultNS, ref
	if i := strings.IndexByte(ref, '/'); i >= 0 {
		ns, name = ref[:i], ref[i+1:]
	}
	return ns, name, ns != "" && name != ""
}

// resolveWorkloads reads the pod selector of every named Deployment and
// StatefulSet. One that cannot be read is warned about and left out until the
// next call.
func (w *Watcher) resolveWorkloads(ctx context.Context) {
	var out []workloadSelector
	add := func(kind, ref string, get func(ns, name string) (*metav1.LabelSelector, error)) {
		ns, name, ok := splitRef(ref, w.cfg.Namespace)
		if !ok {
			w.warn(fmt.Sprintf("%s %q: want <namespace>/<name>", kind, ref))
			return
		}
		ls, err := get(ns, name)
		if err != nil {
			w.warn(fmt.Sprintf("%s %s/%s: %v; its pods are not confined", kind, ns, name, err))
			return
		}
		sel, err := metav1.LabelSelectorAsSelector(ls)
		if err != nil {
			w.warn(fmt.Sprintf("%s %s/%s: selector: %v", kind, ns, name, err))
			return
		}
		out = append(out, workloadSelector{namespace: ns, sel: sel})
	}
	for _, ref := range w.cfg.Deployments {
		add("deployment", ref, func(ns, name string) (*metav1.LabelSelector, error) {
			d, err := w.client.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return nil, err
			}
			return d.Spec.Selector, nil
		})
	}
	for _, ref := range w.cfg.StatefulSets {
		add("statefulset", ref, func(ns, name string) (*metav1.LabelSelector, error) {
			s, err := w.client.AppsV1().StatefulSets(ns).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return nil, err
			}
			return s.Spec.Selector, nil
		})
	}
	w.selMu.Lock()
	w.workloads = out
	w.selMu.Unlock()
}

// prepare checks the config and, when workloads are named, parses the label
// selector and resolves the workloads once.
func (w *Watcher) prepare(ctx context.Context) error {
	if w.cfg.NodeName == "" {
		return errors.New("discovery: NodeName is required")
	}
	if !w.cfg.workloads() {
		return nil
	}
	if w.cfg.LabelSelector != "" {
		sel, err := labels.Parse(w.cfg.LabelSelector)
		if err != nil {
			return fmt.Errorf("discovery: label selector: %w", err)
		}
		w.label = sel
	}
	w.resolveWorkloads(ctx)
	return nil
}

// listOptions selects the node's pods; the label selector is applied by the
// API only when no workloads are named (the API cannot OR two selectors).
func (w *Watcher) listOptions() metav1.ListOptions {
	o := metav1.ListOptions{FieldSelector: "spec.nodeName=" + w.cfg.NodeName}
	if !w.cfg.workloads() {
		o.LabelSelector = w.cfg.LabelSelector
	}
	return o
}

// selected keeps the pods to confine. Without workloads the API already
// filtered by label; with them a pod passes when it matches the label
// selector (if any) or the selector of a named workload in its namespace.
func (w *Watcher) selected(pods []*corev1.Pod) []*corev1.Pod {
	if !w.cfg.workloads() {
		return pods
	}
	w.selMu.Lock()
	label, wl := w.label, w.workloads
	w.selMu.Unlock()
	var out []*corev1.Pod
	for _, p := range pods {
		set := labels.Set(p.Labels)
		if label != nil && label.Matches(set) {
			out = append(out, p)
			continue
		}
		for _, s := range wl {
			if s.namespace == p.Namespace && s.sel.Matches(set) {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// Run watches the node's pods (in Config.Namespace when set) until ctx ends.
// Every informer event and every resync period triggers a full Reconcile from
// the informer's store; named workloads are re-read every resync period too.
func (w *Watcher) Run(ctx context.Context) error {
	if err := w.prepare(ctx); err != nil {
		return err
	}
	factory := informers.NewSharedInformerFactoryWithOptions(w.client, w.cfg.Resync,
		informers.WithNamespace(w.cfg.Namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			lo := w.listOptions()
			o.FieldSelector, o.LabelSelector = lo.FieldSelector, lo.LabelSelector
		}))
	inf := factory.Core().V1().Pods().Informer()
	store := inf.GetStore()
	sync := func(any, ...any) {
		var pods []*corev1.Pod
		for _, o := range store.List() {
			if p, ok := o.(*corev1.Pod); ok {
				pods = append(pods, p)
			}
		}
		w.Reconcile(w.selected(pods))
	}
	if w.cfg.workloads() {
		go func() {
			t := time.NewTicker(w.cfg.Resync)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					w.resolveWorkloads(ctx)
					sync(nil)
				}
			}
		}()
	}
	_, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { sync(o) },
		UpdateFunc: func(o, n any) { sync(n) },
		DeleteFunc: func(o any) { sync(o) },
	})
	if err != nil {
		return err
	}
	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
		return errors.New("discovery: informer did not sync")
	}
	sync(nil)
	<-ctx.Done()
	return nil
}

// Once confines the node's current targets (in Config.Namespace when set) one
// time: one List instead of an informer, then a single Reconcile. For a Job
// that installs and exits: the pins keep enforcing, and the kernel keeps
// covering containers that restart under a registered pod; a pod created later
// needs another run.
func (w *Watcher) Once(ctx context.Context) error {
	if err := w.prepare(ctx); err != nil {
		return err
	}
	list, err := w.client.CoreV1().Pods(w.cfg.Namespace).List(ctx, w.listOptions())
	if err != nil {
		return fmt.Errorf("discovery: list pods: %w", err)
	}
	pods := make([]*corev1.Pod, 0, len(list.Items))
	for i := range list.Items {
		pods = append(pods, &list.Items[i])
	}
	w.Reconcile(w.selected(pods))
	return nil
}

// NodeNameFromEnv returns NODE_NAME, the usual downward-API source.
func NodeNameFromEnv() string { return os.Getenv("NODE_NAME") }
