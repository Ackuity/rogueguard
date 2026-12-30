package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func running(name, id string) corev1.ContainerStatus {
	return corev1.ContainerStatus{
		Name:        name,
		ContainerID: id,
		State:       corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	}
}

func agentPod(name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "agent-testing", UID: types.UID("uid-" + name),
			Labels: map[string]string{"rogueguard/confine": "true", "rogueguard/agent": "billing-agent"},
		},
		Spec: corev1.PodSpec{
			NodeName:           "node-a",
			ServiceAccountName: "billing-sa",
			Containers:         []corev1.Container{{Name: "billing-agent"}, {Name: "helper"}},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{
				running("billing-agent", "containerd://aaa111"),
				running("helper", "containerd://bbb222"),
				{Name: "waiting", ContainerID: "", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}},
			},
			InitContainerStatuses:      []corev1.ContainerStatus{running("init-tools", "containerd://ccc333")},
			EphemeralContainerStatuses: []corev1.ContainerStatus{running("debugger", "containerd://ddd444")},
		},
	}
}

func TestTargets(t *testing.T) {
	cfg := Config{NodeName: "node-a", RequireContainer: "helper", SkipContainers: []string{"helper"}}
	ts, reason := Targets(agentPod("billing"), cfg)
	if reason != "" {
		t.Fatalf("unexpected skip: %s", reason)
	}
	// the pod itself, then the skipped helper; the agent containers are
	// covered by the pod cgroup and are no targets of their own
	if len(ts) != 2 || ts[0].Skip || ts[0].Container != "" || ts[0].Key() != "pod/uid-billing" {
		t.Fatalf("targets: %+v", ts)
	}
	p := ts[0]
	if p.AgentLabel != "billing-agent" || p.ServiceAccount != "billing-sa" ||
		p.Namespace != "agent-testing" || p.PodUID != "uid-billing" || p.Pod != "billing" {
		t.Fatalf("pod target: %+v", p)
	}
	h := ts[1]
	if !h.Skip || h.Container != "helper" || h.ContainerID != "bbb222" || h.Key() != "bbb222" || h.Pod != "billing" {
		t.Fatalf("skip target: %+v", h)
	}
	// a skipped container that is not running yet is no target
	notYet := agentPod("later")
	notYet.Status.ContainerStatuses[1].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}
	if ts, _ := Targets(notYet, cfg); len(ts) != 1 {
		t.Fatalf("waiting skip container: %+v", ts)
	}
	// skipped init and ephemeral containers count too
	initSkip := Config{NodeName: "node-a", SkipContainers: []string{"init-tools", "debugger"}}
	if ts, _ := Targets(agentPod("i"), initSkip); len(ts) != 3 || ts[1].ContainerID != "ccc333" || ts[2].ContainerID != "ddd444" {
		t.Fatalf("init/ephemeral skips: %+v", ts)
	}

	// require rule: a pod without the required container is skipped as a whole
	noHelper := agentPod("plain")
	noHelper.Spec.Containers = []corev1.Container{{Name: "billing-agent"}}
	if ts, reason := Targets(noHelper, cfg); len(ts) != 0 || reason != "missing container helper" {
		t.Fatalf("require rule: %v %q", ts, reason)
	}
	// no require rule, nothing skipped: the pod alone
	if ts, reason := Targets(noHelper, Config{NodeName: "node-a", SkipContainers: []string{}}); reason != "" || len(ts) != 1 {
		t.Fatalf("without require: %v %q", ts, reason)
	}
	// other node and terminating pods
	if _, reason := Targets(agentPod("x"), Config{NodeName: "node-b"}); reason != "other node" {
		t.Fatalf("node filter: %q", reason)
	}
	term := agentPod("t")
	now := metav1.Now()
	term.DeletionTimestamp = &now
	if _, reason := Targets(term, cfg); reason != "terminating" {
		t.Fatalf("terminating: %q", reason)
	}
}

func TestFindCgroup(t *testing.T) {
	root := t.TempDir()
	systemd := filepath.Join(root, "kubepods.slice", "kubepods-burstable.slice",
		"kubepods-burstable-pod1234_5678.slice", "cri-containerd-aaa111.scope")
	cgroupfs := filepath.Join(root, "kubepods", "besteffort", "pod9999", "bbb222")
	crio := filepath.Join(root, "kubepods.slice", "kubepods-pod0000.slice", "crio-ccc333.scope")
	for _, d := range []string{systemd, cgroupfs, crio, filepath.Join(root, "system.slice", "aaa111-not-kubepods")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// a file whose name matches must not count
	if err := os.WriteFile(filepath.Join(root, "kubepods.slice", "ddd444"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"aaa111": systemd, "bbb222": cgroupfs, "ccc333": crio} {
		got, err := FindCgroup(root, id)
		if err != nil || got != want {
			t.Fatalf("%s: got %q %v want %q", id, got, err, want)
		}
	}
	for _, id := range []string{"ddd444", "zzz", ""} {
		if _, err := FindCgroup(root, id); !errors.Is(err, ErrNoCgroup) {
			t.Fatalf("%q: want ErrNoCgroup, got %v", id, err)
		}
	}
}

func TestFindPodCgroup(t *testing.T) {
	root := t.TempDir()
	systemd := filepath.Join(root, "kubepods.slice", "kubepods-burstable.slice",
		"kubepods-burstable-pod1234_5678.slice")
	guaranteed := filepath.Join(root, "kubepods.slice", "kubepods-podaaaa_bbbb.slice")
	cgroupfs := filepath.Join(root, "kubepods", "besteffort", "pod9999-0000")
	for _, d := range []string{
		filepath.Join(systemd, "cri-containerd-aaa111.scope"),
		filepath.Join(guaranteed, "crio-ccc333.scope"),
		filepath.Join(cgroupfs, "bbb222"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for uid, want := range map[string]string{"1234-5678": systemd, "aaaa-bbbb": guaranteed, "9999-0000": cgroupfs} {
		got, err := FindPodCgroup(root, uid)
		if err != nil || got != want {
			t.Fatalf("%s: got %q %v want %q", uid, got, err, want)
		}
	}
	for _, uid := range []string{"nope", ""} {
		if _, err := FindPodCgroup(root, uid); !errors.Is(err, ErrNoCgroup) {
			t.Fatalf("%q: want ErrNoCgroup, got %v", uid, err)
		}
	}
}

type recorder struct {
	adds, dels []string
	skips      []string
	warns      []string
	failAdd    map[string]bool
}

// label names a target in the recorder: "pod@<path>" or "skip <name>@<path>".
func label(t Target) string {
	if t.Skip {
		return "skip " + t.Container + "@" + t.CgroupPath
	}
	return "pod@" + t.CgroupPath
}

func (r *recorder) handler() Handler {
	return Handler{
		Add: func(t Target) error {
			if r.failAdd[t.Key()] {
				return errors.New("attach failed")
			}
			r.adds = append(r.adds, label(t))
			return nil
		},
		Del:     func(t Target) { r.dels = append(r.dels, label(t)) },
		Skipped: func(ns, pod, reason string) { r.skips = append(r.skips, pod+": "+reason) },
		Warn:    func(msg string) { r.warns = append(r.warns, msg) },
	}
}

func resolvers() (func(string) (string, error), func(string) (string, error)) {
	container := func(id string) (string, error) { return "/cg/" + id, nil }
	pod := func(uid string) (string, error) {
		if uid == "uid-nocg" {
			return "", ErrNoCgroup
		}
		return "/cg/pod-" + uid, nil
	}
	return container, pod
}

func TestReconcile(t *testing.T) {
	rec := &recorder{failAdd: map[string]bool{}}
	resolve, resolvePod := resolvers()
	w := New(nil, Config{NodeName: "node-a", RequireContainer: "helper", SkipContainers: []string{"helper"},
		ResolveCgroup: resolve, ResolvePodCgroup: resolvePod}, rec.handler())

	pod := agentPod("billing")
	nocg := agentPod("nocg")
	nocg.Status.ContainerStatuses = []corev1.ContainerStatus{running("helper", "containerd://ggg777")}
	w.Reconcile([]*corev1.Pod{pod, agentPodNoHelper("plain"), nocg})
	// keys sort the skipped containers before the pods (pod/...); nocg's
	// helper is registered as a skip although its pod cgroup is not found
	if len(rec.adds) != 3 || rec.adds[0] != "skip helper@/cg/bbb222" || rec.adds[1] != "skip helper@/cg/ggg777" ||
		rec.adds[2] != "pod@/cg/pod-uid-billing" {
		t.Fatalf("adds: %v", rec.adds)
	}
	// plain lacks the required container; nocg has no pod cgroup yet
	if len(rec.skips) != 2 || !strings.Contains(rec.skips[0], "plain: missing container helper") ||
		!strings.Contains(rec.skips[1], "nocg: pod cgroup: cgroup not found") {
		t.Fatalf("skips: %v", rec.skips)
	}
	// unchanged pods: nothing new
	w.Reconcile([]*corev1.Pod{pod})
	if len(rec.adds) != 3 || len(rec.dels) != 1 {
		t.Fatalf("steady state changed: %v %v", rec.adds, rec.dels)
	}
	// an agent container restarted: the pod cgroup covers its new cgroup, so
	// nothing is added or released
	pod.Status.ContainerStatuses[0] = running("billing-agent", "containerd://eee555")
	w.Reconcile([]*corev1.Pod{pod})
	if len(rec.adds) != 3 || len(rec.dels) != 1 {
		t.Fatalf("agent restart: adds %v dels %v", rec.adds, rec.dels)
	}
	// the skipped helper restarted: new id -> release the old skip, add the new
	pod.Status.ContainerStatuses[1] = running("helper", "containerd://fff666")
	w.Reconcile([]*corev1.Pod{pod})
	if len(rec.dels) != 2 || rec.dels[1] != "skip helper@/cg/bbb222" || rec.adds[len(rec.adds)-1] != "skip helper@/cg/fff666" {
		t.Fatalf("helper restart: adds %v dels %v", rec.adds, rec.dels)
	}
	// pod gone: everything released
	w.Reconcile(nil)
	if len(rec.dels) != 4 || len(w.Attached()) != 0 {
		t.Fatalf("delete: dels %v attached %v", rec.dels, w.Attached())
	}
	// a failing Add leaves the target unattached and retried next time
	rec.failAdd["pod/uid-billing"] = true
	w.Reconcile([]*corev1.Pod{pod})
	if len(w.Attached()) != 1 {
		t.Fatalf("failed add attached: %v", w.Attached())
	}
	rec.failAdd["pod/uid-billing"] = false
	w.Reconcile([]*corev1.Pod{pod})
	if len(w.Attached()) != 2 {
		t.Fatalf("retry did not attach: %v", w.Attached())
	}
}

func agentPodNoHelper(name string) *corev1.Pod {
	p := agentPod(name)
	p.Spec.Containers = []corev1.Container{{Name: "billing-agent"}}
	return p
}

func TestOnce(t *testing.T) {
	rec := &recorder{failAdd: map[string]bool{}}
	resolve, resolvePod := resolvers()
	other := agentPod("elsewhere")
	other.Spec.NodeName = "node-b"
	other.Status.ContainerStatuses = []corev1.ContainerStatus{running("billing-agent", "containerd://zzz999")}
	unlabelled := agentPod("plain")
	unlabelled.Labels = nil
	unlabelled.Status.ContainerStatuses = []corev1.ContainerStatus{running("billing-agent", "containerd://yyy888")}
	tenant := agentPod("tenant")
	tenant.Namespace = "other-ns"
	tenant.Status.ContainerStatuses = []corev1.ContainerStatus{running("billing-agent", "containerd://www777")}
	client := fake.NewSimpleClientset(agentPod("billing"), other, unlabelled, tenant)
	w := New(client, Config{NodeName: "node-a", ResolveCgroup: resolve, ResolvePodCgroup: resolvePod}, rec.handler())

	if err := w.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	// billing and the other namespace's pod, both on node-a: the other node's
	// pod and the unlabelled pod are not targets
	if len(rec.adds) != 2 || len(w.Attached()) != 2 {
		t.Fatalf("adds: %v attached: %v", rec.adds, w.Attached())
	}
	for _, a := range rec.adds {
		if strings.Contains(a, "elsewhere") || strings.Contains(a, "plain") {
			t.Fatalf("confined a pod that is not a target: %v", rec.adds)
		}
	}

	// Namespace limits discovery to that namespace
	rec = &recorder{failAdd: map[string]bool{}}
	w = New(client, Config{NodeName: "node-a", Namespace: "agent-testing", ResolveCgroup: resolve, ResolvePodCgroup: resolvePod}, rec.handler())
	if err := w.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rec.adds) != 1 || rec.adds[0] != "pod@/cg/pod-uid-billing" {
		t.Fatalf("namespace filter: adds %v", rec.adds)
	}
	if err := New(client, Config{ResolveCgroup: resolve}, rec.handler()).Once(context.Background()); err == nil {
		t.Fatal("Once without NodeName must fail")
	}
}

// podWith returns a running pod on node-a in ns carrying only the given labels.
func podWith(name, ns string, lbl map[string]string) *corev1.Pod {
	p := agentPod(name)
	p.Namespace, p.Labels = ns, lbl
	p.Status.ContainerStatuses = []corev1.ContainerStatus{running("billing-agent", "containerd://"+name)}
	return p
}

func TestOnceWorkloads(t *testing.T) {
	resolve, resolvePod := resolvers()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "billing-deploy", Namespace: "agent-testing"},
		Spec:       appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "billing"}}},
	}
	ss := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: "agent-testing"},
		Spec:       appsv1.StatefulSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "ledger"}}},
	}
	labelled := agentPod("billing") // rogueguard/confine=true
	tenant := podWith("tenant", "other-ns", map[string]string{"rogueguard/confine": "true"})
	fromDep := podWith("billing-deploy-7c9d8-x2k4p", "agent-testing", map[string]string{"app": "billing", "pod-template-hash": "7c9d8"})
	fromSS := podWith("ledger-0", "agent-testing", map[string]string{"role": "ledger"})
	impostor := podWith("impostor", "other-ns", map[string]string{"app": "billing"}) // same labels, other namespace
	plain := podWith("plain", "agent-testing", map[string]string{"app": "other"})
	client := fake.NewSimpleClientset(labelled, tenant, fromDep, fromSS, impostor, plain, dep, ss)

	run := func(cfg Config) *recorder {
		t.Helper()
		rec := &recorder{failAdd: map[string]bool{}}
		cfg.NodeName, cfg.ResolveCgroup, cfg.ResolvePodCgroup = "node-a", resolve, resolvePod
		if err := New(client, cfg, rec.handler()).Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		sort.Strings(rec.adds)
		return rec
	}
	pods := func(names ...string) string {
		for i, n := range names {
			names[i] = "pod@/cg/pod-uid-" + n
		}
		sort.Strings(names)
		return strings.Join(names, " ")
	}
	both := []string{"agent-testing/billing-deploy"}

	// label path kept: labelled pods (every namespace) plus the workloads' pods
	// in their namespace; the impostor with the same labels elsewhere is not
	rec := run(Config{LabelSelector: DefaultLabelSelector, Deployments: both, StatefulSets: []string{"agent-testing/ledger"}})
	if got := strings.Join(rec.adds, " "); got != pods("billing", "tenant", "billing-deploy-7c9d8-x2k4p", "ledger-0") {
		t.Fatalf("label + workloads: %s", got)
	}
	// empty selector with workloads: label path off
	rec = run(Config{Deployments: both, StatefulSets: []string{"agent-testing/ledger"}})
	if got := strings.Join(rec.adds, " "); got != pods("billing-deploy-7c9d8-x2k4p", "ledger-0") {
		t.Fatalf("workloads only: %s", got)
	}
	// a bare name resolves in Namespace, and Namespace also bounds discovery
	rec = run(Config{Namespace: "agent-testing", Deployments: []string{"billing-deploy"}})
	if got := strings.Join(rec.adds, " "); got != pods("billing-deploy-7c9d8-x2k4p") {
		t.Fatalf("bare name in namespace: %s", got)
	}
	// a missing or malformed workload is warned about; the others still apply
	rec = run(Config{Deployments: []string{"agent-testing/missing", "noslash"}, StatefulSets: []string{"agent-testing/ledger"}})
	if got := strings.Join(rec.adds, " "); got != pods("ledger-0") {
		t.Fatalf("missing workload: %s", got)
	}
	if len(rec.warns) != 2 || !strings.Contains(rec.warns[0], "deployment agent-testing/missing") ||
		!strings.Contains(rec.warns[1], `"noslash"`) {
		t.Fatalf("warnings: %v", rec.warns)
	}
	// a bad label selector is an error, not a silent empty set
	rec = &recorder{failAdd: map[string]bool{}}
	bad := New(client, Config{NodeName: "node-a", LabelSelector: "a==b==c", Deployments: both, ResolveCgroup: resolve, ResolvePodCgroup: resolvePod}, rec.handler())
	if err := bad.Once(context.Background()); err == nil {
		t.Fatal("bad label selector must fail")
	}
}
