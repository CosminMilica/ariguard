package podmeta

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var (
	idA = strings.Repeat("a1", 32)
	idB = strings.Repeat("b2", 32)
	idC = strings.Repeat("c3", 32)
)

func TestContainerID(t *testing.T) {
	cases := map[string]string{
		"/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + idA + ".scope": idA,
		"/system.slice/docker-" + idA + ".scope":                               idA,
		"/kubepods.slice/kubepods-besteffort.slice/crio-" + idA + ".scope":     idA,
		"/kubepods/besteffort/pod1234/" + idA:                                  idA,
		"/kubepods/besteffort/pod1234":                                         "",
		"/user.slice/user-1000.slice/session-3.scope":                          "",
		"/":                                     "",
		"/docker-" + idA[:63] + ".scope":        "",
		"/docker-" + strings.ToUpper(idA) + "x": "",
	}
	for path, want := range cases {
		if got := ContainerID(path); got != want {
			t.Errorf("ContainerID(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestStripRuntime(t *testing.T) {
	for in, want := range map[string]string{
		"containerd://" + idA: idA,
		"cri-o://" + idA:      idA,
		"docker://" + idA:     idA,
		idA:                   idA,
		"":                    "",
	} {
		if got := stripRuntime(in); got != want {
			t.Errorf("stripRuntime(%q) = %q, want %q", in, got, want)
		}
	}
}

func mkdir(t *testing.T, root, rel string) uint64 {
	t.Helper()
	dir := filepath.Join(root, rel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	ino, ok := inode(fi)
	if !ok {
		t.Skip("no inode numbers on this platform")
	}
	return ino
}

const testNode = "node-1"

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newResolver(t *testing.T, root string, objs ...runtime.Object) (*Resolver, *fake.Clientset, *clock) {
	t.Helper()
	client := fake.NewClientset(objs...)
	r := New(root, client, testNode, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c := &clock{t: time.Unix(1000, 0)}
	r.now = c.now
	return r, client, c
}

func TestWalk(t *testing.T) {
	root := t.TempDir()
	rel := "kubepods.slice/kubepods-pod1.slice/cri-containerd-" + idA + ".scope"
	ino := mkdir(t, root, rel)
	rootIno := mkdir(t, root, "")
	if err := os.WriteFile(filepath.Join(root, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r, _, _ := newResolver(t, root)
	r.walk()
	if got := r.paths[ino]; got != "/"+rel {
		t.Errorf("paths[%d] = %q, want %q", ino, got, "/"+rel)
	}
	if got := r.paths[rootIno]; got != "/" {
		t.Errorf("root path = %q, want /", got)
	}
}

func TestIsPod(t *testing.T) {
	root := t.TempDir()
	inoPod := mkdir(t, root, "kubepods.slice/kubepods-pod1.slice/cri-containerd-"+idA+".scope")
	inoRuntime := mkdir(t, root, "system.slice/containerd.service")
	r, _, _ := newResolver(t, root)
	if !r.IsPod(inoPod) {
		t.Errorf("IsPod(pod container cgroup) = false, want true")
	}
	if r.IsPod(inoRuntime) {
		t.Errorf("IsPod(containerd.service) = true, want false")
	}
	if r.IsPod(1 << 62) {
		t.Errorf("IsPod(unknown cgroup) = true, want false")
	}
}

func pod(ns, name string, statuses ...corev1.ContainerStatus) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Status:     corev1.PodStatus{ContainerStatuses: statuses},
	}
}

func TestLookup(t *testing.T) {
	root := t.TempDir()
	inoA := mkdir(t, root, "kubepods.slice/kubepods-pod1.slice/cri-containerd-"+idA+".scope")
	inoHost := mkdir(t, root, "system.slice/sshd.service")

	p := pod("ariguard-eval", "container-escape",
		corev1.ContainerStatus{Name: "attacker", ContainerID: "containerd://" + idA,
			Image: "docker.io/library/alpine:3.19", ImageID: "docker.io/library/alpine@sha256:abc"})
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "init", ContainerID: "containerd://" + idB}}
	p.Status.EphemeralContainerStatuses = []corev1.ContainerStatus{{Name: "debug", ContainerID: "containerd://" + idC}}
	r, client, clk := newResolver(t, root, p)
	lists := 0
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		lists++
		return false, nil, nil
	})
	ctx := context.Background()

	want := Info{Namespace: "ariguard-eval", Pod: "container-escape", Container: "attacker",
		Image: "docker.io/library/alpine:3.19", ImageID: "docker.io/library/alpine@sha256:abc"}
	if got := r.Lookup(ctx, inoA); got != want {
		t.Fatalf("Lookup = %+v, want %+v", got, want)
	}
	if got := r.Lookup(ctx, inoHost); got != (Info{}) {
		t.Errorf("host cgroup = %+v, want empty", got)
	}
	if r.containers[idB].Container != "init" || r.containers[idC].Container != "debug" {
		t.Errorf("init/ephemeral containers not indexed: %+v", r.containers)
	}

	// A new container appears: misses are rate limited, then picked up.
	inoB := mkdir(t, root, "kubepods.slice/kubepods-pod2.slice/cri-containerd-"+idB+".scope")
	if got := r.Lookup(ctx, inoB); got != (Info{}) {
		t.Errorf("Lookup before the refresh interval = %+v, want empty", got)
	}
	clk.t = clk.t.Add(refreshInterval)
	if got := r.Lookup(ctx, inoB); got.Container != "init" {
		t.Errorf("Lookup after refresh = %+v, want the init container", got)
	}
	if lists != 1 {
		t.Errorf("pod lists = %d, want 1 (cached)", lists)
	}

	if got := r.Lookup(ctx, 1<<62); got != (Info{}) {
		t.Errorf("unknown cgroup = %+v, want empty", got)
	}
}

func TestLookupPodRefresh(t *testing.T) {
	root := t.TempDir()
	ino := mkdir(t, root, "kubepods/besteffort/pod1/"+idA)
	r, client, clk := newResolver(t, root)
	ctx := context.Background()
	if got := r.Lookup(ctx, ino); got != (Info{}) {
		t.Fatalf("Lookup before the pod exists = %+v", got)
	}
	_, err := client.CoreV1().Pods("ns").Create(ctx,
		pod("ns", "late", corev1.ContainerStatus{Name: "c", ContainerID: "cri-o://" + idA}), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Lookup(ctx, ino); got != (Info{}) {
		t.Errorf("Lookup within the fallback interval = %+v, want empty", got)
	}
	clk.t = clk.t.Add(fallbackInterval)
	if got := r.Lookup(ctx, ino); got != (Info{Namespace: "ns", Pod: "late", Container: "c"}) {
		t.Errorf("Lookup after refresh = %+v", got)
	}
}

func TestLookupIP(t *testing.T) {
	root := t.TempDir()
	target := pod("ns-b", "db", corev1.ContainerStatus{Name: "db", ContainerID: "containerd://" + idA,
		Image: "postgres:16", ImageID: "postgres@sha256:xyz"})
	target.Status.PodIP = "10.0.0.5"
	host := pod("kube-system", "kube-proxy", corev1.ContainerStatus{Name: "kp", ContainerID: "containerd://" + idB})
	host.Spec.HostNetwork = true
	host.Status.PodIP = "192.168.1.1"
	r, _, _ := newResolver(t, root, target, host)
	startSynced(t, r)
	ctx := context.Background()

	got := r.LookupIP(ctx, "10.0.0.5")
	if got.Pod != "db" || got.Namespace != "ns-b" || got.Image != "postgres:16" {
		t.Fatalf("LookupIP(pod IP) = %+v", got)
	}
	if got := r.LookupIP(ctx, "192.168.1.1"); got.Pod != "" {
		t.Errorf("host-network pod IP must not resolve to a pod: %+v", got)
	}
	if got := r.LookupIP(ctx, "8.8.8.8"); got.Pod != "" {
		t.Errorf("off-cluster IP = %+v, want empty", got)
	}
	if got := r.LookupIP(ctx, ""); got.Pod != "" {
		t.Errorf("empty IP = %+v, want empty", got)
	}
}

func TestLookupIPWithoutClient(t *testing.T) {
	r := New(t.TempDir(), nil, testNode, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := r.LookupIP(context.Background(), "10.0.0.5"); got.Pod != "" {
		t.Errorf("LookupIP without client = %+v, want empty", got)
	}
}

func TestLookupWithoutClient(t *testing.T) {
	root := t.TempDir()
	ino := mkdir(t, root, "docker-"+idA+".scope")
	r := New(root, nil, testNode, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := r.Lookup(context.Background(), ino); got != (Info{}) {
		t.Errorf("Lookup = %+v, want empty", got)
	}
}

func TestNewClient(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "kubeconfig")
	cfg := "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster: {server: \"https://127.0.0.1:1\"}\n" +
		"contexts:\n- name: x\n  context: {cluster: c, user: u}\ncurrent-context: x\nusers:\n- name: u\n  user: {}\n"
	if err := os.WriteFile(good, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	cases := []struct {
		name       string
		kubeconfig string
		wantErr    bool
	}{
		{"valid kubeconfig", good, false},
		{"missing kubeconfig", filepath.Join(dir, "nope"), true},
		{"malformed kubeconfig", bad, true},
		{"not in cluster", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(tc.kubeconfig)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewClient err = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && client == nil {
				t.Error("nil client")
			}
		})
	}
}

func TestWalkMissingRoot(t *testing.T) {
	r, _, _ := newResolver(t, filepath.Join(t.TempDir(), "absent"))
	r.walk()
	if len(r.paths) != 0 {
		t.Errorf("paths = %v, want empty", r.paths)
	}
}

func TestListError(t *testing.T) {
	root := t.TempDir()
	ino := mkdir(t, root, "docker-"+idA+".scope")
	r, client, _ := newResolver(t, root)
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("boom")
	})
	if got := r.Lookup(context.Background(), ino); got != (Info{}) {
		t.Errorf("Lookup = %+v, want empty", got)
	}
	if r.containers != nil {
		t.Errorf("containers = %v, want untouched", r.containers)
	}
}

func TestCgroupPath(t *testing.T) {
	cases := []struct{ root, path, want string }{
		{"/sys/fs/cgroup", "/sys/fs/cgroup", "/"},
		{"/sys/fs/cgroup", "/sys/fs/cgroup/a/b", "/a/b"},
		{"rel", "/abs", "/"},
	}
	for _, tc := range cases {
		if got := cgroupPath(tc.root, tc.path); got != tc.want {
			t.Errorf("cgroupPath(%q, %q) = %q, want %q", tc.root, tc.path, got, tc.want)
		}
	}
}

func TestPodCgroups(t *testing.T) {
	root := t.TempDir()
	pod := mkdir(t, root, "kubepods.slice/kubepods-pod1.slice/cri-containerd-"+idA+".scope")
	mkdir(t, root, "system.slice/docker-"+idB+".scope")
	mkdir(t, root, "kubepods.slice/kubepods-pod1.slice")
	r, _, _ := newResolver(t, root)
	got := r.PodCgroups()
	if len(got) != 1 || got[0] != pod {
		t.Fatalf("PodCgroups = %v, want [%d]", got, pod)
	}
}

func TestIsPodReWalksOnMiss(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "")
	if err := os.WriteFile(filepath.Join(root, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r, _, c := newResolver(t, root)
	// first lookup walks an empty tree
	if r.IsPod(1 << 40) {
		t.Fatal("unexpected pod before any exist")
	}
	// a pod appears just after that walk, still within refreshInterval (periodic walk not due yet)
	rel := "kubepods.slice/kubepods-pod9.slice/cri-containerd-" + idA + ".scope"
	ino := mkdir(t, root, rel)
	c.t = c.t.Add(300 * time.Millisecond) // < refreshInterval, >= missWalkInterval
	if !r.IsPod(ino) {
		t.Fatal("a pod created just after a walk must be picked up by the miss re-walk (H4)")
	}
}

func startSynced(t *testing.T, r *Resolver) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for !r.Synced() {
		if time.Now().After(deadline) {
			t.Fatal("informer did not sync")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func countActions(client *fake.Clientset, verb string) int {
	n := 0
	for _, a := range client.Actions() {
		if a.GetVerb() == verb && a.GetResource().Resource == "pods" {
			n++
		}
	}
	return n
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestInformerIsNodeScopedAndServesLookups(t *testing.T) {
	root := t.TempDir()
	inoA := mkdir(t, root, "kubepods.slice/kubepods-pod1.slice/cri-containerd-"+idA+".scope")
	inoB := mkdir(t, root, "kubepods.slice/kubepods-pod2.slice/cri-containerd-"+idB+".scope")
	r, client, clk := newResolver(t, root, pod("ns", "a", corev1.ContainerStatus{Name: "c", ContainerID: "containerd://" + idA}))
	startSynced(t, r)

	for _, a := range client.Actions() {
		switch act := a.(type) {
		case k8stesting.ListAction:
			if f := act.GetListRestrictions().Fields.String(); f != "spec.nodeName="+testNode {
				t.Errorf("informer LIST field selector = %q", f)
			}
		case k8stesting.WatchAction:
			if f := act.GetWatchRestrictions().Fields.String(); f != "spec.nodeName="+testNode {
				t.Errorf("informer WATCH field selector = %q", f)
			}
		}
	}
	if countActions(client, "list") != 1 || countActions(client, "watch") != 1 {
		t.Fatalf("start: %d lists, %d watches; want 1 and 1", countActions(client, "list"), countActions(client, "watch"))
	}

	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		if got := r.Lookup(ctx, inoA); got.Pod != "a" {
			t.Fatalf("Lookup = %+v", got)
		}
		clk.t = clk.t.Add(30 * time.Millisecond)
	}
	if n := countActions(client, "list"); n != 1 {
		t.Errorf("lists after 1000 cached lookups over 30s = %d, want 1", n)
	}

	<-r.Changed() // drain the initial sync signal
	if _, err := client.CoreV1().Pods("ns").Create(ctx, pod("ns", "b",
		corev1.ContainerStatus{Name: "c", ContainerID: "containerd://" + idB}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the informer to see pod b", func() bool { return r.Lookup(ctx, inoB).Pod == "b" })
	select {
	case <-r.Changed():
	case <-time.After(5 * time.Second):
		t.Error("Changed not signalled for a new pod")
	}
	if err := client.CoreV1().Pods("ns").Delete(ctx, "b", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the informer to drop pod b", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		_, ok := r.containers[idB]
		return !ok
	})
}

func TestFallbackListIsNodeScoped(t *testing.T) {
	root := t.TempDir()
	ino := mkdir(t, root, "kubepods.slice/kubepods-pod1.slice/cri-containerd-"+idA+".scope")
	r, client, _ := newResolver(t, root, pod("ns", "a", corev1.ContainerStatus{Name: "c", ContainerID: "containerd://" + idA}))
	var fields, rv string
	client.PrependReactor("list", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		fields = a.(k8stesting.ListAction).GetListRestrictions().Fields.String()
		rv = a.(k8stesting.ListActionImpl).ListOptions.ResourceVersion
		return false, nil, nil
	})
	if got := r.Lookup(context.Background(), ino); got.Pod != "a" {
		t.Fatalf("Lookup = %+v", got)
	}
	if fields != "spec.nodeName="+testNode || rv != "0" {
		t.Errorf("fallback LIST fields=%q resourceVersion=%q, want node-scoped from the watch cache", fields, rv)
	}
}

func TestUnresolvableContainerStopsListing(t *testing.T) {
	root := t.TempDir()
	sandbox := mkdir(t, root, "kubepods.slice/kubepods-pod1.slice/cri-containerd-"+idC+".scope")
	r, client, clk := newResolver(t, root)
	ctx := context.Background()
	for i := 0; i < 120; i++ { // two minutes of a pause container looked up every 1s
		if got := r.Lookup(ctx, sandbox); got != (Info{}) {
			t.Fatalf("Lookup = %+v", got)
		}
		clk.t = clk.t.Add(time.Second)
	}
	if n := countActions(client, "list"); n == 0 || n > int(missGrace/fallbackInterval)+1 {
		t.Errorf("lists for a never-resolving container over 2m = %d, want 1..%d", n, int(missGrace/fallbackInterval)+1)
	}
	before := countActions(client, "list")
	clk.t = clk.t.Add(negativeTTL)
	r.Lookup(ctx, sandbox)
	if countActions(client, "list") != before+1 {
		t.Error("an unresolved container must be retried once negativeTTL has passed")
	}
}

func TestLocalPods(t *testing.T) {
	start := metav1.NewTime(time.Unix(2000, 0))
	running := pod("ns", "web", corev1.ContainerStatus{Name: "c", ContainerID: "containerd://" + idA})
	running.Status.PodIP = "10.0.0.5"
	running.Status.PodIPs = []corev1.PodIP{{IP: "10.0.0.5"}, {IP: "fd00::5"}}
	running.Status.StartTime = &start
	hostNet := pod("kube-system", "kube-proxy")
	hostNet.Spec.HostNetwork = true
	hostNet.Status.PodIP = "192.168.1.1"
	done := pod("ns", "job")
	done.Status.Phase = corev1.PodSucceeded
	done.Status.PodIP = "10.0.0.6"
	pending := pod("ns", "pending")

	r, _, _ := newResolver(t, t.TempDir(), running, hostNet, done, pending)
	if got := r.LocalPods(); got != nil {
		t.Errorf("LocalPods before Start = %v, want nil", got)
	}
	startSynced(t, r)
	got := r.LocalPods()
	if len(got) != 1 {
		t.Fatalf("LocalPods = %+v, want only the running pod-network pod", got)
	}
	want := PodAddr{Namespace: "ns", Pod: "web", IPs: []string{"10.0.0.5", "fd00::5"}, SinceNS: start.UnixNano()}
	if g := got[0]; g.Namespace != want.Namespace || g.Pod != want.Pod || g.SinceNS != want.SinceNS ||
		strings.Join(g.IPs, ",") != strings.Join(want.IPs, ",") {
		t.Errorf("LocalPods[0] = %+v, want %+v", g, want)
	}
	if r.LookupIP(context.Background(), "10.0.0.6").Pod != "" {
		t.Error("a finished pod's IP must not resolve")
	}
}

func TestStartWithoutClient(t *testing.T) {
	r := New(t.TempDir(), nil, testNode, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.Start(context.Background())
	if r.Synced() || r.LocalPods() != nil {
		t.Error("a resolver without a client must stay inert")
	}
}
