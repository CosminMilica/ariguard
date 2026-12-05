// Package podmeta resolves a cgroup id to the Kubernetes pod and container running in it (E12).
package podmeta

import (
	"context"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

// DefaultCgroupRoot is the cgroup v2 mount point.
const DefaultCgroupRoot = "/sys/fs/cgroup"

const (
	refreshInterval = 2 * time.Second
	// missWalkInterval bounds how often an IsPod cache MISS forces an immediate re-walk. The periodic
	// walk only refreshes every refreshInterval, so a pod created just after a walk is invisible for up
	// to ~2s — long enough for a fast init-time attack to go unaudited and un-kill-gated (H4). Re-walking
	// on a miss (rate-limited) shrinks that window to ~this interval without walking the tree on every
	// miss for genuine non-pod (host/system) cgroups.
	missWalkInterval = 250 * time.Millisecond
	listTimeout      = time.Second
	// fallbackInterval rate-limits the node-scoped LIST a Lookup miss may trigger before the informer
	// has seen a just-started container. A container id still unresolved missGrace after its first
	// miss (sandbox / pause containers never appear in a pod status) stops triggering it for negativeTTL.
	fallbackInterval = time.Second
	missGrace        = 3 * time.Second
	negativeTTL      = 5 * time.Minute
	syncTimeout      = 10 * time.Second
)

// Info names a container; fields are empty when unknown.
type Info struct {
	Namespace string
	Pod       string
	Container string
	Image     string
	ImageID   string
	Owner     string // controlling workload, e.g. "Deployment/frontend" (empty for a bare pod)
	App       string // app label (app / app.kubernetes.io/name), for human-friendly grouping
}

// PodAddr is a local pod's network identity, reported to the console so it can resolve connect
// destinations that land on other nodes.
type PodAddr struct {
	Namespace string   `json:"namespace"`
	Pod       string   `json:"pod"`
	IPs       []string `json:"ips"`
	SinceNS   int64    `json:"since_ns"`
}

// podContext derives the workload owner and app label from a pod. The owner collapses the replica
// hash so pods of one Deployment share an owner (a ReplicaSet "<deploy>-<hash>" -> "Deployment/<deploy>").
func podContext(p *corev1.Pod) (owner, app string) {
	if len(p.OwnerReferences) > 0 {
		o := p.OwnerReferences[0]
		kind, name := o.Kind, o.Name
		if kind == "ReplicaSet" {
			if i := strings.LastIndex(name, "-"); i > 0 {
				name, kind = name[:i], "Deployment"
			}
		}
		owner = kind + "/" + name
	}
	for _, k := range []string{"app.kubernetes.io/name", "app", "k8s-app"} {
		if v := p.Labels[k]; v != "" {
			app = v
			break
		}
	}
	return owner, app
}

// Resolver maps cgroup ids to pod metadata. Pods come from an informer scoped to this node (one
// LIST + WATCH); cgroup paths come from walking the local cgroup tree.
type Resolver struct {
	root   string
	client kubernetes.Interface
	node   string
	log    *slog.Logger
	now    func() time.Time

	store   cache.Store
	synced  cache.InformerSynced
	changed chan struct{}

	mu           sync.Mutex
	paths        map[uint64]string
	walkedAt     time.Time
	missWalkedAt time.Time // last re-walk forced by an IsPod cache miss (H4 rate limit)
	containers   map[string]Info
	byIP         map[string]Info // local pod IP -> pod identity, for connect-destination resolution (F2)
	fallbackAt   time.Time
	unresolved   map[string]time.Time // container id -> first fallback LIST that did not resolve it
}

// New returns a resolver over the cgroup tree at root. client may be nil (no pod names). node is
// this node's name; empty watches pods of every node (a dev agent outside the cluster).
func New(root string, client kubernetes.Interface, node string, log *slog.Logger) *Resolver {
	return &Resolver{root: root, client: client, node: node, log: log, now: time.Now, changed: make(chan struct{}, 1)}
}

// NewClient builds a clientset from kubeconfig, or from the in-cluster config when it is empty. It
// sets no client-wide timeout, which would cut the informer's WATCH; one-off calls bound themselves
// with a context.
func NewClient(kubeconfig string) (kubernetes.Interface, error) {
	var cfg *rest.Config
	var err error
	if kubeconfig != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, err
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func (r *Resolver) listOptions(o *metav1.ListOptions) {
	if r.node != "" {
		o.FieldSelector = "spec.nodeName=" + r.node
	}
}

// Start runs the pod informer until ctx is done. It returns at once; until the first sync, lookups
// fall back to a rate-limited node-scoped LIST. A nil client makes it a no-op.
func (r *Resolver) Start(ctx context.Context) {
	if r.client == nil {
		return
	}
	if r.node == "" {
		r.log.Warn("node name unknown: watching pods of every node")
	}
	f := informers.NewSharedInformerFactoryWithOptions(r.client, 0, informers.WithTweakListOptions(r.listOptions))
	inf := f.Core().V1().Pods().Informer()
	if _, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { r.rebuild() },
		UpdateFunc: func(any, any) { r.rebuild() },
		DeleteFunc: func(any) { r.rebuild() },
	}); err != nil {
		r.log.Warn("pod informer handler", "err", err)
		return
	}
	r.mu.Lock()
	r.store, r.synced = inf.GetStore(), inf.HasSynced
	r.mu.Unlock()
	f.Start(ctx.Done())
	go func() {
		sctx, cancel := context.WithTimeout(ctx, syncTimeout)
		defer cancel()
		if !cache.WaitForCacheSync(sctx.Done(), inf.HasSynced) {
			r.log.Warn("pod informer not synced yet; lookups use the fallback list", "after", syncTimeout)
		}
	}()
}

// Changed is signalled (coalesced) whenever the local pod set changes.
func (r *Resolver) Changed() <-chan struct{} { return r.changed }

// Synced reports whether the pod informer has completed its initial LIST.
func (r *Resolver) Synced() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.synced != nil && r.synced()
}

// rebuild re-indexes the informer's local pods.
func (r *Resolver) rebuild() {
	r.mu.Lock()
	if r.store != nil {
		containers := make(map[string]Info)
		byIP := make(map[string]Info)
		for _, o := range r.store.List() {
			if p, ok := o.(*corev1.Pod); ok {
				indexPod(p, containers, byIP)
			}
		}
		r.containers, r.byIP = containers, byIP
	}
	r.mu.Unlock()
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// LocalPods returns the running, pod-network pods this resolver knows, with their IPs.
func (r *Resolver) LocalPods() []PodAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.store == nil {
		return nil
	}
	var out []PodAddr
	for _, o := range r.store.List() {
		p, ok := o.(*corev1.Pod)
		if !ok || !hasPodIP(p) {
			continue
		}
		since := p.CreationTimestamp.Time
		if p.Status.StartTime != nil {
			since = p.Status.StartTime.Time
		}
		out = append(out, PodAddr{Namespace: p.Namespace, Pod: p.Name, IPs: podIPs(p), SinceNS: since.UnixNano()})
	}
	return out
}

// Lookup returns the pod metadata of the cgroup, or zero Info when unknown. It reads the informer
// cache; a miss on a container id not seen before may trigger one rate-limited node-scoped LIST.
func (r *Resolver) Lookup(ctx context.Context, cgroupID uint64) Info {
	r.mu.Lock()
	path, ok := r.paths[cgroupID]
	if !ok && r.due(r.walkedAt) {
		r.walk()
		path, ok = r.paths[cgroupID]
	}
	id := ""
	if ok {
		id = ContainerID(path)
	}
	if id == "" || r.client == nil {
		r.mu.Unlock()
		return Info{}
	}
	if info, ok := r.containers[id]; ok {
		r.mu.Unlock()
		return info
	}
	now := r.now()
	if first, ok := r.unresolved[id]; ok && now.Sub(first) >= missGrace && now.Sub(first) < negativeTTL {
		r.mu.Unlock()
		return Info{}
	}
	if now.Sub(r.fallbackAt) < fallbackInterval {
		r.mu.Unlock()
		return Info{}
	}
	r.fallbackAt = now
	r.mu.Unlock()

	pods, err := r.listLocal(ctx)

	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.log.Warn("list pods", "err", err)
		return Info{}
	}
	if r.containers == nil {
		r.containers = make(map[string]Info)
	}
	if r.byIP == nil {
		r.byIP = make(map[string]Info)
	}
	for i := range pods {
		indexPod(&pods[i], r.containers, r.byIP)
	}
	unresolved := make(map[string]time.Time)
	for _, p := range r.paths {
		c := ContainerID(p)
		if c == "" || !IsPodCgroup(p) {
			continue
		}
		if _, ok := r.containers[c]; ok {
			continue
		}
		if first, ok := r.unresolved[c]; ok && now.Sub(first) < negativeTTL {
			unresolved[c] = first
		} else {
			unresolved[c] = now
		}
	}
	r.unresolved = unresolved
	return r.containers[id]
}

func (r *Resolver) listLocal(ctx context.Context) ([]corev1.Pod, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	opts := metav1.ListOptions{ResourceVersion: "0"}
	r.listOptions(&opts)
	pods, err := r.client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, opts)
	if err != nil {
		return nil, err
	}
	return pods.Items, nil
}

// IsPod reports whether cgroupID is a Kubernetes pod container cgroup. It is
// resolved from the cgroup tree walk alone (no API call), so it does not depend
// on pod-name resolution being ready.
func (r *Resolver) IsPod(cgroupID uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	path, ok := r.paths[cgroupID]
	// On a miss, force a re-walk — the periodic walk may be up to refreshInterval stale, missing a
	// just-created pod (H4). Rate-limited to missWalkInterval so a stream of misses for genuine non-pod
	// cgroups does not re-walk the whole tree on every call.
	if !ok && (r.due(r.walkedAt) || r.now().Sub(r.missWalkedAt) >= missWalkInterval) {
		r.missWalkedAt = r.now()
		r.walk()
		path, ok = r.paths[cgroupID]
	}
	return ok && IsPodCgroup(path)
}

// LookupIP returns the local pod owning ip, or zero Info. Destinations on other nodes are left for
// the console, which joins them against the pod IPs every agent reports (F2).
func (r *Resolver) LookupIP(_ context.Context, ip string) Info {
	if ip == "" {
		return Info{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byIP[ip]
}

func (r *Resolver) due(last time.Time) bool {
	return last.IsZero() || r.now().Sub(last) >= refreshInterval
}

func (r *Resolver) walk() {
	r.walkedAt = r.now()
	paths := make(map[uint64]string, len(r.paths))
	_ = filepath.WalkDir(r.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == r.root {
				r.log.Warn("walk cgroup tree", "root", r.root, "err", err)
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if ino, ok := inode(fi); ok {
			paths[ino] = cgroupPath(r.root, path)
		}
		return nil
	})
	r.paths = paths
}

// indexPod adds p's containers and (pod-network) IPs to the maps.
func indexPod(p *corev1.Pod, containers, byIP map[string]Info) {
	owner, app := podContext(p)
	var first Info
	for _, statuses := range [][]corev1.ContainerStatus{
		p.Status.ContainerStatuses, p.Status.InitContainerStatuses, p.Status.EphemeralContainerStatuses,
	} {
		for _, s := range statuses {
			info := Info{Namespace: p.Namespace, Pod: p.Name, Container: s.Name, Image: s.Image, ImageID: s.ImageID, Owner: owner, App: app}
			if id := stripRuntime(s.ContainerID); id != "" {
				containers[id] = info
			}
			if first.Pod == "" {
				first = info
			}
		}
	}
	if !hasPodIP(p) {
		return
	}
	id := Info{Namespace: p.Namespace, Pod: p.Name, Image: first.Image, ImageID: first.ImageID}
	for _, ip := range podIPs(p) {
		byIP[ip] = id
	}
}

// hasPodIP reports whether p holds a pod-network IP of its own: host-network pods share the node IP,
// and a finished pod's IP may already belong to another pod.
func hasPodIP(p *corev1.Pod) bool {
	if p.Spec.HostNetwork || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return false
	}
	return p.Status.PodIP != "" || len(p.Status.PodIPs) > 0
}

func podIPs(p *corev1.Pod) []string {
	seen := map[string]bool{}
	var ips []string
	add := func(ip string) {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	add(p.Status.PodIP)
	for _, ip := range p.Status.PodIPs {
		add(ip.IP)
	}
	return ips
}

func cgroupPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return "/"
	}
	return "/" + filepath.ToSlash(rel)
}

// ContainerID extracts the 64-hex container id from the last element of a cgroup path:
// cri-containerd-<id>.scope, docker-<id>.scope, crio-<id>.scope or a bare <id>.
func ContainerID(path string) string {
	name := strings.TrimSuffix(path[strings.LastIndexByte(path, '/')+1:], ".scope")
	if i := strings.LastIndexByte(name, '-'); i >= 0 {
		name = name[i+1:]
	}
	if !isContainerID(name) {
		return ""
	}
	return name
}

func isContainerID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// stripRuntime turns "containerd://<id>" into "<id>".
func stripRuntime(id string) string {
	if i := strings.Index(id, "://"); i >= 0 {
		return id[i+3:]
	}
	return id
}

// PodCgroups walks the cgroup tree and returns the ids of all pod container cgroups.
func (r *Resolver) PodCgroups() []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.walk()
	ids := make([]uint64, 0, len(r.paths))
	for id, path := range r.paths {
		if IsPodCgroup(path) {
			ids = append(ids, id)
		}
	}
	return ids
}

// IsPodCgroup reports whether path is a Kubernetes container cgroup.
func IsPodCgroup(path string) bool {
	return strings.Contains(path, "kubepods") && ContainerID(path) != ""
}
