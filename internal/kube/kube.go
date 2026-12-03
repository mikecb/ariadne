// Package kube names the Kubernetes pods running on this node, for
// attribution. It reads them from the API server with the pod's service
// account, listing only this node's pods.
package kube

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// ServiceAccount is where Kubernetes mounts a pod's API credentials.
const ServiceAccount = "/var/run/secrets/kubernetes.io/serviceaccount"

// Config says how to reach the API server.
type Config struct {
	// Server is the API server's URL, such as https://10.96.0.1:443.
	Server string
	// TokenFile and CAFile are the service account's token and the cluster's
	// CA. The token is read again for each request, since the kubelet
	// rotates it.
	TokenFile, CAFile string
	// Node is the node whose pods are listed.
	Node string
}

// InCluster returns the configuration for an agent running in a pod, and
// false if this is not one. The node's name comes from NODE_NAME, which the
// DaemonSet sets from the pod's spec.nodeName.
func InCluster() (Config, bool) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return Config{}, false
	}
	if _, err := os.Stat(ServiceAccount + "/token"); err != nil {
		return Config{}, false
	}
	return Config{
		Server:    "https://" + net.JoinHostPort(host, port),
		TokenFile: ServiceAccount + "/token",
		CAFile:    ServiceAccount + "/ca.crt",
		Node:      os.Getenv("NODE_NAME"),
	}, true
}

// timeout bounds one list. A list on a miss holds up attribution, so it is
// short; the API server answers from its cache.
const timeout = 3 * time.Second

// pod is what attribution needs from one pod.
type pod struct {
	namespace, controller string
	// containers maps container IDs, without the runtime prefix, to
	// container names.
	containers map[string]string
}

// Pods is this node's pods, refreshed periodically and when asked about a
// pod or container it does not know.
type Pods struct {
	cfg    Config
	client *http.Client

	mu      sync.Mutex
	pods    map[string]pod // by UID
	last    time.Time      // last list attempt
	err     error          // from the last list
	MinWait time.Duration  // between lists on a miss; default one second
	MaxAge  time.Duration  // before listing regardless; default 30 seconds
}

// New checks the configuration and lists the node's pods once, so that
// missing permissions are reported at start.
func New(cfg Config) (*Pods, error) {
	if cfg.Node == "" {
		return nil, errors.New("the node's name is not known: set NODE_NAME from spec.nodeName")
	}
	client, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	p := &Pods{cfg: cfg, client: client, last: time.Now()}
	if err := p.refresh(); err != nil {
		return nil, err
	}
	return p, nil
}

// httpClient talks to the API server, trusting the cluster's CA.
func httpClient(cfg Config) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", cfg.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// Count returns how many pods are known.
func (p *Pods) Count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pods)
}

// Err returns the error from the most recent list, if it failed.
func (p *Pods) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// Pod returns the namespace, controller and container name for a pod UID and
// container ID. A pod that is known without the container, such as for its
// sandbox, gives an empty container name.
func (p *Pods) Pod(uid, container string) (namespace, controller, name string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	look := func() bool {
		pd, found := p.pods[uid]
		if !found {
			return false
		}
		namespace, controller = pd.namespace, pd.controller
		name, ok = pd.containers[container], true
		return container == "" || name != ""
	}
	minWait, maxAge := p.MinWait, p.MaxAge
	if minWait == 0 {
		minWait = time.Second
	}
	if maxAge == 0 {
		maxAge = 30 * time.Second
	}
	if look() && time.Since(p.last) < maxAge {
		return
	}
	if time.Since(p.last) >= minWait {
		p.last = time.Now()
		p.mu.Unlock()
		p.refresh()
		p.mu.Lock()
		look()
	}
	return
}

// refresh lists the pods. The caller sets last, so that only one caller
// lists at a time.
func (p *Pods) refresh() error {
	pods, err := p.list()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.err = err
	if err == nil {
		p.pods = pods
	}
	return err
}

// podList is the part of a PodList that is read.
type podList struct {
	Items []struct {
		Metadata struct {
			Name            string            `json:"name"`
			Namespace       string            `json:"namespace"`
			UID             string            `json:"uid"`
			Labels          map[string]string `json:"labels"`
			OwnerReferences []struct {
				Kind       string `json:"kind"`
				Name       string `json:"name"`
				Controller bool   `json:"controller"`
			} `json:"ownerReferences"`
		} `json:"metadata"`
		Status struct {
			Containers []containerStatus `json:"containerStatuses"`
			Init       []containerStatus `json:"initContainerStatuses"`
			Ephemeral  []containerStatus `json:"ephemeralContainerStatuses"`
		} `json:"status"`
	} `json:"items"`
}

type containerStatus struct {
	Name        string `json:"name"`
	ContainerID string `json:"containerID"` // "containerd://<id>"
}

func (p *Pods) list() (map[string]pod, error) {
	token, err := os.ReadFile(p.cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	q := url.Values{"fieldSelector": {"spec.nodeName=" + p.cfg.Node}, "resourceVersion": {"0"}}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", p.cfg.Server+"/api/v1/pods?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("listing pods on %s: %s", p.cfg.Node, resp.Status)
	}
	var l podList
	if err := json.NewDecoder(resp.Body).Decode(&l); err != nil {
		return nil, fmt.Errorf("listing pods: %w", err)
	}
	pods := make(map[string]pod, len(l.Items))
	for _, it := range l.Items {
		m := it.Metadata
		pd := pod{namespace: m.Namespace, controller: "pod/" + m.Name, containers: map[string]string{}}
		for _, o := range m.OwnerReferences {
			if o.Controller {
				pd.controller = controller(o.Kind, o.Name, m.Labels["pod-template-hash"])
			}
		}
		for _, cs := range [][]containerStatus{it.Status.Containers, it.Status.Init, it.Status.Ephemeral} {
			for _, c := range cs {
				if _, id, ok := strings.Cut(c.ContainerID, "://"); ok {
					pd.containers[id] = c.Name
				}
			}
		}
		pods[m.UID] = pd
	}
	return pods, nil
}

// controller names what runs a pod: a Deployment rather than its current
// ReplicaSet, so that the name survives a rollout.
func controller(kind, name, templateHash string) string {
	if kind == "ReplicaSet" && templateHash != "" {
		if d, ok := strings.CutSuffix(name, "-"+templateHash); ok {
			return "deployment/" + d
		}
	}
	return strings.ToLower(kind) + "/" + name
}
