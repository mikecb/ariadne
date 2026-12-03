package kube

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Audience is what the agents' tokens are issued for, so that a token for
// the aggregator is no use against the API server or anything else.
const Audience = "ariadne"

// NodeNameExtra is the extra field Kubernetes (1.30 and later) puts in a
// pod-bound service account token's identity: the node the pod runs on.
const NodeNameExtra = "authentication.kubernetes.io/node-name"

// ErrUnauthenticated is a token the API server does not accept.
var ErrUnauthenticated = errors.New("token not accepted")

// Identity is who a token belongs to.
type Identity struct {
	User string
	// Node is the node the token's pod runs on, if the token says.
	Node string
}

// Reviewer checks tokens with the API server's TokenReview API. Results are
// cached for a short while, keyed by a hash of the token, so that a busy
// agent does not cost one review per request.
type Reviewer struct {
	cfg      Config
	client   *http.Client
	audience string
	// TTL is how long an answer is kept; default one minute. A refusal is
	// kept a sixth as long.
	TTL time.Duration

	mu    sync.Mutex
	cache map[[32]byte]review
}

type review struct {
	id      Identity
	err     error
	expires time.Time
}

// maxCache bounds the cache; when full it is emptied.
const maxCache = 10000

// NewReviewer returns a Reviewer for tokens issued for audience.
func NewReviewer(cfg Config, audience string) (*Reviewer, error) {
	client, err := httpClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Reviewer{cfg: cfg, client: client, audience: audience, TTL: time.Minute, cache: map[[32]byte]review{}}, nil
}

// Review returns who token belongs to. It returns ErrUnauthenticated, possibly
// wrapped, for a token that is not valid for the audience, and another error
// if the API server could not be asked.
func (r *Reviewer) Review(ctx context.Context, token string) (Identity, error) {
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	r.mu.Lock()
	if c, ok := r.cache[key]; ok && now.Before(c.expires) {
		r.mu.Unlock()
		return c.id, c.err
	}
	r.mu.Unlock()

	id, err := r.ask(ctx, token)
	if err != nil && !errors.Is(err, ErrUnauthenticated) {
		return Identity{}, err // not an answer: do not keep it
	}
	ttl := r.TTL
	if err != nil {
		ttl /= 6
	}
	r.mu.Lock()
	if len(r.cache) >= maxCache {
		r.cache = map[[32]byte]review{}
	}
	r.cache[key] = review{id, err, now.Add(ttl)}
	r.mu.Unlock()
	return id, err
}

func (r *Reviewer) ask(ctx context.Context, token string) (Identity, error) {
	type spec struct {
		Token     string   `json:"token"`
		Audiences []string `json:"audiences"`
	}
	body, _ := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
		"spec": spec{Token: token, Audiences: []string{r.audience}},
	})
	own, err := os.ReadFile(r.cfg.TokenFile)
	if err != nil {
		return Identity{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", r.cfg.Server+"/apis/authentication.k8s.io/v1/tokenreviews", bytes.NewReader(body))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(own)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return Identity{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return Identity{}, fmt.Errorf("token review: %s: %s", resp.Status, bytes.TrimSpace(data))
	}
	var out struct {
		Status struct {
			Authenticated bool     `json:"authenticated"`
			Error         string   `json:"error"`
			Audiences     []string `json:"audiences"`
			User          struct {
				Username string              `json:"username"`
				Extra    map[string][]string `json:"extra"`
			} `json:"user"`
		} `json:"status"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return Identity{}, fmt.Errorf("token review: %w", err)
	}
	st := out.Status
	if !st.Authenticated {
		if st.Error != "" {
			return Identity{}, fmt.Errorf("%w: %s", ErrUnauthenticated, st.Error)
		}
		return Identity{}, ErrUnauthenticated
	}
	// An API server that ignores audiences returns none; one that checked
	// returns the ones the token is valid for.
	ok := false
	for _, a := range st.Audiences {
		ok = ok || a == r.audience
	}
	if !ok {
		return Identity{}, fmt.Errorf("%w: not issued for audience %q", ErrUnauthenticated, r.audience)
	}
	id := Identity{User: st.User.Username}
	if n := st.User.Extra[NodeNameExtra]; len(n) == 1 {
		id.Node = n[0]
	}
	return id, nil
}
