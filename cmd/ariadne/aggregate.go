package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mikecb/ariadne/internal/aggregate"
	"github.com/mikecb/ariadne/internal/kube"
	"github.com/mikecb/ariadne/internal/metrics"
)

func cmdAggregate(args []string) error {
	fs := flag.NewFlagSet("aggregate", flag.ExitOnError)
	listen := fs.String("listen", ":4318", "address to receive OTLP/HTTP logs on (POST /v1/logs); /healthz and /metrics are served there too")
	dir := fs.String("store", "/var/lib/ariadne", "fleet store: one store directory per host, which \"ariadne report\" and \"ariadne verify\" read")
	retention := fs.Duration("retention", 30*24*time.Hour, "delete each host's capture files older than this (0 keeps everything)")
	tokenFile := fs.String("token-file", "", "accept requests with the token in this file as a bearer token; every agent with it can write as any host")
	k8s := fs.String("kubernetes-auth", "", "accept service account tokens issued for the audience \""+kube.Audience+"\" to this service account, as NAMESPACE:NAME, checked with the API server; records are stored under the node the token's pod runs on")
	insecure := fs.Bool("insecure-no-auth", false, "accept requests from anyone (for a trusted network only)")
	certFile := fs.String("tls-cert", "", "serve HTTPS with this certificate (PEM)")
	keyFile := fs.String("tls-key", "", "the key of --tls-cert")
	maxBody := fs.Int64("max-request-bytes", 16<<20, "refuse requests larger than this, compressed or not")
	fs.Parse(args)

	var auth aggregate.Authenticator
	modes := 0
	if *tokenFile != "" {
		modes++
		if _, err := os.ReadFile(*tokenFile); err != nil {
			return err
		}
		auth = aggregate.TokenFile(*tokenFile)
	}
	if *k8s != "" {
		modes++
		ns, sa, ok := strings.Cut(*k8s, ":")
		if !ok || ns == "" || sa == "" {
			return fmt.Errorf("--kubernetes-auth %q: want NAMESPACE:SERVICEACCOUNT", *k8s)
		}
		cfg, ok := kube.InCluster()
		if !ok {
			return errors.New("--kubernetes-auth needs to run in a pod with a service account token")
		}
		rv, err := kube.NewReviewer(cfg, kube.Audience)
		if err != nil {
			return err
		}
		auth = &aggregate.Kubernetes{Reviewer: rv, Namespace: ns, ServiceAccount: sa}
	}
	if *insecure {
		modes++
	}
	if modes != 1 {
		return errors.New("choose one of --token-file, --kubernetes-auth and --insecure-no-auth")
	}
	if (*certFile == "") != (*keyFile == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}

	var reg metrics.Registry
	srv, err := aggregate.New(aggregate.Config{Dir: *dir, Retention: *retention, Auth: auth, MaxBody: *maxBody, Metrics: &reg,
		Logf: func(format string, a ...any) { fmt.Fprintf(os.Stderr, "ariadne: "+format+"\n", a...) }})
	if err != nil {
		return err
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	scheme := "http"
	if *certFile != "" {
		scheme = "https"
	}
	fmt.Fprintf(os.Stderr, "ariadne: receiving OTLP logs on %s://%s/v1/logs, storing them in %s\n", scheme, ln.Addr(), *dir)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute}
	errc := make(chan error, 1)
	go func() {
		if *certFile != "" {
			errc <- hs.ServeTLS(ln, *certFile, *keyFile)
		} else {
			errc <- hs.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	}
}
