module github.com/mikecb/ariadne

go 1.26.0

require (
	github.com/cilium/ebpf v0.22.0
	golang.org/x/crypto v0.59.0
)

require golang.org/x/sys v0.50.0 // indirect

tool github.com/cilium/ebpf/cmd/bpf2go
